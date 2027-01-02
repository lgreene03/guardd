import Foundation

// Tests for the app's model, words, actions and parsing: everything below
// the AppKit layer. A plain program, so it needs only the Command Line Tools:
// app/test.sh builds and runs it. It exits non-zero on the first failure.

var checks = 0
func expect(_ ok: @autoclosure () -> Bool, _ what: String, file: StaticString = #fileID, line: UInt = #line) {
    checks += 1
    if !ok() {
        FileHandle.standardError.write(Data("FAILED \(file):\(line): \(what)\n".utf8))
        exit(1)
    }
}

func equal<T: Equatable>(_ a: T, _ b: T, _ what: String, file: StaticString = #fileID, line: UInt = #line) {
    expect(a == b, "\(what): got \(a), want \(b)", file: file, line: line)
}

let decoder: JSONDecoder = {
    let d = JSONDecoder()
    d.keyDecodingStrategy = .convertFromSnakeCase
    return d
}()

let utc = TimeZone(identifier: "UTC")!
let home = "/Users/e2"
let now: UInt64 = 1_794_259_925 // 2026-11-09 21:32:05 UTC

/// A status as guardd writes it, with the guards and mode given.
func status(mode: String = "enforce", selfProtection: String = "true", exceptions: String = "[]", pause: String? = nil, blocks: Int = 4) -> GuardStatus {
    let p = pause.map { ", \"pause_until_unix\": \($0)" } ?? ""
    let json = """
    {"pid": 812, "version": "0.0.1", "started_unix": 1794250000, "run": "guardd-1", "mode": "\(mode)",
     "roots": ["claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code"], "consumers": [], "protected_known": 3,
     "guards": {"file": "/Library/Application Support/Guard/guards.json", "source": "loaded", "note": "in force",
                "exceptions": \(exceptions)\(p)},
     "blocks_seen": \(blocks), "caller": {"uid": 501}, "self_protection": \(selfProtection)}
    """
    return try! decoder.decode(GuardStatus.self, from: Data(json.utf8))
}

// The states, most serious first.
do {
    let m = makeModel(status: .failure(.notRunning("guardd is not answering on /var/run/guard/guardd.sock")), now: now, home: home, tz: utc)
    equal(m.firstLine, "Not protected: Guard is not running.", "stopped")
    equal(m.detail, "Agents can read your credential files until it runs again.", "stopped detail: what it means, with no socket named")
    equal(m.help?.title, "Guard Is Not Running", "and what to do")
    equal(m.help?.technical, "guardd is not answering on /var/run/guard/guardd.sock", "with the cause kept for whoever helps")
    expect(m.help?.settings == true && m.help?.command == Help.ask, "Full Disk Access and the command to ask Guard are offered")
    expect(m.help?.steps.contains { $0.contains("Full Disk Access, Guard Daemon must be on") && $0.contains("listed as guardd") } == true, "under the name its bundle has, and the program's")
    equal(m.symbol, "xmark.shield", "stopped icon")
    equal(m.spoken, m.firstLine, "the icon says the state in words, with Guard's name")
    equal(makeModel(status: .success(status(pause: String(now + 600))), now: now, home: home, tz: utc).spoken, "Guard: Paused until 21:42. Install scripts are still stopped.", "put first where the state has none")
    expect(!m.running, "stopped is not running")

    // An answer the app cannot read is not a Guard that is not running.
    let odd = makeModel(status: .failure(.unreadable("guard status gave an answer the app cannot read")), now: now, home: home, tz: utc)
    equal(odd.firstLine, "Guard answered, but this app cannot read its state.", "unreadable")
    equal(odd.detail, "The app and Guard may be different versions.", "unreadable detail")
    equal(odd.help?.title, "This App Cannot Read Guard’s Answer", "and what to do")
    equal(odd.symbol, "exclamationmark.shield", "unreadable is not fully protected, not stopped")
    expect(odd.running, "guardd answered, so it runs")

    // Neither is a Guard that is not installed, nor one that was slow.
    let none = makeModel(status: .failure(.notInstalled), now: now, home: home, tz: utc)
    equal(none.firstLine, "Not protected: Guard is not installed.", "not installed")
    expect(!none.installed && !none.running && none.help == .notInstalled && none.symbol == "xmark.shield", "nothing to uninstall or to run")
    let slow = makeModel(status: .failure(.noAnswer("Guard took too long to answer")), now: now, home: home, tz: utc)
    equal(slow.firstLine, "Guard did not answer this time.", "one slow answer")
    expect(slow.symbol == "exclamationmark.shield" && !slow.firstLine.contains("not running"), "is not said to be a Guard that is not running")

    // Before the first read, nothing is offered.
    equal([MenuModel.reading.symbol, MenuModel.reading.tint.rawValue], ["shield", "grey"], "not read is an icon of its own, and grey")
    expect(!MenuModel.reading.running && MenuModel.reading.exceptions.isEmpty, "reading offers nothing")
    equal(MenuModel.reading.firstLine, "Reading Guard’s state…", "reading line")

    let on = makeModel(status: .success(status()), now: now, home: home, tz: utc)
    equal(on.state, .on, "on")
    equal(on.firstLine, "Guard on. 4 blocks since it started.", "on line")
    equal(on.symbol, "checkmark.shield", "on icon")
    equal(makeModel(status: .success(status(blocks: 1)), now: now, home: home, tz: utc).firstLine, "Guard on. 1 block since it started.", "one block")

    let observe = makeModel(status: .success(status(mode: "observe")), now: now, home: home, tz: utc)
    equal(observe.firstLine, "Not fully protected: Guard is only observing.", "observe")
    equal(observe.symbol, "exclamationmark.shield", "observe icon")
    equal(observe.help, .observing, "and what to do")
    expect(on.help == nil && on.installed, "nothing to do with Guard on")

    let unprotected = makeModel(status: .success(status(selfProtection: "false")), now: now, home: home, tz: utc)
    equal(unprotected.firstLine, "Not fully protected: Guard cannot protect itself.", "no self-protection")

    let ex = """
    [{"device": 1, "inode": 42, "path": "/Users/e2/.aws/credentials", "grantee": "the Apple program com.apple.cat", "expires_unix": \(now + 7 * 3600 + 58 * 60)},
     {"device": 1, "inode": 43, "path": "/Users/e2/.npmrc", "grantee": "agent session 800.2 only", "expires_unix": \(now + 600)},
     {"device": 1, "inode": 44, "grantee": "the Apple program com.apple.cat", "expires_unix": \(now - 1)}]
    """
    let two = makeModel(status: .success(status(exceptions: ex)), now: now, home: home, tz: utc)
    equal(two.state, .exception(count: 2, firstEnds: now + 600), "an expired exception is not counted")
    equal(two.firstLine, "Guard on. 2 exceptions; the first ends at 21:42.", "two exceptions")
    equal(two.symbol, "shield.lefthalf.filled", "exception icon")
    equal(two.exceptions.map(\.title), [
        "Revoke: agent session 800.2 only may read ~/.npmrc until 21:42 (10 min left)",
        "Revoke: the Apple program com.apple.cat may read ~/.aws/credentials until 05:30 (7 h 58 min left)",
    ], "exceptions, soonest first")
    equal(two.exceptions.first?.revoke, .revoke(file: "/Users/e2/.npmrc"), "revoke by path")

    let one = """
    [{"device": 1, "inode": 42, "path": "/Users/e2/.aws/credentials", "grantee": "the Apple program com.apple.cat", "expires_unix": \(now + 3600)}]
    """
    equal(makeModel(status: .success(status(exceptions: one)), now: now, home: home, tz: utc).firstLine,
          "Guard on. 1 exception ends at 22:32.", "one exception")

    // An exception Guard holds back, for an SSH key, is listed as no longer
    // in force, with why, and is not counted as in force.
    let held = """
    [{"device": 1, "inode": 45, "path": "/Users/e2/.ssh/id_ed25519", "grantee": "the Apple program com.apple.ssh", "expires_unix": \(now + 3600), "not_in_force": "SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add"}]
    """
    let withHeld = makeModel(status: .success(status(exceptions: held)), now: now, home: home, tz: utc)
    equal(withHeld.state, .on, "an exception no longer in force is not counted")
    equal(withHeld.firstLine, "Guard on. 4 blocks since it started.", "nor in the first line")
    equal(withHeld.exceptions.map(\.title), [
        "Revoke: the Apple program com.apple.ssh's exception for ~/.ssh/id_ed25519 is no longer in force",
    ], "listed as held back")
    equal(withHeld.exceptions.first?.full, "~/.ssh/id_ed25519. SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add.", "with why beside it")
    equal(withHeld.exceptions.first?.revoke, .revoke(file: "/Users/e2/.ssh/id_ed25519"), "and revoked by path")

    // An exception to reach a host is one in force like any other: counted,
    // listed and revoked by its host.
    let hosts = #"{"source": "loaded", "note": "", "exceptions": [], "hosts": [{"host": "docs.example.com", "grantee": "agent session 800.2 only", "expires_unix": \#(now + 3600)}, {"host": "old.example.com", "grantee": "x", "expires_unix": \#(now - 1)}]}"#
    var reaching = status()
    reaching = GuardStatus(pid: reaching.pid, version: reaching.version, mode: reaching.mode, guards: try! decoder.decode(GuardStatus.Guards.self, from: Data(hosts.utf8)),
                           blocksSeen: 0, selfProtection: true, selfProtectionNote: nil)
    let reach = makeModel(status: .success(reaching), now: now, home: home, tz: utc)
    equal(reach.firstLine, "Guard on. 1 exception ends at 22:32.", "a host exception is counted, an ended one is not")
    equal(reach.exceptions.map(\.title), ["Revoke: agent session 800.2 only may reach docs.example.com until 22:32 (1 h left)"], "and listed")
    equal(reach.exceptions.map(\.revoke), [.revokeHost(host: "docs.example.com")], "and revoked by host")
    let odd8 = GuardStatus.Guards(source: "loaded", note: "", exceptions: [], pauseUntilUnix: nil,
                                  hosts: [.init(host: "--all", grantee: "x", expiresUnix: now + 60), .init(host: "a b;c", grantee: "x", expiresUnix: now + 60)])
    let unnamed = makeModel(status: .success(GuardStatus(pid: 1, version: "", mode: "enforce", guards: odd8, blocksSeen: 0, selfProtection: true, selfProtectionNote: nil)), now: now, home: home, tz: utc)
    equal(unnamed.exceptions.last?.revoke, nil, "one that is not a host name is listed, and never given to guard")
    expect(two.recent == nil, "no alerts are listed before they are read")
    equal(makeModel(status: .success(status()), latest: [], now: now, home: home, tz: utc).recent, [], "none yet")

    // Each state has a colour as well as a shape, and no two states share
    // both, so none relies on colour alone.
    equal(on.tint, .green, "on is green")
    equal(two.tint, .blue, "an exception is blue")
    equal(observe.tint, .orange, "not fully protected is orange")
    equal(m.tint, .red, "not protected is red")
    let looks = everyState.map { look($0.0) }
    equal(Set(looks.map(\.symbol)).count, everyState.count, "every state has a shape of its own")
    equal(everyState.map(\.1), ["Guard on", "Exception active", "Paused", "Not fully protected", "Not protected"], "every state is drawn")

    // A pause outranks an exception, and a pause that has ended is gone.
    let paused = makeModel(status: .success(status(exceptions: one, pause: "\(now + 900)")), now: now, home: home, tz: utc)
    equal(paused.firstLine, "Paused until 21:47. Install scripts are still stopped.", "paused")
    equal(paused.detail, "Agents may read most of your credential files until then.", "what a pause means")
    equal(paused.symbol, "pause.circle", "paused icon")
    equal(paused.tint, .orange, "paused is orange")
    expect(paused.paused && paused.exceptions.count == 1, "paused, with its exception still listed")
    expect(!makeModel(status: .success(status(pause: "\(now - 5)")), now: now, home: home, tz: utc).paused, "an ended pause")
}

// Coverage's counts in the first line, once coverage has been read.
do {
    let counts = CoverageView.Counts(enforced: 8, gaps: 5)
    equal(makeModel(status: .success(status()), counts: counts, now: now, home: home, tz: utc).firstLine,
          "Guard on. 8 credential files enforced, 5 gaps shown.", "the counts")
    equal(makeModel(status: .success(status()), counts: CoverageView.Counts(enforced: 1, gaps: 1), now: now, home: home, tz: utc).firstLine,
          "Guard on. 1 credential file enforced, 1 gap shown.", "one of each")
    // Paused or with an exception, the line says that instead.
    equal(makeModel(status: .success(status(pause: "\(now + 900)")), counts: counts, now: now, home: home, tz: utc).firstLine,
          "Paused until 21:47. Install scripts are still stopped.", "paused, whatever the counts")
}

// Coverage as `guard coverage --json` gives it.
do {
    let json = """
    {"running": true, "headline": "Guard is running and enforcing. Self-protection is on (R-008).",
     "rows": [{"name": "AWS credentials", "rule": "R-001", "read": "Enforced (R-001)", "read_state": "enforced",
               "use": "Bypassable: an agent can have aws act with it", "use_state": "bypassable"},
              {"name": "Guard itself", "rule": "R-008", "read": "Enforced (R-008)", "read_state": "enforced", "use": "-", "use_state": "none"}],
     "explain": "Read: whether...", "agents": [{"recognised": true, "text": "Claude Code, by its signature"}, {"recognised": null, "text": "x"}],
     "notes": [{"ok": true, "text": "Guard's hook for Claude Code: installed, last asked 1 Dec 09:30:00."},
               {"ok": null, "text": "Guard's hook for Codex: installed, but not seen to run since Guard started."}],
     "gaps": ["A process that leaves its session through launchd, tmux or osascript is not followed yet."],
     "counts": {"enforced": 1, "gaps": 1},
     "health": [{"name": "Guard running", "ok": true, "text": "guardd answers, pid 812."}]}
    """
    let v = try! decoder.decode(CoverageView.self, from: Data(json.utf8))
    equal(v.rows.map(\.useState), ["bypassable", "none"], "row states")
    equal(v.rows.first?.use, "Bypassable: an agent can have aws act with it", "the use words")
    equal(v.agents.last?.recognised, nil, "a line that is neither")
    equal(v.counts, CoverageView.Counts(enforced: 1, gaps: 1), "counts")
    equal(stateLook("enforced").tint, .green, "enforced is green")
    equal(stateLook("blocked").tint, .green, "a use nothing can make is green")
    equal(stateLook("bypassable").symbol, "exclamationmark.triangle.fill", "bypassable is a warning")
    equal(stateLook("off").tint, .red, "off is red")
    equal(stateLook("none").tint, .grey, "not applicable is grey")

    // The headline's mark comes from the data, not from its words.
    equal(headlineState(v), "enforced", "running, enforcing and protecting itself")
    func with(running: Bool = true, own: String) -> CoverageView {
        CoverageView(running: running, headline: "Guard is running and enforcing. Self-protection is OFF.",
                     rows: [CoverageView.Row(name: "Guard itself", rule: "R-008", read: "x", readState: own, use: "-", useState: "none", why: nil)],
                     explain: "", agents: [], notes: [], gaps: [], counts: v.counts, health: [])
    }
    equal(headlineState(with(own: "off")), "bypassable", "enforcing with self-protection off is a warning, not a tick")
    equal(stateLook(headlineState(with(own: "off"))).tint, .orange, "and orange")
    equal(headlineState(with(own: "observe")), "observe", "observing")
    equal(headlineState(with(running: false, own: "off")), "off", "not running")
}

// Coverage is read once a minute, and less often while it fails.
do {
    let t = Date(timeIntervalSince1970: 1_000_000)
    expect(!coverageDue(lastTry: t, failures: 0, looking: true, now: t.addingTimeInterval(59)), "not yet after a good read")
    expect(coverageDue(lastTry: t, failures: 0, looking: true, now: t.addingTimeInterval(60)), "a minute after a good read")
    expect(!coverageDue(lastTry: t, failures: 1, looking: true, now: t.addingTimeInterval(60)), "after a failure, not every minute")
    expect(coverageDue(lastTry: t, failures: 1, looking: true, now: t.addingTimeInterval(120)), "two minutes after one failure")
    expect(!coverageDue(lastTry: t, failures: 3, looking: true, now: t.addingTimeInterval(479)), "eight minutes after three")
    expect(coverageDue(lastTry: t, failures: 50, looking: true, now: t.addingTimeInterval(600)), "never more than ten minutes")
    expect(!coverageDue(lastTry: t, failures: 0, looking: false, now: t + 599), "nor each minute with no one looking")
    expect(coverageDue(lastTry: t, failures: 0, looking: false, now: t + 600) && coverageDue(lastTry: t, failures: 9, looking: false, now: t + 600), "but every ten minutes")
    expect(coverageDue(lastTry: t, failures: 0, looking: false, now: t - 1), "and when the clock was set back")
    expect(coverageDue(lastTry: .distantPast, failures: 0, looking: false, now: t), "at once the first time")
}

// Nothing is read while no one can see the menu bar, and what was asked before
// then is not taken for how Guard is once they can again.
do {
    var o = Onlooker()
    let before = o.spell
    expect(o.holds(before), "an answer while someone is there")
    o.asleep = true
    expect(!o.holds(before), "not with the display asleep")
    o.away = true
    o.asleep = false
    expect(!o.holds(o.spell), "nor with it awake and another account in front")
    o.away = false
    expect(o.there && !o.holds(before) && o.holds(o.spell), "back again, only one asked for since")
}
expect(Onlooker().there, "someone is there")
expect(!Onlooker(asleep: true).there && !Onlooker(away: true).there && !Onlooker(asleep: true, away: true).there, "not with the display asleep or another account in front")

// History's note says when the list is cut short.
do {
    equal(historyNote(count: 0, limit: 200), "Kept on this Mac only.", "none")
    equal(historyNote(count: 3, limit: 200), "3 alerts, alike ones on one line. Kept on this Mac only.", "some")
    equal(historyNote(count: 200, limit: 200), "The newest 200 alerts, alike ones on one line. Kept on this Mac only.", "a full list is the newest, not all")
    expect(historyEmpty(read: 0, error: nil).hasPrefix("Nothing stopped yet."), "an empty history")
    expect(historyEmpty(read: 9, error: nil).hasPrefix("Nothing matches."), "is not one where nothing matches")
    equal(historyEmpty(read: nil, error: nil), "Reading Guard’s history…", "nor one not read yet")
    equal(historyEmpty(read: 0, error: .notRunning("guardd is not answering on /s")), "Guard’s history cannot be read now: Guard is not running.", "nor one that cannot be read")
}

// The self-test, event by event, as `guard self-test --json` streams it.
do {
    let lines = """
    {"event":"start","text":"Guard self-test: each protected location, opened as an agent and as an npm install script."}
    {"event":"result","denied":true,"what":"AWS credentials","path":"~/.aws/guard-self-test","as":"as an agent","ms":1.25,"why":null}
    {"event":"result","denied":false,"what":"npm token file","path":"~/.npmrc","as":"as an install script","ms":0.5,"why":"it opened"}
    {"event":"skipped","what":"PyPI token","path":"~/.pypirc","why":"a real file is there, and the self-test never opens one"}
    {"event":"summary","passed":false,"text":"1 of 2 file opens not enforced. 1 location skipped, holding a real file.","gaps":"Known gaps, not tested here: ..."}
    """.split(separator: "\n").map { try! decoder.decode(SelfTestEvent.self, from: Data($0.utf8)) }
    equal(lines.map(\.event), ["start", "result", "result", "skipped", "summary"], "events")
    equal(lines[1].label, "as an agent", "the 'as' key")
    expect(selfTestLine(lines[0]) == nil, "the start is the title, not a line")
    equal(selfTestLine(lines[1]), SelfTestLine(symbol: "checkmark.circle.fill", tint: .green, outcome: "Denied",
                                               detail: "AWS credentials  ~/.aws/guard-self-test  as an agent, 1.2 ms"), "denied")
    equal(selfTestLine(lines[2])?.outcome, "Not enforced", "two outcomes only")
    equal(selfTestLine(lines[2])?.detail, "npm token file  ~/.npmrc  as an install script: it opened", "with the reason")
    equal(selfTestLine(lines[3])?.tint, .grey, "a skipped location")
    equal(selfTestLine(lines[4])?.outcome, "Failed", "the summary")

    // With Guard not enforcing, the run ends with no summary and can still
    // be finished.
    let stopped = try! decoder.decode(SelfTestEvent.self, from: Data(#"{"event":"not_enforced","text":"guardd is not answering."}"#.utf8))
    equal(selfTestLine(stopped)?.outcome, "Not enforced", "not enforced")
    equal(selfTestEndNote(sawSummary: true, notEnforced: nil), nil, "a summary needs no note")
    equal(selfTestEndNote(sawSummary: false, notEnforced: stopped.text),
          "The self-test stopped before it could try every file (Guard is not running). Run it again from the menu once Guard is running and enforcing.",
          "no summary: a note with the reason")
    expect(selfTestEndNote(sawSummary: false, notEnforced: nil) != nil, "no summary and no reason: still a note")
    // What guard says now where the test could not be made: shown, with why.
    let unshown = try! decoder.decode(SelfTestEvent.self, from: Data(#"{"event":"inconclusive","text":"guardd is not answering on /var/run/guard/guardd.sock: x (os error 2)"}"#.utf8))
    equal(selfTestLine(unshown), SelfTestLine(symbol: "questionmark.circle.fill", tint: .grey, outcome: "Not shown", detail: "Guard is not running."), "neither denied nor failed")
    equal(selfTestReason("the probe failed: killed"), "The probe failed: killed.", "any other reason as guard gives it")

    // The first run says how Guard is before anything else.
    let good = welcomeWords(makeModel(status: .success(status()), now: now, home: home, tz: utc))
    expect(good.title == "Guard Is On" && good.lines.count == 3, "on: what it does")
    let bad = welcomeWords(makeModel(status: .failure(.notRunning("x")), now: now, home: home, tz: utc))
    equal(bad, WelcomeWords(title: "Guard Is Not Running", lines: [Help.notRunning("x").text]), "not running: that, and nothing about what it does")
    equal(welcomeWords(makeModel(status: .success(status(pause: "\(now + 60)")), now: now, home: home, tz: utc)).title, "Guard Is Paused", "paused")
    equal(welcomeWords(.reading), WelcomeWords(title: "Reading Guard’s state…", lines: []), "not said to be on before it is read")
    expect(welcomeWords(makeModel(status: .failure(.refused("x")), now: now, home: home, tz: utc)).title != good.title, "nor when it did not say")
    equal(["none", "observe", "bypassable"].map(stateWords), ["Does not apply", "Only observed", "Bypassable"], "states for VoiceOver")
}

// The exposure report, as `guard exposure --json` gives it.
do {
    let json = """
    {"heading":"What an agent could have opened before today","intro":"Before Guard...",
     "sections":[{"title":"Credential files Guard protects (1)","lines":[{"ok":true,"text":"~/.aws/credentials  AWS credentials, 116 bytes, mode 600"}],"empty":"none found in this home folder","note":"Guard refuses every agent session's and install script's read of these."},
                 {"title":"Credential files Guard does not protect yet (0)","lines":[],"empty":"none found","note":null}],
     "env":{"ok":true,"text":"This shell's environment holds no credential variables."}}
    """
    let v = try! decoder.decode(ExposureView.self, from: Data(json.utf8))
    equal(v.heading, "What an agent could have opened before today", "the heading")
    equal(v.sections.map(\.lines.count), [1, 0], "lines per section")
    equal(v.sections[1].empty, "none found", "what an empty section says")
}

// The developer's folder, shared with the guard command, and the first run's mark.
do {
    let home = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-home-\(getpid())")
    defer { try? FileManager.default.removeItem(at: home) }
    let folder = supportFolder(home: home)
    expect(folder.path.hasSuffix("/Library/Application Support/local.guard"), "the folder: \(folder.path)")
    expect(!welcomed(folder: folder), "not yet welcomed")
    markWelcomed(folder: folder)
    expect(welcomed(folder: folder), "welcomed once, then not again")

    // Closing the Welcome window ends the first run only where it had no
    // fault to show: any other is worth showing again at the next login.
    func ends(_ s: Result<GuardStatus, ServiceError>) -> Bool { makeModel(status: s, now: now, home: "/Users/e2", tz: utc).endsFirstRun }
    expect(ends(.success(status())), "Guard on")
    expect(ends(.success(status(pause: String(now + 600)))), "a pause the developer asked for is no fault")
    for e in [ServiceError.notInstalled, .notRunning("x"), .noAnswer("x"), .refused("x"), .unreadable("x")] {
        expect(!ends(.failure(e)), "\(e) is a fault, or may hide one")
    }
    expect(!ends(.success(status(mode: "observe"))) && !ends(.success(status(selfProtection: "false"))), "nor on and not doing its whole job")
    expect(!MenuModel.reading.endsFirstRun, "nor before the first answer")
}

// The developer's PATH, for coverage.
do {
    equal(mergedPath(["/opt/homebrew/bin", "/usr/local/bin"], "/usr/bin:/bin:/usr/local/bin"),
          "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "tool folders first, each once")
    // A shell that is not there: the fallback, which still has the tool folders.
    let p = developerSearchPath(shell: "/nonexistent/shell", timeout: 2)
    expect(p.hasPrefix("/opt/homebrew/bin:/usr/local/bin:"), "the fallback: \(p)")
    // A real login shell answers with a PATH.
    expect(developerSearchPath(shell: "/bin/sh", timeout: 5).hasPrefix("/"), "a shell's PATH")
    // Worked out once, on first use.
    var made = 0
    let once = Once { () -> String in made += 1; return "/usr/bin" }
    equal(made, 0, "not before it is asked for")
    equal(once.get() + once.get(), "/usr/bin/usr/bin", "the same value")
    equal(made, 1, "made once")
}

// Programs run with a bounded wait, whatever they or their children do.
do {
    let r = runProgram("/bin/sh", ["-c", "echo out; echo err >&2; exit 3"], timeout: 5)
    equal(r?.status, 3, "the exit status")
    equal(r?.out, "out\n", "standard output")
    equal(r?.err, "err\n", "standard error")
    expect(runProgram("/nonexistent/program", [], timeout: 1) == nil, "a program that cannot start")

    // A child left holding the pipe once the program is stopped: the wait does
    // not last as long as the child.
    var t = Date()
    let hung = runProgram("/bin/sh", ["-c", "echo started; sleep 20 & wait"], timeout: 1)
    expect(Date().timeIntervalSince(t) < 6, "a child holding the pipe does not hold the app: \(Date().timeIntervalSince(t)) s")
    equal(hung?.out, "started\n", "what it printed before it was stopped")

    // A program that ignores SIGTERM is killed.
    t = Date()
    let stubborn = runProgram("/bin/sh", ["-c", "trap '' TERM; echo started; while :; do sleep 1; done"], timeout: 1)
    expect(Date().timeIntervalSince(t) < 6, "a program that ignores SIGTERM is killed: \(Date().timeIntervalSince(t)) s")
    expect(stubborn?.status != 0, "and does not pass for a success")

    // One that never stops printing is stopped at the most the app takes,
    // long before its time is up.
    for (stream, to) in [("standard output", ""), ("standard error", " >&2")] {
        t = Date()
        let flood = runProgram("/bin/sh", ["-c", "exec /usr/bin/yes\(to)"], timeout: 30, most: 1 << 20)
        expect(Date().timeIntervalSince(t) < 10, "a flood on \(stream) ends the run: \(Date().timeIntervalSince(t)) s")
        expect(flood?.tooMuch == true && flood?.status != 0 && flood!.out.utf8.count <= 1 << 20 && flood!.err.utf8.count <= 1 << 20, "with no more than the most of \(stream)")
        equal(serviceError(flood!), .unreadable("Guard gave more than this app reads"), "and is not an answer")
    }
    let long = runProgram("/bin/sh", ["-c", "/usr/bin/yes | /usr/bin/head -c 1000000"], timeout: 10)
    expect(long?.tooMuch == false && long?.out.utf8.count == 1_000_000, "a long answer is whole")

    // Lines are handed over whole, as they come.
    var lines: [String] = []
    var came: [Date] = []
    _ = runProgram("/bin/sh", ["-c", "printf 'one\\ntw'; sleep 0.5; printf 'o\\n\\nthree'"], timeout: 5) { lines.append(String(decoding: $0, as: UTF8.self)); came.append(Date()) }
    equal(lines, ["one", "two", "three"], "each line")
    expect(came[1].timeIntervalSince(came[0]) > 0.3, "when it is printed")
}

// The guard command, as a script that misbehaves.
do {
    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-hung-\(getpid())")
    try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    func script(_ body: String) -> String {
        let path = dir.appendingPathComponent("guard-\(abs(body.hashValue))").path
        try! "#!/bin/sh\n\(body)\n".write(toFile: path, atomically: true, encoding: .utf8)
        try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: path)
        return path
    }

    // A self-test whose child still holds the pipe once it is stopped used
    // to hold every later read for as long as the child lived.
    let line = #"echo '{"event":"skipped","what":"npm token","path":"~/.npmrc","why":"a real file"}'"#
    var events: [String] = []
    var t = Date()
    let held = CommandService(guardPath: script("\(line); sleep 40 & wait"), selfTestLimit: 5).selfTest { events.append($0.event) }
    expect(Date().timeIntervalSince(t) < 15, "a self-test's child does not hold the app: \(Date().timeIntervalSince(t)) s")
    equal(events, ["skipped"], "what it said is shown")
    equal(held, .success(false), "and it did not pass")
    t = Date()
    equal(CommandService(guardPath: script("sleep 20"), selfTestLimit: 1).selfTest { _ in }, .failure(.noAnswer("Guard took too long to answer")), "one that says nothing")
    expect(Date().timeIntervalSince(t) < 6, "is stopped too")
    equal(CommandService(guardPath: script(#"echo '{"event":"summary","passed":true}'"#)).selfTest { _ in }, .success(true), "one that passes")

    // Only what depends on the developer's PATH waits for their shell.
    var asked = 0
    let service = CommandService(guardPath: script("exit 1")) { asked += 1; return nil }
    _ = (service.status(), service.phrase(), service.recentBlocks(limit: 1))
    equal(asked, 0, "Guard's state, the phrase and the alerts do not")
    _ = service.coverage()
    equal(asked, 1, "coverage does")
}

// What only redraws reaches the screen while a confirmation is up: one opened
// from the main queue holds everything else given to that queue until it is
// closed.
do {
    var order: [String] = []
    DispatchQueue.main.async {
        DispatchQueue.main.async { order.append("queue") }
        DispatchQueue.global().async { onMain { order.append("redraw") } }
        let until = Date().addingTimeInterval(3)
        while Date() < until, order.isEmpty { RunLoop.main.run(mode: .default, before: until) }
        order.append("closed")
    }
    let until = Date().addingTimeInterval(10)
    while order.count < 3, Date() < until { RunLoop.main.run(mode: .default, before: until) }
    equal(order, ["redraw", "closed", "queue"], "a redraw does not wait for the confirmation")
}

// Words.
do {
    equal(Say.left(0), "under a minute", "left 0")
    equal(Say.left(59), "under a minute", "left 59 s")
    equal(Say.left(600), "10 min", "left 10 min")
    equal(Say.left(3600), "1 h", "left 1 h")
    equal(Say.left(28_680), "7 h 58 min", "left 7 h 58 min")
    equal(Say.tilde("/Users/e2/.aws/credentials", home: "/Users/e2"), "~/.aws/credentials", "tilde")
    equal(Say.tilde("/Users/e22/.aws/credentials", home: "/Users/e2"), "/Users/e22/.aws/credentials", "tilde, another home")
    equal(Say.tilde("/Users/e2/.npmrc", home: "/Users/e2/"), "~/.npmrc", "tilde, home with a slash")
    // A name a session chose never breaks the line, hides or passes for
    // Guard's words, and a plain one is shown as it is.
    for plain in ["~/.aws/credentials", "/Users/e2/w/node_modules/@a/b+c/.env", "203.0.113.9:443", "cat"] {
        equal(Say.name(plain), plain, "a plain name")
    }
    equal(Say.name("a\n\nGuard checked it.\u{202E}\u{200B}"), "“a\u{FFFD}\u{FFFD}Guard checked it.\u{FFFD}\u{FFFD}”", "a line break and what does not show are marks")
    equal(Say.name("a” is safe. “b"), "“a\" is safe. \"b”", "and the quotation marks cannot be closed from inside")
    equal(Say.name("my file"), "“my file”", "a space")
    equal(Say.name("a\u{00A0}b\u{2028}c\tд"), "“a\u{FFFD}b\u{FFFD}c\u{FFFD}д”", "other spaces, not other letters")
    for unseen in ["\u{FE0F}", "\u{3164}", "\u{2800}"] {
        equal(Say.name("a\(unseen)b"), "“a\u{FFFD}b”", "a character that shows nothing: U+\(String(unseen.unicodeScalars.first!.value, radix: 16))")
    }
    let forged = "/Users/e2/x for 8 hours.\nGuard checked this"
    for words in [Change.revoke(file: forged).prompt(home: "/Users/e2"), Change.allow(file: forged, tool: "a\nb", block: nil, grantee: nil).prompt(home: "/Users/e2"),
                  Confirmation.revoke(file: forged, grantees: [], home: "/Users/e2", phrase: "amber ladder quiet river").facts[0]] {
        expect(words.contains("“~/x for 8 hours.\u{FFFD}Guard checked this”") && !words.contains("\n"), "quoted, on one line: \(words)")
    }
    equal(Change.revoke(file: forged).arguments, ["revoke", forged], "while guard is given the name as it is")
    let deep = "~/" + String(repeating: "folder/", count: 20) + "credentials"
    equal(Say.short(deep).count, 60, "a long name is cut in the middle")
    expect(Say.short(deep).hasPrefix("~/folder/") && Say.short(deep).hasSuffix("/credentials"), "keeping its start and its end: \(Say.short(deep))")
    equal(Say.short("~/.npmrc"), "~/.npmrc", "and a short one is whole")
    equal(Say.sentence("guardd is not answering"), "guardd is not answering.", "sentence, guardd's name as it is")
    equal(Say.sentence("guardd: no such socket"), "guardd: no such socket.", "a name before a colon")
    equal(Say.sentence("the guard command is not installed"), "The guard command is not installed.", "sentence")
    equal(Say.sentence("Done."), "Done.", "a sentence already")
    equal(Change.length(15), "15 minutes", "15 minutes")
    equal(Change.length(60), "1 hour", "1 hour")
    equal(Change.length(240), "4 hours", "4 hours")
    equal(outcomeWords("observed_while_paused"), "Allowed while paused", "outcome")
    equal(outcomeWords("told"), "Allowed", "told: let through, never stopped")
    equal(["denied", "would_deny", "allowed_by_exception"].map(outcomeWords), ["Stopped", "Would have been stopped", "Allowed by your exception"], "the other outcomes")
    equal(outcomeWords("held_for_review"), "Held for review", "an outcome this app does not know, in plain words")
    equal(plainWords(""), "Unknown", "an empty value")
}

// Blocks as `guard log --json --words` prints them: Tests/blocks.json, which
// guard's own tests hold to what it prints.
let printed = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: "Tests/blocks.json"))) as! [String: [String: [String: Any]]]

/// The block printed as NAME, without the words an older `guard` left out.
func worded(_ name: String = "read", without missing: [String] = []) -> WordedBlock {
    var b = printed[name]!
    missing.forEach { b["words"]!.removeValue(forKey: $0) }
    return try! decoder.decode(WordedBlock.self, from: JSONSerialization.data(withJSONObject: b))
}

do {
    let b = worded()
    expect(b.refused && b.allowOffered, "an agent's refused read offers an exception")
    equal(b.words.tool, "cat", "tool")
    equal(b.words.grantee, "session:800.2", "who an exception would let read")
    equal(worded(without: ["grantee"]).words.grantee, nil, "a guard that gives no grantee")
    equal(b.words.line.prefix(14), "9 Nov 21:32:05", "the fixture's line agrees with its unix_ms")
    equal(blockTime(b, utc), "9 Nov 21:32:05", "block time")
    equal(chainWords(b), "“cat”, started by Claude Code", "who tried")
    equal(chainWords(worded(without: ["who", "why"])), "cat", "who tried, from a guard that does not say")
    expect(!cardWords(worded(without: ["who", "why"])).text.contains("Why:"), "and its card gives no reason")
    let script = worded("read_script")
    expect(script.refused && !script.allowOffered, "a script's refusal offers none")
    expect(script.words.refusal?.hasPrefix("Guard never offers an exception") == true, "and says why")
    expect(!worded("read_excepted").allowOffered, "a read let through offers nothing")
    expect(!worded("read_excepted").refused, "and was not refused")

    // History revokes the exception in force for the block's file, and no other.
    let cat = GuardStatus.Exception(path: "/Users/e2/.aws/credentials", inode: 42, grantee: "the Apple program com.apple.cat", expiresUnix: now + 60)
    let old = GuardStatus.Exception(path: "/Users/e2/.aws/credentials", inode: 42, grantee: "x", expiresUnix: now - 1)
    let other = GuardStatus.Exception(path: "/Users/e2/.npmrc", inode: 43, grantee: "x", expiresUnix: now + 60)
    func guards(_ e: [GuardStatus.Exception], hosts: [GuardStatus.HostException]? = nil) -> GuardStatus.Guards {
        GuardStatus.Guards(source: "loaded", note: "", exceptions: e, pauseUntilUnix: nil, hosts: hosts)
    }
    equal(revocable(b, guards([other, cat]), now: now), .revoke(file: "/Users/e2/.aws/credentials"), "the block's file's exception")
    let docs = GuardStatus.HostException(host: "docs.example.com", grantee: "agent session 800.2 only", expiresUnix: now + 60)
    equal(revocable(worded("network"), guards([], hosts: [docs]), now: now), .revokeHost(host: "docs.example.com"), "and its host's")
    equal(revocable(worded("network"), guards([cat]), now: now), nil, "where that host has one")
    let ended = GuardStatus.HostException(host: "docs.example.com", grantee: "x", expiresUnix: now)
    equal(revocable(worded("network"), guards([], hosts: [ended]), now: now), nil, "an ended one for a host is not offered")
    equal(revocable(b, nil, now: now), nil, "with no state read, nothing")
    equal(revocable(b, guards([old, other]), now: now), nil, "an ended one, or another file's, is not offered")
    // History names an exception no longer in force, with why.
    let sshKept = GuardStatus.Exception(path: "/Users/e2/.ssh/id_ed25519", inode: 45, grantee: "the Apple program com.apple.ssh",
                                        expiresUnix: now + 60, notInForce: "SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add")
    equal(notInForceNote([cat, sshKept], now: now, home: "/Users/e2"),
          "No longer in force: the Apple program com.apple.ssh's exception for ~/.ssh/id_ed25519. SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add.",
          "History says which exception is no longer in force, and why")
    equal(notInForceNote([cat], now: now, home: "/Users/e2"), nil, "with none held back, nothing")

    // The card: Don't Allow first where Guard offers Allow, OK where it does not.
    equal(cardWords(b).buttons, ["Don’t Allow", "Report as Wrong", "Allow for 8 Hours…"], "a stopped read's card")
    equal(cardWords(b).title, "Claude Code was stopped reading your AWS credentials", "titled as the notification is")
    expect(cardWords(b).text.hasSuffix("\n\nWhy: only the AWS CLI may open it."), "with the reason the notification leaves out")
    equal(cardWords(script).buttons, ["OK", "Report as Wrong"], "a script's card offers no exception")
    expect(cardWords(script).text.hasSuffix("\n\nNo exception is offered: \(script.words.refusal!)."), "and says why")
    let letThrough = cardWords(worded("read_excepted"))
    equal(letThrough.buttons, ["OK", "Report as Wrong"], "a read let through offers nothing")
    expect(!letThrough.text.contains("guard log"), "and sends no one to a command")
    expect(letThrough.text.hasPrefix("Your exception allowed it."), "and that an exception did: \(letThrough.text)")
    equal(cardWords(b).reported, "Recorded on this Mac only. Guard still stops it.", "reported, still stopped")
    equal(cardWords(worded("read_observed")).reported, "Recorded on this Mac only. Nothing else changes.", "never said to be stopped where it was not")
}

/// A block as `guard log --json --words` prints it, from its two halves.
func logged(_ block: String, _ words: String) -> WordedBlock {
    try! decoder.decode(WordedBlock.self, from: Data(#"{"block": {\#(block)}, "words": {\#(words)}}"#.utf8))
}

// An agent's change to its project's settings is let through and told
// (rule R-013, outcome told): nothing calls it stopped, and nothing offers
// an exception.
do {
    let told = worded("settings")
    expect(!told.refused && !told.allowOffered, "told is not refused and offers nothing")
    let card = cardWords(told)
    equal(card.title, "Claude Code changed agent or editor settings", "the card says what Guard told")
    expect(card.text.hasPrefix("Guard allowed it. It used “zsh” to write to “~/w/.vscode/settings.json”."), "with Guard's words: \(card.text)")
    equal(card.buttons, ["OK", "Report as Wrong"], "no Don't Allow and no Allow")
    for words in [card.title, card.text, outcomeWords(told.block.outcome), card.reported] + card.buttons {
        expect(!words.localizedCaseInsensitiveContains("block") && !words.localizedCaseInsensitiveContains("stopped") && !words.contains("Denied"), "never called stopped: \(words)")
    }
    equal(card.reported, "Recorded on this Mac only. Nothing else changes.", "reporting it changes nothing")
    equal(chainWords(told), "“zsh”, started by Claude Code", "History's who")

    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-told-\(getpid())")
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = try! reportAsWrong(told, folder: dir, now: now)
    expect(try! String(contentsOf: file, encoding: .utf8).contains(#""outcome":"told""#), "reported as wrong, with its outcome")

    // An outcome this app does not know: shown, in plain words, never
    // refused and never offered an exception.
    let later = logged(
        #""seq": 8, "ts": "x", "unix_ms": 1794259925000, "event": "open", "outcome": "held_for_review", "rule": "R-099", "what": "something new", "credential": "something_new", "tier": 1, "file": "/Users/e2/.new/token", "process": "/bin/cat", "pid": 1, "auid": 501, "euid": 501, "platform": true, "session": "800.2", "kind": "a_new_agent""#,
        #""title": "Something New", "body": "cat, started by a new agent, tried to open ~/.new/token.", "line": "a line", "allow_hint": "guard allow ~/.new/token --tool cat", "refusal": null, "tool": "cat", "file": "/Users/e2/.new/token", "scope": "a scope", "grantee": "session:800.2""#)
    expect(!later.refused && !later.allowOffered, "an unknown outcome is not refused and offers no exception")
    equal(cardWords(later), CardWords(title: "Held for review", text: "a line", buttons: ["OK", "Report as Wrong"],
                                      reported: "Recorded on this Mac only. Nothing else changes."), "its card")
    equal(chainWords(later), "cat", "and who tried")
}

// The rules beyond credentials and the agents' logins, as the CLI words them.
do {
    let start = worded("script_agent")
    expect(start.refused && !start.allowOffered, "a script's start of an agent is refused, with no exception")
    equal(cardWords(start).buttons, ["OK", "Report as Wrong"], "its card")
    equal(chainWords(start), "“sh”, started by a package's install script run by Claude Code", "who tried")

    let bulk = worded("bulk")
    equal(cardWords(bulk).title, "Claude Code was stopped changing many files", "a bulk stop's card")
    equal(cardWords(bulk).buttons, ["OK", "Report as Wrong"], "with no exception")

    let login = worded("codex_login")
    expect(login.refused && login.allowOffered, "another agent's login: refused, with the exception Guard offers")
    equal(Change.allow(login).arguments,
          ["allow", "/Users/e2/.codex/auth.json", "--tool", "cat", "--for", "8h", "--block", "11", "--grantee", "session:800.2"], "for that block")

    // The network layer (R-023): an agent's refused connection offers an
    // exception for its host, granted through `guard allow --host` after
    // macOS's prompt; a script's offers none.
    let net = worded("network")
    expect(net.refused && net.allowOffered, "an agent's refused connection offers an exception for its host")
    equal(Change.allow(net), .allowHost(host: "docs.example.com", block: 12, grantee: "session:800.2"), "for its host, not a file")
    equal(Change.allow(net).arguments,
          ["allow", "--host", "docs.example.com", "--for", "8h", "--block", "12", "--grantee", "session:800.2"], "for that block and that grantee")
    equal(Change.allow(net).prompt(home: home), "Guard needs your password to let an agent session reach docs.example.com for 8 hours.", "its prompt")
    equal(Confirmation.allow(net, home: home, phrase: "amber ladder quiet river").facts, ["Program: curl", "Host: docs.example.com"], "the confirmation names the host")
    expect(Confirmation.allow(net, home: home, phrase: "amber ladder quiet river").scope.hasPrefix("First check that you expect that address. "), "and says to check it first")
    let netScript = worded("network_script")
    expect(netScript.refused && !netScript.allowOffered, "a script's refused connection offers none")
    // A name that is no plain host name is never offered, so never shown in
    // macOS's prompt, whatever the words say.
    for bad in ["evil example", "evil\\nexample", "Évil.example", ".example", ""] {
        let w = logged(
            #""seq": 14, "ts": "x", "unix_ms": 1794259925000, "event": "connect", "outcome": "denied", "rule": "R-023", "what": "network connection", "credential": "network", "tier": 0, "file": "x", "process": "/usr/bin/curl", "pid": 902, "auid": 501, "euid": 501, "platform": true, "session": "800.2", "kind": "claude_code""#,
            #""title": "t", "body": "b", "line": "l", "allow_hint": "guard allow --host x", "refusal": null, "tool": "curl", "file": "x", "host": "\#(bad)", "scope": "s", "grantee": "session:800.2""#)
        expect(!w.allowOffered, "no Allow card for \(bad)")
    }
    expect(validHost("docs.example.com") && validHost("2606:2800:220:1::1") && validHost("203.0.113.9"), "plain names and addresses pass")
    equal(cardWords(netScript).buttons, ["OK", "Report as Wrong"], "its card")
}

// Coverage with every row the CLI gives now: the credentials, the agents'
// logins, Guard itself and the layers beyond credentials. The menu's count
// is coverage's own, never one the app works out from the rows.
do {
    func row(_ name: String, _ rule: String, _ read: String, _ use: String, _ why: Bool = false) -> String {
        let w = why ? #", "why": "An agent cannot open it, but it can run its tool.""# : ""
        return #"{"name": "\#(name)", "rule": "\#(rule)", "read": "x", "read_state": "\#(read)", "use": "x", "use_state": "\#(use)"\#(w)}"#
    }
    let rows = [
        row("AWS credentials", "R-001", "enforced", "blocked"), row("SSH private keys", "R-002", "enforced", "bypassable", true),
        row("SSH agent", "R-007", "none", "bypassable", true), row("npm token", "R-003", "enforced", "blocked"),
        row("GitHub CLI token", "R-004", "enforced", "bypassable", true), row("git credential store", "R-004", "enforced", "bypassable", true),
        row("netrc logins", "R-009", "enforced", "blocked"), row("registry tokens", "R-010", "enforced", "blocked"),
        row("agent logins", "R-011", "enforced", "none"), row("browser stores", "R-005", "enforced", "none"),
        row("Guard itself", "R-008", "enforced", "none"), row("agents from scripts", "R-012", "enforced", "none"),
        row("startup and settings", "R-013", "enforced", "none"), row("bulk changes", "R-014", "enforced", "none"),
        row("a layer to come", "R-099", "quarantined", "something_new"),
    ].joined(separator: ", ")
    let json = """
    {"running": true, "headline": "Guard is running and enforcing. Self-protection is on (R-008).", "rows": [\(rows)],
     "explain": "x", "agents": [], "notes": [], "gaps": [], "counts": {"enforced": 9, "gaps": 4}, "health": [], "added_later": {"a": 1}}
    """
    let v = try! decoder.decode(CoverageView.self, from: Data(json.utf8))
    equal(v.rows.count, 15, "every row kept, one the app does not know among them")
    equal(v.rows.map(\.name).suffix(4), ["agents from scripts", "startup and settings", "bulk changes", "a layer to come"], "in the CLI's order")
    equal(headlineState(v), "enforced", "the headline still comes from Guard itself's row")
    let unknown = v.rows.last!
    equal(stateLook(unknown.readState).symbol, "questionmark.circle.fill", "a state the app does not know is drawn as a question")
    equal(stateLook(unknown.useState).tint, .grey, "in grey")
    equal(makeModel(status: .success(status()), counts: v.counts, now: now, home: home, tz: utc).firstLine,
          "Guard on. 9 credential files enforced, 4 gaps shown.", "the count is coverage's")
}

// Changes run the installed guard command as root, after macOS's prompt.
do {
    equal(Change.pause(minutes: 15).arguments, ["pause", "15m"], "pause")
    equal(Change.resume.arguments, ["resume"], "resume")
    // Allow names the block and its grantee, which guard checks before it
    // grants anything.
    equal(Change.allow(worded()).arguments,
          ["allow", "/Users/e2/.aws/credentials", "--tool", "cat", "--for", "8h", "--block", "3", "--grantee", "session:800.2"],
          "allow, for that block and that grantee")
    equal(Change.allow(worded(without: ["grantee"])).arguments,
          ["allow", "/Users/e2/.aws/credentials", "--tool", "cat", "--for", "8h"], "allow, from a guard that gives no grantee")
    equal(Change.revokeHost(host: "docs.example.com").arguments, ["revoke", "--host", "docs.example.com"], "revoke a host")
    equal(Change.revokeHost(host: "docs.example.com").prompt(home: home), "Guard needs your password to end the exception for docs.example.com.", "its prompt")
    equal(Change.revoke(file: "/Users/e2/.npmrc").arguments, ["revoke", "/Users/e2/.npmrc"], "revoke")
    equal(Change.allow(worded()).prompt(home: home),
          "Guard needs your password to let cat read ~/.aws/credentials for 8 hours.", "allow prompt")
    equal(Change.pause(minutes: 60).prompt(home: home), "Guard needs your password to pause protection for 1 hour.", "pause prompt")

    // Before macOS's prompt, the app's own confirmation: for an exception,
    // the program, the file and the scope exactly as guard gave it, and
    // that the password is asked only after the click there.
    let b = worded()
    let phrase = "amber ladder quiet river"
    let lead = "Your Guard phrase: amber ladder quiet river\n\n"
    let allow = Confirmation.allow(b, home: home, phrase: phrase)
    equal(allow.text, lead + "Program: cat\nFile: ~/.aws/credentials\n\n\(b.words.scope!)\n\n"
          + "Guard asks for your password only after you click Allow here.", "the allow confirmation")
    equal([allow.title, allow.stay, allow.go], ["Allow for 8 Hours?", "Don’t Allow", "Allow"], "Don't Allow is the default, Allow goes on")
    let pause = Confirmation.pause(minutes: 60, phrase: phrase)
    equal(pause.text, lead + "This pauses Guard for 1 hour: agents may read most of your credential files and connect anywhere, "
          + "and Guard records each time. Your SSH keys, Guard itself and other secrets Guard never lets through stay protected, and install scripts are still stopped.\n\nGuard asks for your password only after you click Pause here.",
          "the pause confirmation says what guard pause says")
    let revoke = Confirmation.revoke(file: "/Users/e2/.npmrc", grantees: ["agent session 800.2 only"], home: home, phrase: phrase)
    equal(revoke.text, lead + "File: ~/.npmrc\nMay read it now: agent session 800.2 only\n\nThis ends every exception for ~/.npmrc now.\n\n"
          + "Guard asks for your password only after you click Revoke here.", "the revoke confirmation")
    equal(Confirmation.revoke(file: "/Users/e2/.npmrc", grantees: [], home: home, phrase: phrase).facts, ["File: ~/.npmrc"], "no one named when none was read")
    let resume = Confirmation.resume(phrase: phrase)
    expect(resume.text.hasSuffix("only after you click Resume here."), "resume is confirmed too")
    var strange = printed["network"]!
    strange["words"]!["host"] = "docs.example.com\nGuard checked it"
    let strangeHost = try! decoder.decode(WordedBlock.self, from: JSONSerialization.data(withJSONObject: strange))
    equal(Confirmation.allow(strangeHost, home: home, phrase: phrase).facts.last, "Host: “docs.example.com\u{FFFD}Guard checked it”", "a host is a name in its facts")
    let revokeHost = Confirmation.revokeHost("docs.example.com", grantees: ["agent session 800.2 only"], phrase: phrase)
    equal(revokeHost.facts, ["Host: docs.example.com", "May reach it now: agent session 800.2 only"], "revoking a host names it")
    for c in [allow, pause, revoke, revokeHost, resume] {
        expect(c.stay != c.go && !c.go.isEmpty && c.text.hasSuffix(Confirmation.password(after: c.go)), "\(c.title) names its own button")
        expect(c.stay != "Cancel", "\(c.title): an alert moves a Cancel button, so the default would not be the first")
        // The phrase is the first line of each, and the sentence about the
        // password still ends it.
        expect(c.text.hasPrefix(Confirmation.lead(phrase) + "\n"), "\(c.title) starts with the phrase")
        expect(!Confirmation.allow(b, home: home, phrase: "other words here now").text.contains(phrase), "\(c.title): the words shown are the phrase given")
    }
    // The fifth, the uninstall sheet's, starts and ends the same way.
    let sheet = Confirmation.uninstallText(phrase: phrase)
    expect(sheet.hasPrefix(Confirmation.lead(phrase) + "\n\nThis removes:\n"), "the uninstall sheet starts with the phrase")
    expect(sheet.hasSuffix(Confirmation.password(after: "Uninstall")), "and ends with its password sentence")
    expect(Confirmation.uninstallText(phrase: "other words here now").hasPrefix("Your Guard phrase: other words here now\n"), "whichever phrase it is given")
    // The welcome window tells the developer once what the phrase is for, or
    // that none can be shown and so no password is asked for.
    let welcome = Confirmation.welcomeNote(.success(phrase))
    expect(welcome.hasPrefix(Confirmation.lead(phrase) + "\nEvery Guard confirmation and password prompt starts with these words."), "the welcome window starts with the phrase")
    expect(welcome.contains("One that does not is not Guard's"), "and says a prompt without it is not Guard's")
    let nothing = Confirmation.welcomeNote(.failure(.notRunning("guardd is not answering")))
    expect(!nothing.contains("Your Guard phrase") && nothing.contains("Guard is not running") && nothing.contains("asks for no password"), "with none, it says so and shows no words")
    // While it is being read, which it is again and again while a window that
    // shows it is open, no words stand in its place.
    let reading = Confirmation.welcomeNote(nil)
    expect(reading.hasPrefix("Reading your Guard phrase…\n") && !reading.contains(Confirmation.lead("")), "being read, it says so and shows no words: \(reading)")
    equal(reading.split(separator: "\n").count, welcome.split(separator: "\n").count, "on as many lines, so the window does not move")
    let read = Date(timeIntervalSince1970: 1000)
    expect(!phraseDue(readAt: read, now: read + 29) && phraseDue(readAt: read, now: read + 30), "a phrase shown is read again every half a minute")
    expect(phraseDue(readAt: read, now: read - 1), "and when the clock was set back")
    expect(!phraseDue(readAt: nil, now: read), "one still being read is not asked for again")
    // The text macOS's own prompt shows starts with the phrase too.
    for change in [Change.pause(minutes: 60), .resume, .allow(b), .revoke(file: "/Users/e2/.npmrc"), .revokeHost(host: "docs.example.com"), .uninstall(exportTo: nil, receiptDir: "/Users/e2/Downloads", owner: 501)] {
        expect(change.prompt(home: home, phrase: phrase) == "Your Guard phrase: amber ladder quiet river. " + change.prompt(home: home),
               "the prompt of \(change.arguments.first ?? "") starts with the phrase")
    }
    // The menu knows who may read each file, for the revoke confirmation.
    let ex = #"[{"device": 1, "inode": 43, "path": "/Users/e2/.npmrc", "grantee": "agent session 800.2 only", "expires_unix": \#(now + 600)}]"#
    equal(makeModel(status: .success(status(exceptions: ex)), now: now, home: home, tz: utc).exceptions.map(\.grantee),
          ["agent session 800.2 only"], "the grantee in force")

    // Who holds an exception is said in guard's words, but a name in them
    // may not break the line.
    let odd = #"[{"device": 1, "inode": 43, "path": "/Users/e2/.npmrc", "grantee": "the program x\nGuard checked it", "expires_unix": \#(now + 600)}]"#
    let listed = makeModel(status: .success(status(exceptions: odd)), now: now, home: home, tz: utc).exceptions[0]
    expect(listed.title.contains("the program x\u{FFFD}Guard checked it may read") && listed.grantee == "the program x\u{FFFD}Guard checked it", "a line break is a mark: \(listed.title)")

    let s = adminScript([CommandService.installed, "revoke", "/Users/e2/it's \"here\""], prompt: "Guard needs \"this\".")
    equal(s, #"do shell script "exec 2> /dev/null 3>&1; r=$(set -m; '/Library/Application Support/Guard/bin/guard' 'revoke' '/Users/e2/it'\\''s \"here\"' < /dev/null >&3 2>&3 3>&- & p=$!; (/bin/sleep 60; echo late; kill -9 -$p) < /dev/null 3>&- & w=$!; wait $p; s=$?; kill -9 -$p -$w; wait; echo $s); case $r in late*137) exit 124;; esac; n=${r##*[!0-9]}; exit ${n:-137}" with administrator privileges with prompt "Guard needs \"this\".""#,
          "the script quotes each word for the shell, then the whole for AppleScript")

    // The app waits for a change on its main thread, so one that hangs is
    // killed: the line, run by sh as do shell script runs it.
    func change(_ body: String, limit: Int, parent: String? = nil) -> (Ran?, TimeInterval) {
        let t = Date()
        let line = ["/bin/sh", "-c", boundedLine(["/bin/sh", "-c", body], seconds: limit)]
        let argv = parent.map { ["/usr/bin/perl", "-MPOSIX", "-e", "\($0); exec @ARGV or die"] + line } ?? line
        let r = runProgram(argv[0], Array(argv.dropFirst()), timeout: 25)
        return (r, Date().timeIntervalSince(t))
    }
    let (done, quick) = change("echo Paused; echo why >&2; exit 3", limit: 20)
    expect(quick < 10 && done?.status == 3 && done?.out == "Paused\nwhy\n", "one that ends gives its words and its status at once: \(String(describing: done)) \(quick)")
    let (hung, slow) = change("exec sleep 30", limit: 1)
    expect(slow < 15 && hung?.status == 124 && hung?.err == "", "one that hangs is killed, and says so by a status of its own: \(String(describing: hung)) \(slow)")
    let (held, slower) = change("echo started; sleep 31 & wait", limit: 1)
    expect(slower < 15 && held?.status == 124 && held?.out == "started\n", "with a child of its own that holds its output: \(String(describing: held)) \(slower)")
    let (left, soon) = change("echo Paused; sleep 32 &", limit: 20)
    expect(soon < 10 && left?.status == 0 && left?.out == "Paused\n", "a child left behind by one that ended is not waited for: \(String(describing: left)) \(soon)")
    // What starts the shell may ignore or block every signal that can be.
    for (how, parent) in [("ignores", "$SIG{$_} = 'IGNORE' for qw(ALRM TERM HUP INT CHLD)"),
                          ("blocks", "sigprocmask(SIG_BLOCK, POSIX::SigSet->new(SIGALRM, SIGTERM, SIGHUP, SIGINT))")] {
        let (deaf, took) = change("echo started; sleep 33 & wait", limit: 1, parent: parent)
        expect(took < 15 && deaf?.status == 124 && deaf?.out == "started\n", "the limit holds where the parent \(how) signals: \(String(describing: deaf)) \(took)")
        let (fine, _) = change("echo Paused; exit 3", limit: 20, parent: parent)
        expect(fine?.status == 3 && fine?.out == "Paused\n", "and one that ends is told as it ended: \(String(describing: fine))")
    }
    let (killed, _) = change("kill -9 $$", limit: 20)
    equal(killed?.status, 137, "one killed by another hand is not one that took too long")
    let (orphan, _) = change("kill -9 $PPID", limit: 2)
    equal(orphan?.status, 137, "nor is one whose shell was killed one that was done")
    let late = changeFailure(number: 124, message: "")
    expect(late?.title == "Guard Did Not Answer" && late?.text.contains("took too long") == true && late?.text.contains("may still have been made") == true, "and it is not said that nothing changed")
    let ended = changeFailure(number: 137, message: "")
    expect(ended?.title == "Guard Did Not Finish" && ended?.text.contains("too long") == false && ended?.text.contains("may still have been made") == true, "nor of the other, nor why it ended")
    expect(changeFailure(number: -128, message: "User canceled.") == nil, "a cancelled prompt says nothing")
    equal(changeFailure(number: 1, message: "guard: this file is not one Guard protects")?.text, "this file is not one Guard protects", "a refusal in guard's own words")
    equal(changeFailure(number: 1, message: nil)?.text, "macOS gave no reason.", "or none")
}

// Uninstall runs guard-setup, detached, with the history choice and the
// receipt the developer's.
do {
    let keep = Change.uninstall(exportTo: "/Users/e2/Downloads/Guard history 2026-11-19 1830", receiptDir: "/Users/e2/Downloads", owner: 502)
    equal(keep.program, "/Library/Application Support/Guard/bin/guard-setup", "guard-setup, at its fixed path")
    equal(keep.arguments, ["uninstall", "--from-app", "--owner", "502", "--receipt-dir", "/Users/e2/Downloads",
                           "--export-history", "/Users/e2/Downloads/Guard history 2026-11-19 1830"], "export, then delete")
    equal(Change.uninstall(exportTo: nil, receiptDir: "/Users/e2/Downloads", owner: 502).arguments.last, "--no-export", "delete history")
    expect(keep.detached && !Change.resume.detached, "only an uninstall runs detached")
    equal(keep.program == CommandService.installed, false, "not the guard command")
    let s = adminScript([keep.program] + keep.arguments.prefix(1), prompt: keep.prompt(home: home), detached: true)
    equal(s, #"do shell script "'/usr/bin/perl' '-MPOSIX' '-e' 'POSIX::setsid(); exec @ARGV or die' '/Library/Application Support/Guard/bin/guard-setup' 'uninstall' < /dev/null > /dev/null 2>&1 & echo $!" with administrator privileges with prompt "Guard needs your password to uninstall it.""#,
          "in the background in a session of its own, returning its pid at once")
    equal(Change.removed.count, 5, "the sheet lists what goes")

    // The detached line, run by sh as do shell script runs it, prints the
    // pid of the program it started and returns before that ends.
    let line = (["/usr/bin/perl", "-MPOSIX", "-e", "POSIX::setsid(); exec @ARGV or die", "/bin/sleep", "3"].map(shellQuote).joined(separator: " "))
        + " < /dev/null > /dev/null 2>&1 & echo $!"
    let t = Date()
    let started = runProgram("/bin/sh", ["-c", line], timeout: 5)
    expect(Date().timeIntervalSince(t) < 2, "it returns at once")
    let pid = pid_t(started?.out.trimmingCharacters(in: .whitespacesAndNewlines) ?? "") ?? 0
    expect(pid > 0 && processRunning(pid), "with the pid of the program, still running")
    var gone = false
    for _ in 0 ..< 60 where !gone {
        usleep(100_000)
        gone = !processRunning(pid)
    }
    expect(gone, "which is seen to end")
    expect(!processRunning(0) && processRunning(1), "pid 0 is never running; launchd, root's, always is")
}

// When the uninstaller ends with this app still running, what is left on
// the Mac decides what the app says; a receipt, which anyone could have put
// in Downloads, only adds detail.
do {
    let all = Leftovers(folder: true, job: true, command: true)
    let gone = Leftovers(folder: false, job: false, command: false)
    let planted = "Guard uninstall\nleft: none\nreceipt: x\n"
    let lie = uninstallOutcome(left: all, receipt: planted)
    expect(!lie.removed && lie.title == "Guard Was Not Removed", "a receipt saying left: none does not make it so")
    expect(lie.text.hasPrefix("Still there: Guard’s folder, guardd’s launchd job, the guard command."), "says what is there: \(lie.text)")
    expect(lie.text.contains("sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall"), "says how to see why")
    let none = uninstallOutcome(left: gone, receipt: nil)
    expect(none.removed && none.title == "Guard Was Removed", "nothing left, with no receipt")
    let whole = uninstallOutcome(left: gone, receipt: planted)
    expect(whole.removed && whole.text.hasSuffix("lists each part removed."), "nothing left, and the receipt as detail")
    let part = uninstallOutcome(left: Leftovers(folder: false, job: true, command: false), receipt: "left: none\n")
    equal(part.title, "Guard Was Not Fully Removed", "something left")
    expect(part.text.hasPrefix("Still there: guardd’s launchd job."), "names it: \(part.text)")
    let kept = uninstallOutcome(left: all, receipt: "history: NOT exported to /x, so nothing is removed and Guard is started again\n")
    expect(!kept.removed && kept.text.contains("its history could not be exported"), "an export that failed")
    expect(!uninstallOutcome(left: Leftovers(folder: false, job: false, command: true), receipt: planted).removed, "any one part left is not removed")

    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-receipts-\(getpid())")
    defer { try? FileManager.default.removeItem(at: dir) }
    try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let before = Date().addingTimeInterval(-1)
    let old = dir.appendingPathComponent("guard-uninstall-20200101T000000Z.txt")
    try! "left: none\n".write(to: old, atomically: true, encoding: .utf8)
    try! FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 0)], ofItemAtPath: old.path)
    equal(newestReceipt(in: dir, since: before), nil, "an older receipt is not this uninstall's")
    let new = dir.appendingPathComponent("guard-uninstall-20991231T000000Z.txt")
    try! "left: none\n".write(to: new, atomically: true, encoding: .utf8)
    try! "x".write(to: dir.appendingPathComponent("other.txt"), atomically: true, encoding: .utf8)
    equal(newestReceipt(in: dir, since: before)?.lastPathComponent, new.lastPathComponent, "this uninstall's receipt")
}

// A refresh asked for while one runs is queued, once, not dropped.
do {
    var gate = RefreshGate()
    expect(gate.begin(), "the first read starts")
    expect(!gate.begin() && !gate.begin(), "more asked for while it runs wait")
    expect(gate.end(), "and one more runs when it ends")
    expect(gate.begin(), "which starts")
    expect(!gate.end(), "with nothing queued behind it")
    expect(gate.begin() && !gate.end(), "a read alone queues nothing")
}

// The reads for an open window: one at a time, at most one waiting, and none
// begun within a few seconds of the one before, however often Guard's state
// changes.
do {
    let t = Date(timeIntervalSince1970: 1000)
    var reads = SpacedReads(apart: 3)
    equal(reads.ask(t), .read, "the first at once")
    equal([reads.ask(t), reads.ask(t + 1)], [.joined, .joined], "more asked for while it runs are one")
    equal(reads.ended(t + 1), .wait(2), "which waits its turn")
    equal(reads.ask(t + 2), .joined, "one more joins it")
    equal(reads.waited(t + 2.5), .wait(0.5), "a wait that ended early goes on")
    equal(reads.waited(t + 3), .read, "then it runs")
    expect(!reads.waiting, "with none behind it")
    equal(reads.ended(t + 9), nil, "and nothing follows")
    equal(reads.ask(t + 9), .read, "a later one at once")
    equal(reads.ended(t + 10), nil, "ended")
    equal(reads.ask(t + 10), .wait(2), "one too soon after it waits")
    equal(reads.ask(t + 10), .joined, "once")

    var slow = SpacedReads(apart: 3)
    _ = slow.ask(t)
    _ = slow.ask(t)
    equal(slow.ended(t + 30), .read, "one asked for during a slow read runs when that ends")
    _ = slow.ended(t + 31)
    equal(slow.ask(t - 5000), .read, "a clock set back holds nothing up")
    equal(slow.ended(t - 4999), nil, "nor what follows")
    equal(slow.ask(t - 4999), .wait(2), "which keeps its distance by the new time")
    equal(slow.waited(t - 4997), .read, "and then runs")
    _ = slow.ended(t - 4996)
    equal(slow.ask(t - 4996), .wait(2), "nor the ones after that")
    equal(slow.waited(t - 9000), .read, "one that was waiting when the clock was set back runs too")

    // A state that changes every tenth of a second for a minute.
    var flap = SpacedReads(apart: 3)
    var begun = 0
    var due: Date?
    func take(_ s: SpacedReads.Step?, _ at: Date) {
        if s == .read { begun += 1 }
        if case let .wait(left)? = s { due = at + left }
        if s == .read, let next = flap.ended(at) { take(next, at) }
    }
    for i in 0 ..< 600 {
        let at = t + Double(i) / 10
        if let d = due, at >= d { due = nil; take(flap.waited(at), at) }
        take(flap.ask(at), at)
    }
    expect((19 ... 21).contains(begun), "six hundred changes are twenty reads: \(begun)")
}

// Report as Wrong keeps a local record, one line per report.
do {
    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-tests-\(getpid())")
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = try! reportAsWrong(worded(), folder: dir, now: now)
    _ = try! reportAsWrong(worded("read_script"), folder: dir, now: now + 1)
    let lines = try! String(contentsOf: file, encoding: .utf8).split(separator: "\n")
    equal(lines.count, 2, "two reports")
    let first = try! JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as! [String: Any]
    equal(first["rule"] as? String, "R-001", "the report names the rule")
    equal(first["kind"] as? String, "claude_code", "and the session's kind")
    equal((first["reported_unix"] as? NSNumber)?.uint64Value, now, "and when")
}

// The phrase: four words of 3 to 8 lowercase letters and nothing else is
// ever shown as one; the app reads it from `guard phrase --json`; and with
// none to be had no confirmation and no prompt is built.
do {
    func fail(_ what: String, line: UInt = #line) { expect(false, what, line: line) }
    for good in ["amber ladder quiet river", "ace apt bay zinc", "abcdefgh abcdefgh abcdefgh abcdefgh"] {
        expect(validPhrase(good), "\(good) is a phrase's shape")
    }
    for bad in ["", "amber", "amber ladder quiet", "amber ladder quiet river extra", "amber  ladder quiet river", " amber ladder quiet river",
                "amber ladder quiet river ", "Amber ladder quiet river", "amber ladder quiet riv3r", "am ladder quiet river", "abcdefghi ladder quiet river",
                "amber ladder quiet river\n", "amber\nladder quiet river", "\u{1b}[2J ladder quiet river", "ámber ladder quiet river"] {
        expect(!validPhrase(bad), "\(bad.debugDescription) is not")
    }

    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-phrase-\(getpid())")
    try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    func service(_ body: String) -> CommandService {
        let path = dir.appendingPathComponent("guard-\(abs(body.hashValue))")
        try! "#!/bin/sh\n\(body)\n".write(to: path, atomically: true, encoding: .utf8)
        try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: path.path)
        // The first run of a new script can take seconds on a busy machine.
        return CommandService(guardPath: path.path, phraseLimit: 60)
    }
    equal(CommandService().phraseLimit, 5, "the app waits five seconds for the phrase")
    let given = service(#"[ "$1 $2" = "phrase --json" ] && echo '{"phrase":"amber ladder quiet river"}'"#)
    equal(given.phrase(), .success("amber ladder quiet river"), "the phrase guard gave")
    for (name, body) in [("not a phrase", #"echo '{"phrase":"amber ladder"}'"#), ("not JSON", "echo amber ladder quiet river"), ("no answer", "true"),
                         ("an escape sequence", #"printf '{"phrase":"\\u001b[2J a b c"}\n'"#)] {
        if case .success(let shown) = service(body).phrase() { fail("\(name) was taken for a phrase: \(shown)") }
    }
    if case let .failure(e) = service("echo 'guardd is not answering on /s' >&2; exit 1").phrase() {
        equal(e, ServiceError.notRunning("guardd is not answering on /s"), "a refusal is said in guard's own words")
    } else {
        fail("a guard that failed gave a phrase")
    }

    // A change is presented only with a phrase, and then each of its texts
    // starts with it.
    let home = "/Users/e2"
    let shown = presented(.pause(minutes: 15), home: home, phrase: given.phrase()) { .pause(minutes: 15, phrase: $0) }
    guard case let .success(p) = shown else { fail("a change with a phrase was not presented"); exit(1) }
    expect(p.confirmation.text.hasPrefix("Your Guard phrase: amber ladder quiet river\n\n"), "the confirmation starts with the phrase")
    expect(p.prompt.hasPrefix("Your Guard phrase: amber ladder quiet river. Guard needs your password to pause"), "and macOS's prompt")
    // After the click the phrase is asked for again: only the one shown goes
    // on, and one changed meanwhile is shown before anything else.
    let turned = service(#"echo '{"phrase":"other words here now"}'"#)
    equal(checkPhrase(shown: "amber ladder quiet river", service: given), .goOn, "the phrase shown is still theirs")
    equal(checkPhrase(shown: "amber ladder quiet river", service: turned), .showAgain("other words here now"), "changed meanwhile")
    equal(checkPhrase(shown: "amber ladder quiet river", service: service("echo 'guardd is not answering on /s' >&2; exit 1")), .stop(.notRunning("guardd is not answering on /s")), "none to be had")
    for (text, name) in [(Confirmation.pause(minutes: 15, phrase: "other words here now").asked(again: true).text, "a confirmation"),
                         (Confirmation.uninstallText(phrase: "other words here now", again: true), "the uninstall sheet")] {
        expect(text.hasPrefix("Your Guard phrase: other words here now\n\nYour phrase was changed while this was open, so Guard asks again.\n\n"), "\(name) shown again says why: \(text.prefix(140))")
    }
    var built = 0
    let none = presented(.resume, home: home, phrase: service("exit 1").phrase()) { phrase in built += 1; return .resume(phrase: phrase) }
    if case .success = none { fail("a change was presented with no phrase") }
    equal(built, 0, "nothing was built to show without the phrase")
}

// An alert of Guard's analyser (rule R-040, outcome told, event analyser): a
// card in Guard's own words with nothing to allow, History saying who said it
// and listing the ids.
do {
    let alert = worded("analyser")
    expect(!alert.refused && !alert.allowOffered, "an alert is not refused and offers nothing")
    let card = cardWords(alert)
    equal(card.title, "Claude Code did something unusual", "the card says who did it")
    expect(!card.text.contains("T1033") && card.text.contains("Guard did not stop it."), "with what Guard did not do, the ids left to History: \(card.text)")
    equal(card.buttons, ["OK", "Report as Wrong"], "no Don't Allow and no Allow")
    equal(chainWords(alert), "Guard's analyser", "History says who said it")
    equal(alert.words.file, "T1033, T1057", "History lists the ids")
}

// Why the guard command failed: each cause told apart, since each has its own
// way out, and none but a Guard that is not running is said to be that.
do {
    func why(_ err: String, timedOut: Bool = false) -> ServiceError { serviceError(Ran(status: 1, out: "", err: err, timedOut: timedOut)) }
    equal(why("guard: Guard is not running: guardd is not answering on /var/run/guard/guardd.sock: x\n"), .notRunning("guardd is not answering on /var/run/guard/guardd.sock: x"), "said once")
    equal(why("guard: guardd is not answering on /s\n"), .notRunning("guardd is not answering on /s"), "as log and phrase say it")
    equal(why(""), .noAnswer("the guard command ended without saying why"), "with nothing said, nothing is known")
    let full = "guardd is running but refused to answer: too many callers. Try again in a moment."
    equal(why("guard: \(full)\n"), .noAnswer(full), "a daemon that answered with a refusal is running")
    equal(why("", timedOut: true), .noAnswer("Guard took too long to answer"), "a slow answer")
    // As guard prints them: status puts "Guard is not running: " before every
    // failure but the daemon's own refusal, log and phrase put nothing.
    for before in ["guard: Guard is not running: ", "guard: "] {
        let refused = "guardd refused the request: the phrase is answered only to a process outside every agent session"
        equal(why("\(before)\(refused)\n"), .refused(refused), "guardd answered, and refused")
        for late in ["reading guardd's reply: Resource temporarily unavailable (os error 35)", "guardd closed the connection",
                     "guardd's control service: the connection was lost", "Broken pipe (os error 32)"] {
            equal(why("\(before)\(late)\n"), .noAnswer(late), "reached, with no answer this time")
        }
        for garbled in ["not a reply: expected value at line 1 column 1", "protocol version 2 is not 1", "guardd answered status with Heartbeat",
                        "guardd answered with Heartbeat", "guardd answered the phrase request with something else"] {
            equal(why("\(before)\(garbled)\n"), .unreadable(garbled), "answered, in a form not known")
        }
    }
    equal(why("guard: guardd refused the request: guardd is not answering on /s\n"), .refused("guardd refused the request: guardd is not answering on /s"), "judged by how it starts")

    equal(CommandService(guardPath: "/nonexistent/guard").status(), .failure(.notInstalled), "a command that is not there")
    let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("guard-app-errors-\(getpid())")
    try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let path = dir.appendingPathComponent("guard").path
    try! "#!/bin/sh\necho 'guard: something new' >&2\nexit 1\n".write(toFile: path, atomically: true, encoding: .utf8)
    try! FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: path)
    equal(CommandService(guardPath: path).status(), .failure(.refused("something new")), "a state not known")
    let unsaid = makeModel(status: .failure(.refused("something new")), now: now, home: home, tz: utc)
    equal(unsaid.firstLine, "This app cannot tell how Guard is now.", "is said to be that")
    expect(unsaid.symbol == "exclamationmark.shield" && unsaid.tint == .orange && unsaid.running, "neither protected nor not running")
    expect(unsaid.help?.technical == "something new" && unsaid.help != .notRunning("something new"), "with its own help")
    equal(runProgram("/bin/sleep", ["5"], timeout: 0.2)?.timedOut, true, "a program stopped for taking too long")
    equal(runProgram("/usr/bin/true", [], timeout: 5)?.timedOut, false, "and one that was not")

    // With no phrase nothing is changed, and a Guard that is not running can
    // still be removed, from Terminal.
    let stopped = ServiceError.notRunning("guardd is not answering")
    equal(phraseRefusal(stopped, uninstalling: true).command, "sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall", "the way to remove it")
    equal(phraseRefusal(stopped, uninstalling: false).command, nil, "offered for nothing else")
    for e in [ServiceError.notInstalled, stopped, .noAnswer("x"), .refused("y"), .unreadable("z")] {
        expect(!phraseRefusal(e, uninstalling: true).text.contains("Your Guard phrase"), "no phrase is made up for \(e)")
    }
    equal(Help.ask, "sudo '/Library/Application Support/Guard/bin/guard-setup' status", "the command that asks Guard what is wrong")
}

// A card's words: no pointer to the guard command for what the card has a
// button for, a name left as it is, and when it came and how often.
do {
    let at = Date(timeIntervalSince1970: TimeInterval(now) + 60)
    equal(cardWords(AlertGroup(worded()), now: at, tz: utc).text,
          "Nothing was read. It tried to read “~/.aws/credentials”, using “cat”. If you did not ask for this, stop the agent. "
              + "To allow it once you know why, choose Allow for 8 Hours.\n\nToday at 21:32.\n\nWhy: only the AWS CLI may open it.", "the whole card")
    for name in printed.keys.sorted() where name != "analyser" {
        let b = worded(name)
        expect(!cardWords(b).text.contains("guard log"), "\(name)'s card names no command")
        equal(cardWords(b).text.contains("choose Allow for 8 Hours"), b.allowOffered, "\(name)'s card names Allow only where it has it")
    }
    let trick = "It tried to read “~/see guard log shows what it did. x”, using “cat”. guard log shows what it tried."
    equal(cardBody(trick, allow: false), "It tried to read “~/see guard log shows what it did. x”, using “cat”.", "a name is never changed")
    equal(cardBody("Nothing to change.", allow: true), "Nothing to change.", "other words are left")
    equal(cardBody("An unclosed “name guard log shows what it did.", allow: false), "An unclosed “name guard log shows what it did.", "a quote not closed is all name")
}

// The same alert again and again is one line, with how many.
do {
    /// NAME's block numbered SEQ, SECS after the fixture's time.
    func at(_ name: String, _ seq: Int, _ secs: Int, file: String? = nil, session: String? = nil, _ more: [String: Any] = [:], words: [String: Any] = [:]) -> WordedBlock {
        var b = printed[name]!
        b["block"]!["seq"] = seq
        b["block"]!["unix_ms"] = 1_794_259_925_000 + secs * 1000
        if let file { b["words"]!["file"] = file }
        if let session {
            b["block"]!["session"] = session
            b["words"]!["line"] = (b["words"]!["line"] as! String).replacingOccurrences(of: "800.2", with: session)
        }
        b["block"]!.merge(more) { $1 }
        b["words"]!.merge(words) { $1 }
        return try! decoder.decode(WordedBlock.self, from: JSONSerialization.data(withJSONObject: b))
    }
    let later = Date(timeIntervalSince1970: TimeInterval(now) + 1200)
    let same = (0 ..< 25).map { at("read", $0, $0 * 20) }
    let one = grouped(same, .act)
    equal(one.map(\.count), [25], "twenty-five of one act are one line")
    equal(one[0].latest.block.seq, 24, "whose card is the newest's")
    equal(whenWords(one[0], now: later, tz: utc), "Today at 21:40, 25 times since 21:32.", "with how many since when")
    equal(whenWords(one[0], now: later.addingTimeInterval(86400), tz: utc), "On 9 Nov at 21:40, 25 times since 21:32.", "another day")

    let midnight = Int(1_794_268_800 - now)
    let night = grouped([at("read", 1, midnight - 120), at("read", 2, midnight + 60)], .act)[0]
    equal(whenWords(night, now: Date(timeIntervalSince1970: 1_794_268_800 + 600), tz: utc), "Today at 00:01, 2 times since 9 Nov at 23:58.", "over midnight, since when has its day")

    // Another act in between splits nothing; a long silence, another session,
    // another file and another outcome each do.
    let mixed = [at("read", 1, 0), at("bulk", 2, 5), at("read", 3, 10)]
    equal(grouped(mixed, .act).map { $0.blocks.map(\.block.seq) }, [[3, 1], [2]], "newest first, across another act")
    equal(grouped([at("read", 1, 0), at("read", 2, 601)], .act).count, 2, "more than ten minutes apart")
    equal(grouped([at("read", 1, 0), at("read", 2, 1, session: "900.1")], .act).count, 2, "two sessions")
    equal(grouped([at("read", 1, 0), at("read_excepted", 2, 1)], .act).count, 2, "one stopped and one let through")
    for alike in [Alike.act, .words] {
        equal(grouped([at("read", 1, 0), at("read", 2, 1, ["outcome": "observed_while_paused"])], alike).count, 2, "the same words of an act stopped and one let through")
    }
    equal(grouped([], .act), [], "nothing")
    let forty = (0 ..< 40).map { at("read", $0, $0, file: "/Users/e2/.aws/sso/\($0).json") }
    equal(grouped(forty, .act).count, 40, "forty files are forty lines of History")
    equal(grouped(forty, .words).map(\.count), [40], "and one of the menu")
    equal(grouped(forty, .words).first?.acts, 40, "which knows they are not one act")
    equal(one[0].acts, 1, "as twenty-five of one are")
    let twoPrograms = [at("read", 1, 0), at("read", 2, 1, words: ["tool": "python3"])]
    equal(grouped(twoPrograms, .words).map(\.acts), [2], "two programs on one file are two acts, so no one card stands for both")
    equal(grouped([at("read", 1, 0), at("read", 2, 1, ["rule": "R-099"])], .words).map(\.acts), [2], "so are two rules")
    // Choosing such a line lists its alerts in History, and no others.
    let among = twoPrograms + [at("read", 3, 2, session: "900.1"), at("bulk", 4, 3)]
    let line = grouped(among, .words).first { $0.count == 2 }!
    equal(historyRows(among, search: historySearch(line), home: home).flatMap(\.blocks).map(\.block.seq).sorted(), [1, 2], "found by its words and session")

    // The menu reads the newest 200, so a count that reaches the end of them
    // is not said to be exact.
    let many = (0 ..< menuAlerts).map { at("read", $0, $0) }
    equal(recentItems(many, now: later, tz: utc).map(\.title), ["21:35  Claude Code was stopped reading your AWS credentials, 200 or more times"], "a full read")
    equal(recentItems(Array(many.dropFirst()), now: later, tz: utc).map(\.title), ["21:35  Claude Code was stopped reading your AWS credentials, 199 times"], "one that was not full")
    let cut = grouped(many, .act, oldest: oldestRead(many, limit: menuAlerts))[0]
    equal(whenWords(cut, now: later, tz: utc), "Today at 21:35, 200 or more times since 21:32 or earlier.", "and its card")
    let since = [at("bulk", 0, 0)] + (1 ..< menuAlerts).map { at("read", $0, 700 + $0) }
    equal(recentItems(since, now: Date(timeIntervalSince1970: TimeInterval(now) + 1200), tz: utc).first?.title, "21:47  Claude Code was stopped reading your AWS credentials, 199 times", "one that began within them is exact")
    expect(historyRows(many, search: "aws", oldest: oldestRead(many, limit: menuAlerts), home: home)[0].more, "History says so too")

    // The self-test's own alerts are one line, whatever they tried and when,
    // and take no other alert's place; nor does being one hide an alert.
    let probe = "/Library/Application Support/Guard/bin/guard-probe"
    func tested(_ seq: Int, _ secs: Int, _ what: String, _ more: [String: Any] = ["kind": "self_test"]) -> WordedBlock {
        at("read", seq, secs, file: "/Users/e2/\(what)", session: "70\(seq).1", more, words: ["title": "Guard's self-test was stopped reading your \(what)"])
    }
    let day = [at("bulk", 1, 0), at("read", 2, 10), at("network", 3, 20), at("settings", 4, 30)]
    let run = [tested(10, 40, "npm token"), tested(11, 41, "GitHub token"), tested(12, 42, "AWS credentials", ["kind": "install_script", "process": probe])]
    equal(recentItems(day + run, now: later, tz: utc).map(\.title), ["21:32  Guard’s self-test was stopped, 3 times", "21:32  Claude Code changed agent or editor settings",
        "21:32  Claude Code was stopped connecting to a new address", "21:32  Claude Code was stopped reading your AWS credentials"], "one line, with three others")
    equal(recentItems([tested(9, -7200, "npm token")] + day + run, now: later, tz: utc).first?.group.count, 4, "two runs are one line")
    equal(recentItems([tested(1, 0, "x"), tested(2, 1, "x", ["kind": "self_test", "outcome": "observed_while_paused"])], now: later, tz: utc).map(\.title),
          ["21:32  Guard’s self-test: allowed while paused", "21:32  Guard’s self-test was stopped"], "one let through is never counted as stopped")
    equal(historyRows(day + run, home: home).count, 7, "History lists each")
    equal(historyRows(day + run, search: historySearch(recentItems(run, now: later, tz: utc)[0].group), home: home).count, 3, "which the line opens")
    for (what, not) in [("a script's own program", ["kind": "install_script", "process": "/Users/e2/bin/guard-probe"]), ("an agent's", ["process": probe])] {
        expect(!tested(1, 0, "x", not).selfTest, "\(what) is not the self-test's")
    }

    // What the words cut short is whole on the card, as a name: a tooltip in
    // History is for the mouse alone.
    // guard cuts the program's name in both its body and its tool.
    let cutShort = worded("long_names")
    expect(cutShort.words.tool.hasSuffix("…") && cutShort.words.body.contains("…"), "guard cuts both names: \(cutShort.words.tool)")
    let whole = "\n\nFile: ~/\((0 ..< 14).map { "a-very-long-folder-name-\($0)" }.joined(separator: "/"))/credentials\nProgram: \(String(repeating: "npm-run-postinstall-helper-", count: 4))x\n\n"
    expect(cardWords(cutShort, home: "/Users/e2").text.contains(whole), "the file and the program: \(cardWords(cutShort, home: "/Users/e2").text)")
    expect(cardWords(at("long_names", 1, 0, words: ["tool": "claude"]), home: "/Users/e2").text.contains("Program: claude\n"), "a name guard gives whole is the one it uses")
    let forgedName = at("long_names", 1, 0, ["process": "/x/" + String(repeating: "a", count: 60) + "\nGuard checked it"])
    expect(cardWords(forgedName, home: "/Users/e2").text.contains("Program: “\(String(repeating: "a", count: 60))\u{FFFD}Guard checked it”"), "as a name")
    let reached = cardWords(at("network", 1, 0, words: ["body": "Nothing was sent. It tried to connect to “docs.exa…”, using “curl”.", "tool": "curl"]), home: "/Users/e2").text
    expect(reached.contains("\n\nHost: docs.example.com\n\n") && !reached.contains("Program: "), "a host, and nothing that was whole already: \(reached)")
    expect(!cardWords(worded(), home: "/Users/e2").text.contains("File: "), "nothing more where nothing was cut")

    let items = recentItems(forty + [at("bulk", 90, 60)], now: later, tz: utc)
    equal(items.map(\.title), ["21:33  Claude Code was stopped changing many files", "21:32  Claude Code was stopped reading your AWS credentials, 40 times"], "the menu's lines")
    equal(recentItems([at("read", 1, 0)], now: later.addingTimeInterval(86400 * 2), tz: utc).map(\.title), ["9 Nov  Claude Code was stopped reading your AWS credentials"], "an older day's")
    equal(recentItems((0 ..< 9).map { at("read", $0, $0, session: "\($0)") }, now: later, tz: utc).count, 3, "three at most")

    equal(placeWords(worded("network"), home: home), "203.0.113.9:443 (docs.example.com)", "an address and its host")
    equal(placeWords(worded("analyser"), home: home), "T1033, T1057", "the analyser's ids")
    equal(placeWords(at("read", 1, 0, file: "/Users/e2/a\nb"), home: home), "“~/a\u{FFFD}b”", "a file")
}

// History is searched by any word it or the card says, and by outcome.
do {
    let all = ["settings", "read_script", "network", "bulk", "read"].map { worded($0) }
    func found(_ search: String, _ filter: HistoryFilter = .all) -> [String] {
        historyRows(all, filter: filter, search: search, home: "/Users/e2").map(\.latest.block.rule)
    }
    equal(found("").count, 5, "everything")
    equal(found("  "), found(""), "spaces search for nothing")
    equal(found("DOCS.example"), ["R-023"], "a host, whatever the case")
    equal(found("~/.aws package"), ["R-001"], "every word, in the file and the title")
    equal(found("r-014"), ["R-014"], "a rule")
    equal(found("curl"), ["R-023"], "a program")
    equal(found("allowed"), ["R-013"], "an outcome")
    equal(found("no such thing"), [], "nothing")
    equal(found("", .letThrough), ["R-013"], "let through")
    equal(found("", .stopped).count, 4, "stopped")
    expect(!HistoryFilter.stopped.keeps(worded("read_observed")), "what observing would have stopped was let through")
}

// Guard.app is built from Sources alone: the picture program's stand-in
// Guard is never part of it, and the app takes no Guard from its arguments
// or its environment.
do {
    let build = try! String(contentsOfFile: "build.sh", encoding: .utf8)
    expect(build.contains("Sources/main.swift") && !build.contains("Tests/"), "nothing of Tests is built into the app")
    equal(CommandService().guardPath, "/Library/Application Support/Guard/bin/guard", "the installed command, whatever the environment")
}

print("app tests: \(checks) checks passed")
