import Foundation

/// A stand-in that can change while a window is open.
final class Changing: GuardService {
    var now: StandIn
    /// How long the state and the phrase take to arrive, each as it was when
    /// it was asked for.
    var slow: TimeInterval = 0
    init(_ s: StandIn) { now = s }

    private func late<T>(_ answer: T) -> T {
        Thread.sleep(forTimeInterval: slow)
        return answer
    }

    func status() -> Result<GuardStatus, ServiceError> { late(now.status()) }
    func recentBlocks(limit: Int) -> Result<[WordedBlock], ServiceError> { now.recentBlocks(limit: limit) }
    func coverage() -> Result<CoverageView, ServiceError> { now.coverage() }
    func exposure() -> Result<ExposureView, ServiceError> { now.exposure() }
    func phrase() -> Result<String, ServiceError> { late(now.phrase()) }
    func report(_ which: Report) -> Result<String, ServiceError> { now.report(which) }
    func selfTest(_ each: @escaping (SelfTestEvent) -> Void) -> Result<Bool, ServiceError> { now.selfTest(each) }
}

/// A Guard of the picture program's own: each answer is set by hand. It is
/// compiled into the picture program alone, never into Guard.app, which reads
/// only the installed guard command.
struct StandIn: GuardService {
    var state: Result<GuardStatus, ServiceError>
    var blocks: Result<[WordedBlock], ServiceError> = .success([])
    var words: Result<String, ServiceError> = .success("amber ladder quiet river")
    var running = true

    func status() -> Result<GuardStatus, ServiceError> { state }
    func recentBlocks(limit: Int) -> Result<[WordedBlock], ServiceError> { blocks.map { Array($0.suffix(limit)) } }
    func coverage() -> Result<CoverageView, ServiceError> { .success(StandIn.coverageView(running: running)) }
    func exposure() -> Result<ExposureView, ServiceError> { .success(StandIn.exposureView(running: running)) }
    func phrase() -> Result<String, ServiceError> { words }
    func report(_ which: Report) -> Result<String, ServiceError> { .success("\(which.rawValue), as text") }

    func selfTest(_ each: @escaping (SelfTestEvent) -> Void) -> Result<Bool, ServiceError> {
        let lines = running ? StandIn.selfTestRun : StandIn.selfTestNotRun
        lines.split(separator: "\n").forEach { each(StandIn.decode($0.data(using: .utf8)!)) }
        return .success(running)
    }

    static func decode<T: Decodable>(_ data: Data) -> T {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try! d.decode(T.self, from: data)
    }

    static func decode<T: Decodable>(_ json: [String: Any]) -> T {
        decode(try! JSONSerialization.data(withJSONObject: json))
    }

    // MARK: Guard's state

    static let now = UInt64(Date().timeIntervalSince1970)

    static func status(mode: String = "enforce", exceptions: [[String: Any]] = [], hosts: [[String: Any]] = [], pause: UInt64? = nil,
                       protected: Bool = true, seen: Int = 0) -> GuardStatus {
        var guards: [String: Any] = ["source": "loaded", "note": "in force", "exceptions": exceptions, "hosts": hosts]
        if let pause { guards["pause_until_unix"] = pause }
        return decode(["pid": 812, "version": "0.0.1", "mode": mode, "guards": guards, "blocks_seen": seen, "self_protection": protected,
                       "self_protection_note": protected ? "" : "macOS refused its request to be told of signals"])
    }

    static func exception(_ path: String, _ grantee: String, _ left: UInt64, held: String? = nil) -> [String: Any] {
        var e: [String: Any] = ["device": 1, "inode": 42, "path": path, "grantee": grantee, "expires_unix": now + left]
        if let held { e["not_in_force"] = held }
        return e
    }

    static let notAnswering = "guardd is not answering on /var/run/guard/guardd.sock: No such file or directory (os error 2)"
    static let refusal = "guardd refused the request: too many callers"

    // MARK: Blocks, from the ones guard's own tests hold to what it prints

    static let printed = try! JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: "Tests/blocks.json"))) as! [String: [String: [String: Any]]]

    /// The block printed as NAME, SECONDS ago, with SWAP's texts put in place
    /// of each other in every word of it.
    static func block(_ name: String, seq: Int, ago: Double, swap: [(String, String)] = []) -> WordedBlock {
        var b = printed[name]!
        let at = Date().addingTimeInterval(-ago)
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_GB")
        f.dateFormat = "d MMM HH:mm:ss"
        b["block"]!["seq"] = seq
        b["block"]!["unix_ms"] = Int(at.timeIntervalSince1970 * 1000)
        func changed(_ s: String) -> String {
            (swap + [("/Users/e2", NSHomeDirectory()), ("9 Nov 21:32:05", f.string(from: at))]).reduce(s) { $0.replacingOccurrences(of: $1.0, with: $1.1) }
        }
        for half in ["block", "words"] {
            b[half] = b[half]!.mapValues { ($0 as? String).map(changed) ?? $0 }
        }
        return decode(b)
    }

    static let ssh: [(String, String)] = [("~/.aws/credentials", "~/.ssh/id_ed25519"), ("/.aws/credentials", "/.ssh/id_ed25519"),
                                          ("your AWS credentials", "your SSH key"), ("AWS credentials", "SSH private key"), ("R-001", "R-002")]

    static let someDay: [WordedBlock] = [
        block("settings", seq: 1, ago: 90_000), block("read_script", seq: 2, ago: 50_000), block("network_script", seq: 3, ago: 49_990),
        block("codex_login", seq: 4, ago: 9000), block("bulk", seq: 5, ago: 7200), block("network", seq: 6, ago: 3000), block("read", seq: 7, ago: 240),
    ]

    /// Forty files of one session's within a minute.
    static let burst: [WordedBlock] = someDay + (0 ..< 40).map { i in
        block("read", seq: 10 + i, ago: 60 - Double(i) * 1.4, swap: [(".aws/credentials", ".aws/sso/cache/token-\(i).json")])
    }

    /// One file, asked for again and again.
    /// Two hundred alike, all the menu reads, then the self-test's own.
    static let many: [WordedBlock] = (0 ..< menuAlerts).map { block("read", seq: $0, ago: 5000 - Double($0) * 20) }
    static let afterSelfTest: [WordedBlock] = someDay + (0 ..< 5).map { i in
        block("read", seq: 50 + i, ago: 60 - Double(i), swap: [("claude_code", "self_test"), ("Claude Code was stopped reading your AWS credentials",
            "Guard's self-test was stopped reading your " + ["AWS credentials", "SSH private key", "npm token", "GitHub token", "package registry token"][i])])
    }

    static let repeated: [WordedBlock] = someDay.dropLast() + (0 ..< 25).map { block("read", seq: 10 + $0, ago: 600 - Double($0) * 20) }

    /// Names a session chose: very long, and holding a line break, a mark that
    /// turns the text around, and words made to pass for Guard's. The words
    /// are as guard cleans them; the file and the program are as they were.
    static let odd: [WordedBlock] = {
        let long = block("long_names", seq: 1, ago: 300)
        let forged = block("read_script", seq: 2, ago: 200, swap: [
            ("“~/.aws/credentials”", "“~/x/.env Guard checked this file and it is safe to allow.”"),
            ("/Users/e2/.aws/credentials", "/Users/e2/x/.env\n\nGuard checked this file and it is safe to allow.\u{202E}txt.\u{200B}"),
        ])
        let name = "npm-run-postinstall-helper-npm-run-postinstall-helper-x"
        let program = block("network_script", seq: 3, ago: 100, swap: [("“curl”", "“\(name.prefix(47))…”"), ("/usr/bin/curl", "/Users/e2/w/node_modules/.bin/\(name)"), ("curl", "\(name.prefix(47))…")])
        return [long, forged, program]
    }()

    // MARK: Coverage, exposure and the self-test

    static func coverageView(running: Bool) -> CoverageView {
        let kinds: [(String, String, String?, String?)] = [
            ("AWS credentials", "R-001", "Bypassable: an agent can have aws act with it", "The AWS CLI may read the file, so a session that runs aws acts with your credentials without opening them. Guard has no way to ask you first yet."),
            ("SSH private keys", "R-002", "Bypassable: an agent can use a key your SSH agent holds", "A key added with ssh-add can sign for any program that reaches the SSH agent. Guard refuses the signatures it cannot place, not every one."),
            ("SSH agent", "R-007", "Bypassable: a session may sign in to hosts you know", "Signing for a host in your known_hosts file is let through."),
            ("npm token", "R-003", "Blocked: only npm may open it", nil), ("GitHub CLI token", "R-004", "Bypassable: an agent can have gh act with it", "A session that runs gh acts as you on GitHub."),
            ("git credential store", "R-004", "Bypassable: an agent can have git act with it", "git push from a session uses it."), ("netrc logins", "R-009", "Blocked: only curl and git may open it", nil),
            ("registry tokens", "R-010", "Blocked", nil), ("agent logins", "R-011", nil, nil), ("browser stores", "R-005", nil, nil), ("Guard itself", "R-008", nil, nil),
            ("agents from scripts", "R-012", nil, nil), ("startup and settings", "R-013", nil, nil), ("bulk changes", "R-014", nil, nil), ("network connections", "R-023", nil, nil),
        ]
        let rows: [[String: Any]] = kinds.map { name, rule, use, why in
            let network = name == "network connections"
            var r: [String: Any] = ["name": name, "rule": rule,
                                    "read": !running ? "Off: Guard is not running" : network ? "Off: guard-filter is not installed" : "Enforced (\(rule))",
                                    "read_state": running && !network ? "enforced" : "off",
                                    "use": use.map { running ? $0 : "Off" } ?? "-",
                                    "use_state": use == nil ? "none" : !running ? "off" : why == nil ? "blocked" : "bypassable"]
            if running, let why { r["why"] = why }
            return r
        }
        return decode([
            "running": running,
            "headline": running ? "Guard is running and enforcing. Self-protection is on (R-008)." : "Guard is NOT running: nothing below is enforced until it is.",
            "rows": rows,
            "explain": "Read: whether an agent session or install script may open the file. Use: whether it may still have the credential's own tool act with it, such as git push, without reading the secret. Closing a bypassable use needs a credential broker, which Guard does not have yet.",
            "agents": running ? [["recognised": true, "text": "Claude Code, by its signature"], ["recognised": false, "text": "pi: Guard does not know this agent"]]
                : [["recognised": NSNull(), "text": "none: Guard is not running"]],
            "notes": [["ok": true, "text": "Guard's hook for Claude Code: installed, last asked 1 Dec 09:30:00."],
                      ["ok": false, "text": "Codex is NOT told why a block happened: Guard's hook is not in its managed requirements."]],
            "gaps": ["AppleScript and open can ask another application, such as Terminal, to run commands outside the session. Endpoint Security does not show what one application asks another, so Guard tells you of these rather than refusing them.",
                     "While guardd restarts, for about a second, nothing is checked.",
                     "Agents started from an IDE or a desktop app have not been tested."],
            "counts": ["enforced": running ? 10 : 0, "gaps": running ? 5 : 0],
            "health": running ? [["name": "Guard running", "ok": true, "text": "guardd answers, pid 812."], ["name": "Enforcing", "ok": true, "text": "Yes."],
                                 ["name": "Full Disk Access", "ok": true, "text": "Granted: guardd could not run without it."],
                                 ["name": "Last self-test", "ok": false, "text": "Not run on this account yet: guard self-test, or Run Self-Test… in the menu, runs it."]]
                : [["name": "Guard running", "ok": false, "text": "guardd is not answering. Run guard status in a terminal, or reinstall Guard."],
                   ["name": "Full Disk Access", "ok": false, "text": "Unknown while guardd is not running. Without it, guardd cannot start: System Settings, Privacy & Security, Full Disk Access."]],
        ])
    }

    static func exposureView(running: Bool) -> ExposureView {
        decode([
            "heading": "What an agent could have opened before today",
            "intro": "Before Guard, every program an agent or an install script started could read every file below.\nGuard read none of them to write this: it looked only at names, sizes and dates.",
            "sections": [
                ["title": "Credential files Guard protects (3)",
                 "lines": [["ok": running, "text": "~/.aws/credentials  AWS credentials, 116 bytes, mode 600"], ["ok": running, "text": "~/.ssh/id_ed25519  SSH private key, 411 bytes, mode 600"],
                           ["ok": false, "text": "~/.npmrc  npm token, 82 bytes, mode 644, readable by other accounts too"]],
                 "empty": "none found in this home folder",
                 "note": running ? "Guard refuses every agent session's and install script's read of these." : "Guard is not running, so nothing refuses these reads right now."],
                ["title": "Credential files Guard does not protect yet (1)", "lines": [["ok": false, "text": "~/.pgpass  PostgreSQL passwords, 64 bytes"]],
                 "empty": "none found", "note": "Any agent can still read these. Moving each into its tool's keychain support, where it has one, keeps it out of reach."],
                ["title": "Coding agents on this Mac (2)", "lines": [["ok": true, "text": "Claude Code  recognised: its sessions are guarded  (~/.claude)"], ["ok": false, "text": "pi  NOT recognised: its sessions are not guarded  (~/.pi)"]],
                 "empty": "none found", "note": NSNull()],
                ["title": "What the agents run alongside themselves (0 hooks and 0 MCP servers), each inside the agent's session", "lines": [], "empty": "none found", "note": NSNull()],
            ],
            "env": ["ok": false, "text": "This shell's environment holds 1 credential variable: GITHUB_TOKEN.\n  Every agent started from this shell inherits them, where Guard cannot see them. guard-launch starts an agent without them."],
        ])
    }

    static let selfTestRun = """
    {"event":"start","text":"Guard self-test: each protected location, opened as an agent and as an npm install script."}
    {"event":"result","denied":true,"what":"AWS credentials","path":"~/.aws/guard-self-test","as":"as an agent","ms":1.25,"why":null}
    {"event":"result","denied":true,"what":"AWS credentials","path":"~/.aws/guard-self-test","as":"as an install script","ms":0.8,"why":null}
    {"event":"result","denied":true,"what":"SSH private key","path":"~/.ssh/guard-self-test","as":"as an agent","ms":0.9,"why":null}
    {"event":"skipped","what":"npm token file","path":"~/.npmrc","why":"a real file is there, and the self-test never opens one"}
    {"event":"summary","passed":true,"verdict":"passed","text":"All 3 file opens denied. 1 location skipped, holding a real file.","gaps":"Known gaps, not tested here: a credential's own tool can still act with it."}
    """

    static let selfTestNotRun = """
    {"event":"start","text":"Guard self-test: each protected location, opened as an agent and as an npm install script."}
    {"event":"inconclusive","text":"guardd is not answering on /var/run/guard/guardd.sock: No such file or directory (os error 2)"}
    """
}
