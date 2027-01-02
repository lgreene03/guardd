import Foundation

/// Guard's state as `guard status --json` gives it: the fields the app uses.
struct GuardStatus: Decodable, Equatable {
    struct Exception: Decodable, Equatable {
        let path: String?
        let inode: UInt64
        /// Who may read, in words: "the Apple program com.apple.cat".
        let grantee: String
        let expiresUnix: UInt64
        /// Why Guard holds this exception back, though the guards file
        /// still has it: one for an SSH key is never applied. Nil for one in
        /// force.
        var notInForce: String? = nil
    }

    /// An exception to reach a host (R-023). An older guardd gives none.
    struct HostException: Decodable, Equatable {
        let host: String
        let grantee: String
        let expiresUnix: UInt64
    }

    struct Guards: Decodable, Equatable {
        let source: String
        let note: String
        let exceptions: [Exception]
        let pauseUntilUnix: UInt64?
        var hosts: [HostException]? = nil
    }

    let pid: UInt32
    let version: String
    /// enforce or observe.
    let mode: String
    let guards: Guards
    let blocksSeen: UInt64
    let selfProtection: Bool?
    let selfProtectionNote: String?
}

/// One block, and what Guard says of it (`guard log --json --words`). The
/// words come from the guard command, so they live in one place.
struct WordedBlock: Decodable, Equatable {
    struct Block: Decodable, Equatable {
        let seq: UInt64
        let unixMs: UInt64
        let event: String
        /// denied, would_deny, allowed_by_exception, observed_while_paused
        /// or told (let through, and told to the developer). Any other is
        /// shown in plain words and treated as not refused.
        let outcome: String
        let rule: String
        let what: String
        let credential: String
        let tier: UInt8
        let file: String
        let process: String
        let session: String
        let kind: String
    }

    struct Words: Decodable, Equatable {
        let title: String
        let body: String
        let line: String
        /// The command that would let it through, when Guard offers one.
        let allowHint: String?
        /// Why no exception is offered, when none is.
        let refusal: String?
        let tool: String
        let file: String
        /// What an exception would cover, said before it is granted.
        let scope: String?
        /// Who an exception would let read, in the form `guard allow
        /// --grantee` takes: present whenever an exception is offered.
        let grantee: String?
        /// For a network refusal (R-023): the host an exception would let
        /// the session reach, which `guard allow --host` takes.
        let host: String?
        /// Who did it, as the title names them.
        let who: String?
        /// Why Guard stopped it, which the alert leaves out.
        let why: String?
    }

    let block: Block
    let words: Words

    /// Made by Guard's self-test, by what `guard` itself tells it by: its
    /// kind of session, or its program for the run as an install script. A
    /// session can start that program too, so this never leaves an alert out.
    var selfTest: Bool {
        block.kind == "self_test" || (block.kind == "install_script" && block.process == "/Library/Application Support/Guard/bin/guard-probe")
    }

    var date: Date { Date(timeIntervalSince1970: TimeInterval(block.unixMs) / 1000) }

    var refused: Bool { block.outcome == "denied" || block.outcome == "would_deny" }
    /// Guard offers an exception for this one (never for a script or Tier 0),
    /// and for a host only one that is a plain host name or address, which
    /// alone is ever shown in macOS's prompt.
    var allowOffered: Bool {
        block.outcome == "denied" && words.allowHint != nil && words.scope != nil && (words.host.map(validHost) ?? true)
    }
}

/// Whether HOST is a plain host name or address, as `guard` checks one
/// (`control::guardfile::valid_host`): lower-case letters, digits, dots and
/// hyphens, or an address's digits, dots and colons, with no leading or
/// final dot.
func validHost(_ host: String) -> Bool {
    let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789.-:")
    return !host.isEmpty && host.count <= 253 && !host.hasPrefix(".") && !host.hasSuffix(".") && host.allSatisfy { allowed.contains($0) }
}

/// The coverage view as data (`guard coverage --json`): the same view the
/// command prints, so the app and the terminal say the same.
struct CoverageView: Decodable, Equatable {
    struct Row: Decodable, Equatable {
        let name: String
        let rule: String
        let read: String
        /// enforced, bypassable, blocked, paused, observe, off, unknown or
        /// none; any other is drawn with a question mark (stateLook).
        let readState: String
        let use: String
        let useState: String
        /// For a bypassable use: how an agent can still use it.
        let why: String?
    }

    struct AgentLine: Decodable, Equatable {
        let recognised: Bool?
        let text: String
    }

    struct Note: Decodable, Equatable {
        let ok: Bool?
        let text: String
    }

    struct Counts: Decodable, Equatable {
        let enforced: Int
        let gaps: Int
    }

    struct Health: Decodable, Equatable {
        let name: String
        let ok: Bool
        let text: String
    }

    let running: Bool
    let headline: String
    let rows: [Row]
    let explain: String
    let agents: [AgentLine]
    let notes: [Note]
    let gaps: [String]
    let counts: Counts
    let health: [Health]
}

/// The exposure report as data (`guard exposure --json`): what an agent
/// could have opened before today. Names, sizes and dates only.
struct ExposureView: Decodable, Equatable {
    struct Line: Decodable, Equatable {
        let ok: Bool?
        let text: String
    }

    struct Section: Decodable, Equatable {
        let title: String
        let lines: [Line]
        let empty: String?
        let note: String?
    }

    let heading: String
    let intro: String
    let sections: [Section]
    let env: Line
}

/// One event of `guard self-test --json`, as it is known.
struct SelfTestEvent: Decodable, Equatable {
    /// start, not_enforced, skipped, result or summary.
    let event: String
    let text: String?
    let what: String?
    let path: String?
    let why: String?
    let denied: Bool?
    /// "as an agent" or "as an install script".
    let label: String?
    let ms: Double?
    let passed: Bool?
    let gaps: String?

    enum CodingKeys: String, CodingKey {
        case event, text, what, path, why, denied, ms, passed, gaps
        case label = "as"
    }
}

enum ServiceError: Error, Equatable {
    /// The guard command is not there.
    case notInstalled
    /// Nothing answers where guardd listens.
    case notRunning(String)
    /// Guard is there and gave no answer this time: it took too long, or said
    /// it could not answer yet. Never said to be not running.
    case noAnswer(String)
    /// Guard would not do what was asked, or failed in words this app does
    /// not know: its own words.
    case refused(String)
    /// The command answered, but not in a form the app can read.
    case unreadable(String)

    var words: String {
        switch self {
        case .notInstalled: "the guard command is not installed"
        case let .notRunning(why), let .noAnswer(why), let .refused(why), let .unreadable(why): why
        }
    }

    /// The same for a person, with no socket or program named where the
    /// cause says nothing they can use.
    var plain: String {
        switch self {
        case .notInstalled: "Guard is not installed"
        case .notRunning: "Guard is not running"
        case .noAnswer, .refused, .unreadable: words
        }
    }
}

/// Why the guard command failed, from how it ended and what it said. Its
/// status says "Guard is not running" before nearly every failure, a daemon
/// that answered with an error among them, so only what follows is judged,
/// and only a daemon nothing reached is said not to be running.
func serviceError(_ r: Ran) -> ServiceError {
    if r.timedOut { return .noAnswer("Guard took too long to answer") }
    if r.tooMuch { return .unreadable("Guard gave more than this app reads") }
    var why = firstLine(r.err)
    let prefix = "Guard is not running: "
    if why.hasPrefix(prefix) { why = String(why.dropFirst(prefix.count)) }
    if why.isEmpty { return .noAnswer("the guard command ended without saying why") }
    func starts(_ with: String...) -> Bool { with.contains { why.hasPrefix($0) } }
    if starts("guardd is not answering") { return .notRunning(why) }
    if starts("guardd refused the request: ") { return .refused(why) }
    if starts("not a reply: ", "protocol version ", "guardd answered ") { return .unreadable(why) }
    // The connection broke or ran out of time, once with nothing but the
    // system's own words for it.
    if starts("guardd is running but refused to answer", "reading guardd's reply: ", "guardd closed the connection", "guardd's control service: ")
        || why.range(of: #"\(os error \d+\)$"#, options: .regularExpression) != nil { return .noAnswer(why) }
    return .refused(why)
}

/// The reports the guard command prints, copied as they are.
enum Report: String {
    case coverage
    case exposure
}

/// What the app reads from Guard, behind one narrow surface, so another
/// channel can replace the guard command. Reading changes nothing Guard
/// enforces.
protocol GuardService {
    func status() -> Result<GuardStatus, ServiceError>
    func recentBlocks(limit: Int) -> Result<[WordedBlock], ServiceError>
    func coverage() -> Result<CoverageView, ServiceError>
    func exposure() -> Result<ExposureView, ServiceError>
    /// Run the self-test, handing each event over as it is known; true if
    /// every open was denied.
    func selfTest(_ each: @escaping (SelfTestEvent) -> Void) -> Result<Bool, ServiceError>
    func report(_ which: Report) -> Result<String, ServiceError>
    /// The phrase guardd keeps for this account: four words, which only a
    /// program outside every agent session is told.
    func phrase() -> Result<String, ServiceError>
}

/// Whether S is a phrase's shape: four words of 3 to 8 lowercase letters,
/// one space between each. Nothing else is ever shown as the phrase.
func validPhrase(_ s: String) -> Bool {
    let words = s.split(separator: " ", omittingEmptySubsequences: false)
    return words.count == 4 && words.allSatisfy { w in
        (3 ... 8).contains(w.utf8.count) && w.utf8.allSatisfy { $0 >= 0x61 && $0 <= 0x7A }
    }
}

/// What `guard phrase --json` prints.
struct PhraseReply: Decodable, Equatable {
    let phrase: String
}

/// What a program printed, and how it ended.
struct Ran {
    let status: Int32
    let out: String
    let err: String
    /// Whether it was stopped for taking too long.
    var timedOut = false
    /// Whether it was stopped for printing more than the app takes.
    var tooMuch = false
}

/// The most taken from one run, many times what the longest answer holds:
/// a program that never stops printing is stopped, rather than kept.
let mostOutput = 16 << 20

/// Run F on the main thread, even while a dialog is up: what is given to the
/// main queue waits until a dialog opened from that queue is closed. For what
/// only redraws; what opens a dialog goes by the queue, one after another.
func onMain(_ f: @escaping () -> Void) {
    RunLoop.main.perform(inModes: [.common], block: f)
    CFRunLoopWakeUp(CFRunLoopGetMain())
}

/// What a pipe has delivered so far, read as it arrives, so a long report
/// cannot fill the pipe and stall the program.
private final class PipeReader {
    private let handle: FileHandle
    private let lock = NSLock()
    private var data = Data()
    private var ended = false
    private var overfull = false
    private let done: DispatchGroup
    private let most: Int
    /// Given each line as it is known, and where in DATA the next starts.
    private let line: ((Data) -> Void)?
    private var next = 0
    /// Called once more than MOST has come.
    var full: () -> Void = {}

    init(_ pipe: Pipe, _ done: DispatchGroup, most: Int, line: ((Data) -> Void)? = nil) {
        handle = pipe.fileHandleForReading
        self.done = done
        self.most = most
        self.line = line
        done.enter()
        handle.readabilityHandler = { [weak self] h in
            let chunk = h.availableData
            if chunk.isEmpty { self?.finish() } else { self?.append(chunk) }
        }
    }

    private func append(_ chunk: Data) {
        lock.lock()
        let over = !ended && data.count + chunk.count > most
        if over { overfull = true } else if !ended {
            let from = data.count
            data.append(chunk)
            if line != nil {
                while let end = data[max(next, from)...].firstIndex(of: 0x0A) { give(upTo: end) }
            }
        }
        lock.unlock()
        if over { full() }
    }

    private func give(upTo end: Int) {
        if end > next { line?(data.subdata(in: next ..< end)) }
        next = end + 1
    }

    var tooMuch: Bool {
        lock.lock()
        defer { lock.unlock() }
        return overfull
    }

    /// At the end of the output, or when it is no longer waited for: a
    /// grandchild can hold the pipe open long after the program has gone.
    func finish() {
        lock.lock()
        let first = !ended
        ended = true
        if first { give(upTo: data.count) }
        lock.unlock()
        guard first else { return }
        handle.readabilityHandler = nil
        done.leave()
    }

    var text: String {
        lock.lock()
        defer { lock.unlock() }
        return String(decoding: data, as: UTF8.self)
    }
}

/// Run PATH with ARGS, no input, and collect what it prints. After TIMEOUT
/// seconds it is stopped, killed if it does not stop, and what it printed so
/// far is returned with status -1 if it is still running: the wait is
/// bounded whatever the program or its children do. It is stopped the same
/// way once it has printed more than MOST. Nil if it could not start.
/// SEARCHPATH, when given, replaces the environment's PATH; LINE is given
/// each line of its output, but an empty one, as it comes.
func runProgram(_ path: String, _ args: [String], timeout: TimeInterval, searchPath: String? = nil, most: Int = mostOutput, line: ((Data) -> Void)? = nil) -> Ran? {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    if let searchPath {
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = searchPath
        p.environment = env
    }
    let out = Pipe()
    let err = Pipe()
    p.standardOutput = out
    p.standardError = err
    p.standardInput = FileHandle.nullDevice
    let done = DispatchGroup()
    let o = PipeReader(out, done, most: most, line: line)
    let e = PipeReader(err, done, most: most)
    o.full = { [weak o, weak e] in o?.finish(); e?.finish() }
    e.full = o.full
    do {
        try p.run()
    } catch {
        o.finish()
        e.finish()
        return nil
    }
    func exited(by deadline: Date) -> Bool {
        while p.isRunning, Date() < deadline { usleep(10000) }
        return !p.isRunning
    }
    let deadline = Date().addingTimeInterval(timeout)
    let ended = done.wait(timeout: .now() + timeout) == .success
    let tooMuch = o.tooMuch || e.tooMuch
    let inTime = ended && !tooMuch && exited(by: deadline)
    if !inTime {
        p.terminate()
        if !exited(by: Date().addingTimeInterval(2)) {
            kill(p.processIdentifier, SIGKILL)
            _ = exited(by: Date().addingTimeInterval(2))
        }
        // Whatever still holds the pipes is not waited for.
        _ = done.wait(timeout: .now() + 0.5)
    }
    o.finish()
    e.finish()
    return Ran(status: p.isRunning ? -1 : p.terminationStatus, out: o.text, err: e.text, timedOut: !inTime && !tooMuch, tooMuch: tooMuch)
}

/// A value worked out once, on first use, from whichever thread asks first.
final class Once<T> {
    private let lock = NSLock()
    private var value: T?
    private let make: () -> T

    init(_ make: @escaping () -> T) { self.make = make }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        if let value { return value }
        let v = make()
        value = v
        return v
    }
}

private func firstLine(_ s: String) -> String {
    let line = s.split(separator: "\n", omittingEmptySubsequences: true).first.map(String.init) ?? ""
    return line.hasPrefix("guard: ") ? String(line.dropFirst(7)) : line
}

/// The PATH the developer's own shell has, which coverage needs: whether
/// `aws` or `gh` is the build Guard binds depends on which one a session
/// would run, and an app started by launchd has only launchd's short PATH.
/// The login shell is asked, with a time limit; if it does not answer, the
/// usual tool folders are added to what launchd gave.
func developerSearchPath(shell: String? = ProcessInfo.processInfo.environment["SHELL"], timeout: TimeInterval = 5) -> String {
    let base = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"
    let fallback = mergedPath(["/opt/homebrew/bin", "/usr/local/bin"], base)
    let sh = shell.flatMap { $0.hasPrefix("/") ? $0 : nil } ?? "/bin/zsh"
    guard let r = runProgram(sh, ["-l", "-c", "printf '%s' \"$PATH\""], timeout: timeout), r.status == 0 else { return fallback }
    let path = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
    return path.hasPrefix("/") && !path.contains("\n") ? path : fallback
}

/// FIRST's folders, then BASE's, each once.
func mergedPath(_ first: [String], _ base: String) -> String {
    var seen = Set<String>()
    return (first + base.split(separator: ":").map(String.init)).filter { !$0.isEmpty && seen.insert($0).inserted }.joined(separator: ":")
}

/// Guard read through the installed guard command.
struct CommandService: GuardService {
    /// Where guard-setup installs it (control::paths::GUARD). Always this
    /// path: the same program runs as root for a change, so it is never
    /// taken from the environment.
    static let installed = "/Library/Application Support/Guard/bin/guard"

    let guardPath: String
    /// A self-test that has not finished by then is stopped.
    let selfTestLimit: TimeInterval
    /// Nor is the phrase waited for longer than this.
    let phraseLimit: TimeInterval
    /// The developer's PATH (see developerSearchPath), asked for by the first
    /// read that depends on it, so that their shell holds up no other.
    private let searchPath: () -> String?

    init(guardPath: String = CommandService.installed, selfTestLimit: TimeInterval = 120, phraseLimit: TimeInterval = 5, searchPath: @escaping () -> String? = { nil }) {
        self.guardPath = guardPath
        self.selfTestLimit = selfTestLimit
        self.phraseLimit = phraseLimit
        self.searchPath = searchPath
    }

    private static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()

    private var couldNotStart: ServiceError {
        FileManager.default.fileExists(atPath: guardPath) ? .noAnswer("the guard command could not be started") : .notInstalled
    }

    /// ASDEVELOPER is for what depends on which programs a session would run.
    private func ran(_ args: [String], timeout: TimeInterval, asDeveloper: Bool = false, line: ((Data) -> Void)? = nil) -> Result<Ran, ServiceError> {
        guard let r = runProgram(guardPath, args, timeout: timeout, searchPath: asDeveloper ? searchPath() : nil, line: line) else {
            return .failure(couldNotStart)
        }
        return .success(r)
    }

    func status() -> Result<GuardStatus, ServiceError> {
        ran(["status", "--json"], timeout: 5).flatMap { r in
            guard r.status == 0 else {
                return .failure(serviceError(r))
            }
            do {
                return .success(try Self.decoder.decode(GuardStatus.self, from: Data(r.out.utf8)))
            } catch {
                return .failure(.unreadable("guard status gave an answer the app cannot read"))
            }
        }
    }

    func recentBlocks(limit: Int) -> Result<[WordedBlock], ServiceError> {
        ran(["log", "-n", String(limit), "--json", "--words"], timeout: 10).flatMap { r in
            guard r.status == 0 else {
                return .failure(serviceError(r))
            }
            var blocks: [WordedBlock] = []
            for line in r.out.split(separator: "\n") where !line.isEmpty {
                guard let b = try? Self.decoder.decode(WordedBlock.self, from: Data(line.utf8)) else {
                    return .failure(.unreadable("guard log gave a line the app cannot read"))
                }
                blocks.append(b)
            }
            return .success(blocks)
        }
    }

    func coverage() -> Result<CoverageView, ServiceError> {
        // Coverage reads programs' signatures, so it answers even with
        // guardd stopped; only an unreadable answer is an error.
        ran(["coverage", "--json"], timeout: 30, asDeveloper: true).flatMap { r in
            do {
                return .success(try Self.decoder.decode(CoverageView.self, from: Data(r.out.utf8)))
            } catch {
                if r.timedOut || r.tooMuch { return .failure(serviceError(r)) }
                let why = firstLine(r.err)
                return .failure(.unreadable(why.isEmpty ? "guard coverage gave an answer the app cannot read" : why))
            }
        }
    }

    func exposure() -> Result<ExposureView, ServiceError> {
        ran(["exposure", "--json"], timeout: 30, asDeveloper: true).flatMap { r in
            do {
                return .success(try Self.decoder.decode(ExposureView.self, from: Data(r.out.utf8)))
            } catch {
                if r.timedOut || r.tooMuch { return .failure(serviceError(r)) }
                let why = firstLine(r.err)
                return .failure(.unreadable(why.isEmpty ? "guard exposure gave an answer the app cannot read" : why))
            }
        }
    }

    func selfTest(_ each: @escaping (SelfTestEvent) -> Void) -> Result<Bool, ServiceError> {
        var passed = false
        var any = false
        // Each line as it comes, so the results build line by line.
        return ran(["self-test", "--json"], timeout: selfTestLimit, asDeveloper: true) { line in
            guard let e = try? Self.decoder.decode(SelfTestEvent.self, from: line) else { return }
            any = true
            if e.event == "summary" { passed = e.passed ?? false }
            each(e)
        }.flatMap { r in
            if any { return .success(passed) }
            return .failure(r.timedOut || r.tooMuch ? serviceError(r) : .unreadable("guard self-test gave no answer the app can read"))
        }
    }

    func phrase() -> Result<String, ServiceError> {
        ran(["phrase", "--json"], timeout: phraseLimit).flatMap { r in
            guard r.status == 0 else {
                return .failure(serviceError(r))
            }
            guard let reply = try? Self.decoder.decode(PhraseReply.self, from: Data(r.out.utf8)), validPhrase(reply.phrase) else {
                return .failure(.unreadable("guard phrase gave an answer the app cannot read"))
            }
            return .success(reply.phrase)
        }
    }

    func report(_ which: Report) -> Result<String, ServiceError> {
        ran([which.rawValue], timeout: 30, asDeveloper: true).map { r in
            let text = [r.out, r.err].filter { !$0.isEmpty }.joined(separator: "\n")
            return text.isEmpty ? "guard \(which.rawValue) printed nothing (exit \(r.status))." : text
        }
    }
}
