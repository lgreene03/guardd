import Foundation

/// A change to what Guard enforces. Each runs an installed program at a fixed
/// path as root, after the app's own confirmation and then macOS's own
/// administrator prompt: the app draws nothing that looks like a password
/// prompt, and guard itself refuses any change asked from inside an agent
/// session.
enum Change: Equatable {
    case pause(minutes: Int)
    case resume
    /// An exception for the block numbered BLOCK, to GRANTEE, which guard
    /// checks against that block before granting; both are nil only for a
    /// block read without them.
    case allow(file: String, tool: String, block: UInt64?, grantee: String?)
    /// An exception for an agent session to reach HOST (R-023), for the
    /// block numbered BLOCK and its GRANTEE, both checked by guard.
    case allowHost(host: String, block: UInt64, grantee: String)
    case revoke(file: String)
    case revokeHost(host: String)
    /// Uninstall Guard: the history exported to a folder first, or deleted;
    /// the receipt to RECEIPTDIR, both copied out as OWNER, and the receipt
    /// opened for them at the end.
    case uninstall(exportTo: String?, receiptDir: String, owner: UInt32)

    /// The pause lengths offered, in minutes.
    static let pauses = [15, 60, 240]
    /// Where guard-setup installs itself, beside the guard command.
    static let setup = "/Library/Application Support/Guard/bin/guard-setup"

    /// The exception the card offers for B, naming the block and its
    /// grantee when guard gave one.
    static func allow(_ b: WordedBlock) -> Change {
        if let host = b.words.host, let grantee = b.words.grantee {
            return .allowHost(host: host, block: b.block.seq, grantee: grantee)
        }
        return .allow(file: b.words.file, tool: b.words.tool, block: b.words.grantee == nil ? nil : b.block.seq, grantee: b.words.grantee)
    }

    /// The installed program the change runs.
    var program: String {
        if case .uninstall = self { return Change.setup }
        return CommandService.installed
    }

    var arguments: [String] {
        switch self {
        case let .pause(m): ["pause", "\(m)m"]
        case .resume: ["resume"]
        case let .allow(file, tool, block?, grantee?):
            ["allow", file, "--tool", tool, "--for", "8h", "--block", String(block), "--grantee", grantee]
        case let .allow(file, tool, _, _): ["allow", file, "--tool", tool, "--for", "8h"]
        case let .allowHost(host, block, grantee):
            ["allow", "--host", host, "--for", "8h", "--block", String(block), "--grantee", grantee]
        case let .revoke(file): ["revoke", file]
        case let .revokeHost(host): ["revoke", "--host", host]
        case let .uninstall(export, receipts, owner):
            ["uninstall", "--from-app", "--owner", "\(owner)", "--receipt-dir", receipts]
                + (export.map { ["--export-history", $0] } ?? ["--no-export"])
        }
    }

    /// An uninstall ends this app, so it runs on its own, in a session of
    /// its own, rather than as the app's child.
    var detached: Bool {
        if case .uninstall = self { return true }
        return false
    }

    /// What macOS's prompt says, starting with the phrase: the words only
    /// the developer's own programs outside every session can learn, so a
    /// look-alike prompt a session draws lacks them.
    func prompt(home: String, phrase: String) -> String {
        "\(Confirmation.lead(phrase)). \(prompt(home: home))"
    }

    /// What macOS's prompt says the password is for.
    func prompt(home: String) -> String {
        switch self {
        case let .pause(m): "Guard needs your password to pause protection for \(Change.length(m))."
        case .resume: "Guard needs your password to end the pause."
        case let .allow(file, tool, _, _): "Guard needs your password to let \(Say.name(tool)) read \(Say.file(file, home: home)) for 8 hours."
        case let .allowHost(host, _, _): "Guard needs your password to let an agent session reach \(host) for 8 hours."
        case let .revoke(file): "Guard needs your password to end the exception for \(Say.file(file, home: home))."
        case let .revokeHost(host): "Guard needs your password to end the exception for \(Say.name(host))."
        case .uninstall: "Guard needs your password to uninstall it."
        }
    }

    /// What an uninstall removes, said on its sheet before anything happens.
    static let removed = [
        "Guard’s daemon and its launchd job",
        "the block notifier and this menu bar app, with their login items, and in every account the notifier’s log and the app’s notes",
        "the Claude Code hook, and the Codex hook where Guard wrote it",
        "the guard and guard-launch commands, and Guard’s settings, exceptions and pause",
        "Guard’s history, unless you export it first, with your Report as Wrong notes",
    ]

    static func length(_ minutes: Int) -> String {
        switch minutes {
        case 60: "1 hour"
        case let m where m % 60 == 0: "\(m / 60) hours"
        default: "\(minutes) minutes"
        }
    }
}

/// The app's own confirmation of a change, shown in its window before
/// macOS's administrator prompt. Another program can draw a look-alike of
/// that prompt, so Guard's password prompt only ever follows a click here,
/// and every confirmation says so.
struct Confirmation: Equatable {
    let title: String
    /// What the change touches, one per line: the program and the file.
    let facts: [String]
    /// What the change does, in Guard's own words.
    let scope: String
    /// The button that goes on to macOS's prompt. It is never the default.
    let go: String
    /// The default button, which changes nothing.
    let stay: String
    /// The developer's phrase, as `guard phrase` gave it: the first line of
    /// everything Guard shows before it asks for the password.
    let phrase: String
    /// Whether it is shown again because the phrase was changed while it was
    /// open.
    private(set) var again = false

    func asked(again: Bool) -> Confirmation {
        var c = self
        c.again = again
        return c
    }

    private static let changed = "Your phrase was changed while this was open, so Guard asks again."

    static func password(after button: String) -> String {
        "Guard asks for your password only after you click \(button) here."
    }

    /// The first line of a confirmation, a prompt and the uninstall sheet.
    static func lead(_ phrase: String) -> String {
        "Your Guard phrase: \(phrase)"
    }

    var text: String {
        [Confirmation.lead(phrase), again ? Confirmation.changed : "", facts.joined(separator: "\n"), scope, Confirmation.password(after: go)].filter { !$0.isEmpty }.joined(separator: "\n\n")
    }

    /// What the welcome window tells the developer of the phrase, or why it
    /// cannot: said once, at the first run, and in the exposure report. Nil
    /// is a phrase being read.
    static func welcomeNote(_ phrase: Result<String, ServiceError>?) -> String {
        guard let phrase else {
            return "Reading your Guard phrase…\nEvery Guard confirmation and password prompt starts with it. One that does not is not Guard’s, so do not type your password into it. A program an agent runs cannot read it."
        }
        switch phrase {
        case let .success(p):
            return lead(p) + "\nEvery Guard confirmation and password prompt starts with these words. One that does not is not Guard's, so do not type your password into it. A program an agent runs cannot read them."
        case let .failure(e):
            return "Guard cannot show your phrase now: \(e.plain). Until it can, Guard asks for no password."
        }
    }

    /// What the uninstall sheet says, starting with the phrase and ending
    /// with the same sentence the others end with.
    static func uninstallText(phrase: String, again: Bool = false) -> String {
        lead(phrase) + (again ? "\n\n" + changed : "") + "\n\nThis removes:\n" + Change.removed.map { "• \($0)" }.joined(separator: "\n")
            + "\n\nYour credential files are never touched: Guard only refuses opens. "
            + "A receipt listing each part removed opens when it is done and stays in your Downloads folder.\n\n"
            + password(after: "Uninstall")
    }

    /// An exception for block B, with the scope Guard gave for it
    /// (`guard log --json --words`, `words.scope`) exactly as given. A host's
    /// may be one that code from outside chose, so it is to be checked first.
    static func allow(_ b: WordedBlock, home: String, phrase: String) -> Confirmation {
        let facts = b.words.host.map { ["Program: \(Say.name(b.words.tool))", "Host: \(Say.name($0))"] }
            ?? ["Program: \(Say.name(b.words.tool))", "File: \(Say.file(b.words.file, home: home))"]
        return Confirmation(title: "Allow for 8 Hours?", facts: facts, scope: (b.words.host == nil ? "" : "First check that you expect that address. ") + (b.words.scope ?? ""), go: "Allow", stay: "Don’t Allow", phrase: phrase)
    }

    /// The same words `guard pause` says before it asks.
    static func pause(minutes: Int, phrase: String) -> Confirmation {
        Confirmation(title: "Pause Guard?", facts: [],
                     scope: "This pauses Guard for \(Change.length(minutes)): agents may read most of your credential files and connect anywhere, "
                         + "and Guard records each time. Your SSH keys, Guard itself and other secrets Guard never lets through stay protected, and install scripts are still stopped.",
                     go: "Pause", stay: "Don’t Pause", phrase: phrase)
    }

    static func resume(phrase: String) -> Confirmation {
        Confirmation(title: "End the Pause?", facts: [],
                     scope: "This ends the pause now: Guard stops agents reading your credential files again.",
                     go: "Resume", stay: "Stay Paused", phrase: phrase)
    }

    /// Ending the exceptions for HOST, naming who may reach it now.
    static func revokeHost(_ host: String, grantees: [String], phrase: String) -> Confirmation {
        let shown = Say.name(host)
        return Confirmation(title: "Revoke the Exception?",
                            facts: ["Host: \(shown)"] + (grantees.isEmpty ? [] : ["May reach it now: " + grantees.joined(separator: "; ")]),
                            scope: "This ends every exception for \(shown) now.", go: "Revoke", stay: "Keep Exception", phrase: phrase)
    }

    /// Ending the exceptions for FILE, naming who may read it now, as far as
    /// the app last read.
    static func revoke(file: String, grantees: [String], home: String, phrase: String) -> Confirmation {
        let shown = Say.file(file, home: home)
        return Confirmation(title: "Revoke the Exception?",
                            facts: ["File: \(shown)"] + (grantees.isEmpty ? [] : ["May read it now: " + grantees.joined(separator: "; ")]),
                            scope: "This ends every exception for \(shown) now.", go: "Revoke", stay: "Keep Exception", phrase: phrase)
    }
}

/// A change as the developer is shown it: the confirmation and the text of
/// macOS's prompt, each starting with the phrase `guardd` gives now. With
/// none, there is nothing to show and the change is not offered, so no
/// confirmation and no password prompt is ever drawn without it.
func presented(_ change: Change, home: String, phrase: Result<String, ServiceError>, _ build: (String) -> Confirmation) -> Result<(confirmation: Confirmation, prompt: String), ServiceError> {
    phrase.map { phrase in (build(phrase), change.prompt(home: home, phrase: phrase)) }
}

/// What follows a click that goes on, once the phrase has been asked for
/// again: `guard phrase --rotate` may have changed it while the dialog was
/// open, and macOS's prompt must never carry an old one.
enum PhraseCheck: Equatable {
    case goOn
    case showAgain(String)
    case stop(ServiceError)
}

func checkPhrase(shown: String, service: GuardService) -> PhraseCheck {
    switch service.phrase() {
    case let .success(p): p == shown ? .goOn : .showAgain(p)
    case let .failure(e): .stop(e)
    }
}

/// One shell word, quoted.
func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

/// Text inside an AppleScript string literal.
func appleScriptString(_ s: String) -> String {
    "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

/// How long a change may take once the password is given. guard itself waits
/// a few seconds for guardd.
let changeLimit = 60

/// How the line below ends when its limit did; guard ends with 0 or 1.
private let tookTooLong = 124

/// The shell line that runs ARGV and ends as it does, but kills it after so
/// many seconds: the app waits for it on its main thread, so one that hung
/// would leave the menu saying what was true before. `set -m` puts ARGV in a
/// process group of its own, so that a child it leaves is killed too, which
/// would otherwise hold the output, and the app, for as long as it lived.
///
/// The limit needs no signal but the one nothing can ignore: what starts the
/// shell may ignore any other, and the shell then does too. The watchdog says
/// that the time is up before it kills, so a kill by anything else is not
/// taken for the limit. With no status, since the inner shell was killed, the
/// line ends as if ARGV had been: whether it was done is not known.
func boundedLine(_ argv: [String], seconds: Int) -> String {
    "exec 2> /dev/null 3>&1; r=$(set -m; " + argv.map(shellQuote).joined(separator: " ")
        + " < /dev/null >&3 2>&3 3>&- & p=$!; (/bin/sleep \(seconds); echo late; kill -9 -$p) < /dev/null 3>&- & w=$!; "
        + "wait $p; s=$?; kill -9 -$p -$w; wait; echo $s); "
        + "case $r in late*137) exit \(tookTooLong);; esac; n=${r##*[!0-9]}; exit ${n:-137}"
}

/// What the app says of a change that failed with NUMBER and MESSAGE, as
/// AppleScript gives them; nil for a prompt the developer cancelled.
func changeFailure(number: Int?, message: String?) -> (title: String, text: String)? {
    let unsure = "The change may still have been made: Guard’s menu says how Guard is now."
    switch number {
    case -128: return nil
    case tookTooLong: return ("Guard Did Not Answer", "Guard took too long, so the app stopped waiting. \(unsure)")
    // 128 and a signal, from something other than the limit.
    case (129 ... 159)?: return ("Guard Did Not Finish", "Guard was ended before it said whether it was done. \(unsure)")
    default: return ("Guard Did Not Make the Change", (message ?? "macOS gave no reason.").replacingOccurrences(of: "guard: ", with: ""))
    }
}

/// The AppleScript that runs ARGV as root after macOS's administrator
/// prompt, which says PROMPT. DETACHED, it starts ARGV in the background in
/// a session of its own, its output discarded, and returns its process id
/// at once.
func adminScript(_ argv: [String], prompt: String, detached: Bool = false) -> String {
    let line = detached
        ? (["/usr/bin/perl", "-MPOSIX", "-e", "POSIX::setsid(); exec @ARGV or die"] + argv).map(shellQuote).joined(separator: " ") + " < /dev/null > /dev/null 2>&1 & echo $!"
        : boundedLine(argv, seconds: changeLimit)
    return "do shell script \(appleScriptString(line)) with administrator privileges with prompt \(appleScriptString(prompt))"
}

/// Whether process PID is still there, whoever owns it: root's uninstaller
/// answers EPERM to this app, which still means it runs.
func processRunning(_ pid: pid_t) -> Bool {
    guard pid > 0 else { return false }
    return kill(pid, 0) == 0 || errno == EPERM
}

/// The newest uninstall receipt in FOLDER written since SINCE, if any.
func newestReceipt(in folder: URL, since: Date) -> URL? {
    let keys: [URLResourceKey] = [.contentModificationDateKey]
    let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: keys)) ?? []
    return files
        .filter { $0.lastPathComponent.hasPrefix("guard-uninstall-") && $0.pathExtension == "txt" }
        .compactMap { url -> (URL, Date)? in
            guard let d = try? url.resourceValues(forKeys: Set(keys)).contentModificationDate, d >= since else { return nil }
            return (url, d)
        }
        .max { $0.1 < $1.1 }?.0
}

/// What of Guard is still installed, read from the Mac itself. Anything in
/// the Downloads folder, a receipt included, may have been put there by
/// someone else, so it never decides whether Guard was removed.
struct Leftovers: Equatable {
    /// Guard's folder, which holds its programs and settings.
    var folder: Bool
    /// guardd's launchd job, its property list or the job itself.
    var job: Bool
    /// The installed guard command.
    var command: Bool

    static let folderPath = "/Library/Application Support/Guard"
    /// guardd's job as each layout names it: the one job of a Guard installed
    /// before slots, then each slot's.
    static let jobNames = ["local.guard.guardd", "local.guard.guardd.a", "local.guard.guardd.b"]
    static let jobPlists = jobNames.map { "/Library/LaunchDaemons/\($0).plist" }
    static let jobLabels = jobNames.map { "system/\($0)" }

    var none: Bool { !folder && !job && !command }

    /// What is there now. Runs launchctl, so not on the main thread.
    static func read() -> Leftovers {
        let fm = FileManager.default
        let loaded = jobLabels.contains { runProgram("/bin/launchctl", ["print", $0], timeout: 5)?.status == 0 }
        return Leftovers(folder: fm.fileExists(atPath: folderPath),
                         job: loaded || jobPlists.contains { fm.fileExists(atPath: $0) },
                         command: fm.fileExists(atPath: CommandService.installed))
    }

    /// The parts left, in words.
    var named: [String] {
        (folder ? ["Guard’s folder"] : []) + (job ? ["guardd’s launchd job"] : []) + (command ? ["the guard command"] : [])
    }
}

/// What the app says when the uninstaller has ended and this app is still
/// running, which after a whole uninstall it would not be. LEFT, read from
/// the Mac, decides; RECEIPT, the newest receipt's text if any, only adds
/// detail. REMOVED is true when nothing is left.
func uninstallOutcome(left: Leftovers, receipt: String?) -> (title: String, text: String, removed: Bool) {
    if left.none {
        return ("Guard Was Removed",
                "Guard’s folder, guardd’s launchd job and the guard command are gone."
                    + (receipt == nil ? "" : " The receipt in your Downloads folder lists each part removed."), true)
    }
    let still = "Still there: " + left.named.joined(separator: ", ") + "."
    let why = "To see why, run in Terminal: sudo '\(Change.setup)' uninstall"
    if receipt?.contains("history: NOT exported") == true {
        return ("Guard Was Not Removed",
                "\(still) The receipt in your Downloads folder says its history could not be exported, "
                    + "in which case nothing is removed and Guard is started again.", false)
    }
    if left.folder && left.job && left.command {
        return ("Guard Was Not Removed", "\(still) \(why)", false)
    }
    return ("Guard Was Not Fully Removed", "\(still) \(why)", false)
}

/// The developer's own folder for Guard's notes, shared with the guard
/// command, which keeps the last self-test's result here.
func supportFolder(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> URL {
    home.appendingPathComponent("Library/Application Support/local.guard", isDirectory: true)
}

/// The first run is shown once per account; this marks it seen.
func welcomed(folder: URL) -> Bool {
    FileManager.default.fileExists(atPath: folder.appendingPathComponent("welcomed").path)
}

func markWelcomed(folder: URL) {
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: folder.appendingPathComponent("welcomed").path, contents: Data())
}

/// Report as Wrong: the block is recorded on this Mac, one JSON line per
/// report, and stays in force.
func reportAsWrong(_ b: WordedBlock, folder: URL, now: UInt64) throws -> URL {
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let file = folder.appendingPathComponent("reported-as-wrong.jsonl")
    let entry: [String: Any] = [
        "reported_unix": now, "seq": b.block.seq, "unix_ms": b.block.unixMs, "rule": b.block.rule,
        "file": b.block.file, "process": b.block.process, "kind": b.block.kind, "outcome": b.block.outcome,
    ]
    var data = try JSONSerialization.data(withJSONObject: entry, options: [.sortedKeys])
    data.append(0x0A)
    if let h = try? FileHandle(forWritingTo: file) {
        defer { try? h.close() }
        try h.seekToEnd()
        try h.write(contentsOf: data)
    } else {
        try data.write(to: file)
    }
    return file
}
