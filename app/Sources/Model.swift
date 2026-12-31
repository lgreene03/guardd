import Foundation

/// The menu bar's states, from the most serious down: the first that
/// applies is shown.
enum MenuState: Equatable {
    /// Not protected: guardd is not answering.
    case stopped(String)
    /// Not fully protected, or not known to be: only observing, unable to
    /// protect itself, or giving no state the app can read.
    case notFully(String)
    case paused(until: UInt64)
    case exception(count: Int, firstEnds: UInt64)
    case on
}

/// The icon's colour. Each state's shape differs too, so no state relies on
/// colour alone: the two orange states are a pause sign and an exclamation
/// mark.
enum Tint: String, Equatable {
    case green, blue, orange, red
    /// Not a state's colour: for what does not apply.
    case grey
}

/// A coverage state's mark: a symbol and colour, shape and colour again.
func stateLook(_ state: String) -> (symbol: String, tint: Tint) {
    switch state {
    case "enforced", "blocked": ("checkmark.circle.fill", .green)
    case "bypassable": ("exclamationmark.triangle.fill", .orange)
    case "paused": ("pause.circle.fill", .orange)
    case "observe": ("eye.circle.fill", .orange)
    case "off": ("xmark.circle.fill", .red)
    case "none": ("minus.circle", .grey)
    default: ("questionmark.circle.fill", .grey)
    }
}

/// One self-test line as the app shows it: its mark, its outcome word (two
/// outcomes only, Denied and Not enforced with the reason), and the rest.
struct SelfTestLine: Equatable {
    let symbol: String
    let tint: Tint
    let outcome: String
    let detail: String
}

/// The line for EVENT, or nil for the start, which is the window's title.
func selfTestLine(_ e: SelfTestEvent) -> SelfTestLine? {
    let what = e.what ?? "?"
    let path = e.path ?? ""
    switch e.event {
    case "result" where e.denied == true:
        let ms = e.ms.map { String(format: "%.1f ms", $0) } ?? ""
        return SelfTestLine(symbol: "checkmark.circle.fill", tint: .green, outcome: "Denied",
                            detail: "\(what)  \(path)  \(e.label ?? ""), \(ms)")
    case "result":
        return SelfTestLine(symbol: "exclamationmark.triangle.fill", tint: .orange, outcome: "Not enforced",
                            detail: "\(what)  \(path)  \(e.label ?? ""): \(e.why ?? "not refused")")
    case "skipped":
        return SelfTestLine(symbol: "minus.circle", tint: .grey, outcome: "Skipped", detail: "\(what)  \(path): \(e.why ?? "")")
    case "inconclusive":
        // The test could not be made: nothing was shown either way.
        return SelfTestLine(symbol: "questionmark.circle.fill", tint: .grey, outcome: "Not shown", detail: selfTestReason(e.text ?? ""))
    case "not_enforced":
        return SelfTestLine(symbol: "exclamationmark.triangle.fill", tint: .orange, outcome: "Not enforced", detail: e.text ?? "")
    case "summary":
        return SelfTestLine(symbol: e.passed == true ? "checkmark.seal.fill" : "exclamationmark.triangle.fill",
                            tint: e.passed == true ? .green : .orange, outcome: e.passed == true ? "Passed" : "Failed",
                            detail: e.text ?? "")
    default:
        return nil
    }
}

/// Why the self-test could not be made, for a person: with Guard not running
/// that is all there is to say.
func selfTestReason(_ text: String) -> String {
    text.contains("is not answering") ? "Guard is not running." : Say.sentence(text)
}

/// What the Welcome window says first: how Guard is now, and what it does.
struct WelcomeWords: Equatable {
    let title: String
    let lines: [String]
}

func welcomeWords(_ m: MenuModel) -> WelcomeWords {
    if m == .reading { return WelcomeWords(title: m.firstLine, lines: []) }
    if let help = m.help {
        return WelcomeWords(title: help.title, lines: [help.text])
    }
    return WelcomeWords(title: m.paused ? "Guard Is Paused" : "Guard Is On", lines: [
        "Guard stops coding agents, and the install scripts of packages, from reading your credential files, such as SSH keys and cloud logins. It does not stop what you open yourself.",
        "When Guard stops something, a notification says what. Click the shield at the top of the screen to see it again, with why it was stopped and, where Guard offers it, a way to allow it for 8 hours.",
        "The shield is green while Guard is on, blue while you have an exception in force, orange while Guard is paused, not fully protecting or gives this app no answer, and red when it is not running.",
    ])
}

/// What the self-test window says when the run ended with no summary, as it
/// does when Guard is not enforcing: nil when there was a summary. The first
/// run can be finished either way.
func selfTestEndNote(sawSummary: Bool, notEnforced: String?) -> String? {
    if sawSummary { return nil }
    let why = notEnforced.map(selfTestReason).map { " (\($0.dropLast()))" } ?? ""
    return "The self-test stopped before it could try every file\(why). "
        + "Run it again from the menu once Guard is running and enforcing."
}

/// A coverage state in words, for VoiceOver.
func stateWords(_ state: String) -> String {
    switch state {
    case "none": "Does not apply"
    case "observe": "Only observed"
    default: plainWords(state)
    }
}

/// The coverage headline's state, from the data, not its words: green only
/// while Guard runs, enforces and protects itself, which the row for Guard
/// itself (rule R-008) says.
func headlineState(_ v: CoverageView) -> String {
    guard v.running else { return "off" }
    switch v.rows.first(where: { $0.rule == "R-008" })?.readState {
    case "enforced": return "enforced"
    case "observe": return "observe"
    default: return "bypassable"
    }
}

/// Whether coverage is due to be read again. It reads code signatures, many
/// programs' work, so it is read once a minute while someone is LOOKING at
/// what it says or Guard has changed, and otherwise every ten minutes. After
/// a failure the wait doubles with each one, up to those ten minutes.
func coverageDue(lastTry: Date, failures: Int, looking: Bool, now: Date) -> Bool {
    let wait = looking ? min(600.0, 60.0 * pow(2.0, Double(min(failures, 10)))) : 600.0
    let age = now.timeIntervalSince(lastTry)
    return age >= wait || age < 0
}

/// Whether anyone can see the menu bar: with the display asleep, or another
/// account in front, the app reads nothing until they can again.
struct Onlooker: Equatable {
    var asleep = false { didSet { if asleep && !oldValue && !away { spell += 1 } } }
    var away = false { didSet { if away && !oldValue && !asleep { spell += 1 } } }
    var there: Bool { !asleep && !away }
    /// How often they have gone.
    private(set) var spell = 0

    /// Whether an answer asked for in spell ASKED still holds.
    func holds(_ asked: Int) -> Bool { there && asked == spell }
}

/// History's note under its table, for COUNT alerts read with LIMIT.
func historyNote(count: Int, limit: Int) -> String {
    let which = count >= limit ? "The newest \(limit) alerts" : Say.plural(count, "alert", "alerts")
    return count == 0 ? "Kept on this Mac only." : "\(which), alike ones on one line. Kept on this Mac only."
}

/// Each state's icon: an SF Symbol and its colour.
func look(_ state: MenuState) -> (symbol: String, tint: Tint) {
    switch state {
    case .stopped: ("xmark.shield", .red)
    case .notFully: ("exclamationmark.shield", .orange)
    case .paused: ("pause.circle", .orange)
    case .exception: ("shield.lefthalf.filled", .blue)
    case .on: ("checkmark.shield", .green)
    }
}

/// One of each state, with its name, for drawing the icons side by side.
let everyState: [(MenuState, String)] = [
    (.on, "Guard on"), (.exception(count: 1, firstEnds: 0), "Exception active"), (.paused(until: 0), "Paused"),
    (.notFully(""), "Not fully protected"), (.stopped(""), "Not protected"),
]

/// One exception in force, as the menu shows it, with what revoking it needs.
struct ExceptionItem: Equatable {
    /// The change that ends it; nil where it cannot be named to guard.
    let revoke: Change?
    let title: String
    /// The whole file or host, which the title may cut short, and why the
    /// exception is held back when it is.
    let full: String
    /// Who may read, in Guard's words, for the confirmation before a revoke.
    let grantee: String
}

/// Everything the menu shows, worked out from what Guard said, with no
/// AppKit, so it can be tested on its own.
struct MenuModel: Equatable {
    let state: MenuState
    /// The menu's first line, which carries the counts.
    let firstLine: String
    /// A second line saying what that means, for a pause or a fault.
    let detail: String?
    let exceptions: [ExceptionItem]
    let running: Bool
    let paused: Bool
    var installed = true
    /// The latest alerts, or nil before they have been read.
    var recent: [RecentItem]? = nil
    /// What to do about it, for a Guard not doing its whole job.
    var help: Help? = nil

    /// The menu bar icon, an SF Symbol: its shape marks the state, so no
    /// state relies on colour alone.
    var symbol: String { self == .reading ? "shield" : look(state).symbol }
    /// What the icon says to VoiceOver and as its tooltip: the first line,
    /// with Guard's name, which among the menu bar's other icons it needs.
    var spoken: String { firstLine.contains("Guard") ? firstLine : "Guard: \(firstLine)" }
    var tint: Tint { self == .reading ? .grey : look(state).tint }

    /// Whether closing the Welcome window ends the first run: only where it
    /// had no fault to show, a state the app cannot tell among them.
    var endsFirstRun: Bool { self != .reading && help == nil }

    /// Before Guard's state has first been read: nothing is offered yet.
    static let reading = MenuModel(state: .stopped("not read yet"), firstLine: "Reading Guard’s state…", detail: nil,
                                   exceptions: [], running: false, paused: false)
}

/// Times and durations as the menu says them.
enum Say {
    static func clock(_ unix: UInt64, _ tz: TimeZone) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_GB")
        f.timeZone = tz
        f.dateFormat = "HH:mm"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(unix)))
    }

    private static func formatted(_ d: Date, _ format: String, _ tz: TimeZone) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_GB")
        f.timeZone = tz
        f.dateFormat = format
        return f.string(from: d)
    }

    private static func sameDay(_ a: Date, _ b: Date, _ tz: TimeZone) -> Bool {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = tz
        return c.isDate(a, inSameDayAs: b)
    }

    /// "21:32" for today, "9 Nov" for any other day.
    static func when(_ d: Date, now: Date, _ tz: TimeZone) -> String {
        formatted(d, sameDay(d, now, tz) ? "HH:mm" : "d MMM", tz)
    }

    /// "Today at 21:32", "On 9 Nov at 21:32".
    static func day(_ d: Date, now: Date, _ tz: TimeZone) -> String {
        sameDay(d, now, tz) ? "Today at \(formatted(d, "HH:mm", tz))" : "On \(formatted(d, "d MMM 'at' HH:mm", tz))"
    }

    /// When FIRST was, said beside LAST: "21:32", or "8 Nov at 21:32" where
    /// that was another day.
    static func since(_ first: Date, _ last: Date, _ tz: TimeZone) -> String {
        formatted(first, sameDay(first, last, tz) ? "HH:mm" : "d MMM 'at' HH:mm", tz)
    }

    /// "7 h 58 min", "12 min", "under a minute".
    static func left(_ secs: UInt64) -> String {
        let mins = secs / 60
        switch (mins / 60, mins % 60) {
        case (0, 0): return "under a minute"
        case (0, let m): return "\(m) min"
        case (let h, 0): return "\(h) h"
        case let (h, m): return "\(h) h \(m) min"
        }
    }

    static func tilde(_ path: String, home: String) -> String {
        let h = home.hasSuffix("/") ? String(home.dropLast()) : home
        guard !h.isEmpty, path.hasPrefix(h + "/") else { return path }
        return "~" + path.dropFirst(h.count)
    }

    /// A name a session chose, made safe to show: a character that breaks the
    /// line, does not show or turns the text around is a visible mark, and a
    /// name with anything but plain characters in it is in quotation marks it
    /// cannot close, so that it never reads as Guard's own words.
    static func name(_ s: String) -> String {
        var out = ""
        var plain = !s.isEmpty
        for c in s.unicodeScalars {
            switch c {
            case "“", "”":
                out += "\""
                plain = false
            case _ where odd(c):
                out += "\u{FFFD}"
                plain = false
            default:
                out.unicodeScalars.append(c)
                if !(c.isASCII && (c.properties.isAlphabetic || c.properties.numericType != nil || "~/._-+@:%=,".unicodeScalars.contains(c))) { plain = false }
            }
        }
        return plain ? out : "“\(out)”"
    }

    /// Guard's own words, which it has cleaned already: marks alone.
    static func marked(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.map { odd($0) ? "\u{FFFD}" : $0 }))
    }

    private static func odd(_ c: Unicode.Scalar) -> Bool {
        switch c.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned: true
        case .spaceSeparator: c != " "
        default: c.properties.isDefaultIgnorableCodePoint || c == "\u{2800}"
        }
    }

    /// PATH as a name, from the home folder.
    static func file(_ path: String, home: String) -> String { name(tilde(path, home: home)) }

    /// S with its middle left out when it is longer than MAX: a path's end
    /// names the file and its start says where it is.
    static func short(_ s: String, max: Int = 60) -> String {
        guard s.count > max else { return s }
        let start = max / 3
        return "\(s.prefix(start))…\(s.suffix(max - start - 1))"
    }

    /// As `file`, short enough for a line of the menu.
    static func shortFile(_ path: String, home: String) -> String { name(short(tilde(path, home: home))) }

    static func plural(_ n: Int, _ one: String, _ many: String) -> String {
        "\(n) \(n == 1 ? one : many)"
    }

    /// Names written as they are, even at the start of a sentence.
    static let names: Set<String> = ["guard", "guardd", "guard-setup", "launchd", "macOS"]

    /// A phrase as a sentence: a capital first, unless it starts with a
    /// program's name, and a full stop last.
    static func sentence(_ s: String) -> String {
        guard let first = s.first else { return s }
        let word = String(s.prefix { !$0.isWhitespace && $0 != ":" && $0 != "," })
        let body = names.contains(word) ? s : String(first).uppercased() + String(s.dropFirst())
        return body.hasSuffix(".") ? body : body + "."
    }
}

func makeModel(status: Result<GuardStatus, ServiceError>, counts: CoverageView.Counts? = nil, latest: [WordedBlock]? = nil, now: UInt64, home: String,
               tz: TimeZone = .current) -> MenuModel {
    let st: GuardStatus
    switch status {
    case .failure(.notInstalled):
        return MenuModel(state: .stopped(ServiceError.notInstalled.words), firstLine: "Not protected: Guard is not installed.",
                         detail: "This app only shows what Guard does.", exceptions: [], running: false, paused: false,
                         installed: false, help: .notInstalled)
    case let .failure(.notRunning(why)):
        return MenuModel(state: .stopped(why), firstLine: "Not protected: Guard is not running.",
                         detail: "Agents can read your credential files until it runs again.",
                         exceptions: [], running: false, paused: false, help: .notRunning(why))
    case let .failure(.noAnswer(why)):
        return MenuModel(state: .notFully(why), firstLine: "Guard did not answer this time.",
                         detail: "It may be busy. This app asks again every few seconds.",
                         exceptions: [], running: true, paused: false, help: .noAnswer(why))
    case let .failure(.refused(why)):
        return MenuModel(state: .notFully(why), firstLine: "This app cannot tell how Guard is now.",
                         detail: "Guard was asked, and did not say.",
                         exceptions: [], running: true, paused: false, help: .refused(why))
    case let .failure(.unreadable(why)):
        // guardd answered, so it runs; this app cannot say how well.
        return MenuModel(state: .notFully(why), firstLine: "Guard answered, but this app cannot read its state.",
                         detail: "The app and Guard may be different versions.",
                         exceptions: [], running: true, paused: false, help: .unreadable(why))
    case let .success(s):
        st = s
    }

    // An exception Guard holds back, such as one for an SSH key, is still
    // listed, to be revoked, but is not in force.
    let unended = st.guards.exceptions.filter { $0.expiresUnix > now }.sorted { $0.expiresUnix < $1.expiresUnix }
    let live = unended.filter { $0.notInForce == nil }
    let hosts = (st.guards.hosts ?? []).filter { $0.expiresUnix > now }.sorted { $0.expiresUnix < $1.expiresUnix }
    func until(_ e: UInt64) -> String { "until \(Say.clock(e, tz)) (\(Say.left(e - now)) left)" }
    let hostItems = hosts.map { h in
        ExceptionItem(revoke: validHost(h.host) ? .revokeHost(host: h.host) : nil,
                      title: "Revoke: \(Say.marked(h.grantee)) may reach \(Say.name(Say.short(h.host))) \(until(h.expiresUnix))",
                      full: Say.name(h.host), grantee: Say.marked(h.grantee))
    }
    let exceptions = (live + unended.filter { $0.notInForce != nil }).map { e -> ExceptionItem in
        let file = e.path.map { Say.shortFile($0, home: home) } ?? "a file (inode \(e.inode))"
        let grantee = Say.marked(e.grantee)
        let title = e.notInForce.map { _ in "Revoke: \(grantee)'s exception for \(file) is no longer in force" }
            ?? "Revoke: \(grantee) may read \(file) \(until(e.expiresUnix))"
        let whole = e.path.map { Say.file($0, home: home) } ?? file
        return ExceptionItem(revoke: e.path.map { .revoke(file: $0) }, title: title,
                             full: e.notInForce.map { "\(whole). \(Say.sentence(Say.marked($0)))" } ?? whole, grantee: grantee)
    } + hostItems
    let pause = st.guards.pauseUntilUnix.flatMap { $0 > now ? $0 : nil }

    func model(_ state: MenuState, _ line: String, _ detail: String?, _ help: Help? = nil) -> MenuModel {
        MenuModel(state: state, firstLine: line, detail: detail,
                  exceptions: exceptions, running: true, paused: pause != nil,
                  recent: latest.map { recentItems($0, now: Date(timeIntervalSince1970: TimeInterval(now)), tz: tz) }, help: help)
    }

    if st.mode != "enforce" {
        return model(.notFully("Guard is only observing"), "Not fully protected: Guard is only observing.",
                     "It records what it would stop, and stops nothing.", .observing)
    }
    if st.selfProtection != true {
        let note = (st.selfProtectionNote ?? "").isEmpty ? "this guardd does not report self-protection" : st.selfProtectionNote!
        return model(.notFully(note), "Not fully protected: Guard cannot protect itself.",
                     "An agent with administrator rights could stop or change it.", .unprotected(note))
    }
    if let until = pause {
        return model(.paused(until: until), "Paused until \(Say.clock(until, tz)). Install scripts are still stopped.",
                     "Agents may read most of your credential files until then.")
    }
    let ends = live.map(\.expiresUnix) + hosts.map(\.expiresUnix)
    if let first = ends.min() {
        let line = ends.count == 1
            ? "Guard on. 1 exception ends at \(Say.clock(first, tz))."
            : "Guard on. \(ends.count) exceptions; the first ends at \(Say.clock(first, tz))."
        return model(.exception(count: ends.count, firstEnds: first), line, nil)
    }
    // The counts from coverage; until coverage has been read, what Guard has
    // seen.
    if let c = counts {
        return model(.on, "Guard on. \(Say.plural(c.enforced, "credential file", "credential files")) enforced, "
            + "\(Say.plural(c.gaps, "gap", "gaps")) shown.", nil)
    }
    let blocks = Int(clamping: st.blocksSeen)
    return model(.on, "Guard on. \(Say.plural(blocks, "block", "blocks")) since it started.", nil)
}

/// A block's time, for History.
func blockTime(_ b: WordedBlock, _ tz: TimeZone) -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_GB")
    f.timeZone = tz
    f.dateFormat = "d MMM HH:mm:ss"
    return f.string(from: Date(timeIntervalSince1970: TimeInterval(b.block.unixMs) / 1000))
}

/// What History says of the exceptions Guard holds back, still in the
/// guards file but never applied: which, and why. Nil when there is none.
func notInForceNote(_ exceptions: [GuardStatus.Exception], now: UInt64, home: String) -> String? {
    let held = exceptions.filter { $0.expiresUnix > now && $0.notInForce != nil }
    guard !held.isEmpty else { return nil }
    return held.map { e in
        let file = e.path.map { Say.shortFile($0, home: home) } ?? "a file (inode \(e.inode))"
        return "No longer in force: \(Say.marked(e.grantee))'s exception for \(file). \(Say.sentence(Say.marked(e.notInForce ?? "")))"
    }.joined(separator: " ")
}

/// The change that ends the exception listed now for this block's file, in
/// force or held back, or for its host. Nil when there is none.
func revocable(_ b: WordedBlock, _ guards: GuardStatus.Guards?, now: UInt64) -> Change? {
    if let host = b.words.host {
        return (guards?.hosts ?? []).contains { $0.expiresUnix > now && $0.host == host } && validHost(host) ? .revokeHost(host: host) : nil
    }
    return (guards?.exceptions ?? []).contains { $0.expiresUnix > now && $0.path == b.words.file } ? .revoke(file: b.words.file) : nil
}

/// Who did it and with which program, in Guard's own words: "“cat”, started by
/// Claude Code". An older `guard` names the program alone.
func chainWords(_ b: WordedBlock) -> String {
    // An alert of Guard's analyser, or a session paused at its request: the
    // analyser said it, no program of the session's did.
    if b.block.event == "analyser" || b.block.rule == "R-041" { return "Guard's analyser" }
    return b.words.who ?? b.words.tool
}

/// A block's outcome, as History says it. One this app does not know is
/// still shown, in plain words.
func outcomeWords(_ outcome: String) -> String {
    switch outcome {
    case "denied": "Stopped"
    case "would_deny": "Would have been stopped"
    case "allowed_by_exception": "Allowed by your exception"
    case "observed_while_paused": "Allowed while paused"
    case "told": "Allowed"
    default: plainWords(outcome)
    }
}

/// A value such as "some_new_outcome" as words: "Some new outcome".
func plainWords(_ value: String) -> String {
    let words = value.replacingOccurrences(of: "_", with: " ").trimmingCharacters(in: .whitespacesAndNewlines)
    guard let first = words.first else { return "Unknown" }
    return String(first).uppercased() + words.dropFirst()
}

/// What a block's card says and offers. The first button, the default,
/// changes nothing: Don’t Allow where Guard offers Allow, and OK where there
/// is nothing to choose.
struct CardWords: Equatable {
    let title: String
    let text: String
    let buttons: [String]
    /// What the app says once Report as Wrong is recorded.
    let reported: String
}

func cardWords(_ b: WordedBlock, home: String = NSHomeDirectory()) -> CardWords { cardWords(AlertGroup(b), now: Date(), home: home) }

/// The card of the newest of G, saying when it came and how often.
func cardWords(_ g: AlertGroup, now: Date, tz: TimeZone = .current, home: String = NSHomeDirectory()) -> CardWords {
    let b = g.latest
    let cut = cutNames(b, home: home).map { "\n" + $0 }.joined()
    let when = (cut.isEmpty ? "" : "\n" + cut) + "\n\n" + whenWords(g, now: now, tz: tz)
    let buttons = [b.allowOffered ? "Don’t Allow" : "OK", "Report as Wrong"] + (b.allowOffered ? ["Allow for 8 Hours…"] : [])
    let reported = "Recorded on this Mac only. " + (b.block.outcome == "denied" ? "Guard still stops it." : "Nothing else changes.")
    if b.refused {
        let why = b.words.why.map { "\n\nWhy: \($0)." } ?? ""
        let none = b.words.refusal.map { "\n\nNo exception is offered: \($0)." } ?? ""
        return CardWords(title: b.words.title, text: cardBody(b.words.body, allow: b.allowOffered) + when + why + none, buttons: buttons, reported: reported)
    }
    if ["told", "allowed_by_exception", "observed_while_paused"].contains(b.block.outcome) {
        return CardWords(title: b.words.title, text: cardBody(b.words.body, allow: false) + when, buttons: buttons, reported: reported)
    }
    return CardWords(title: outcomeWords(b.block.outcome), text: b.words.line, buttons: buttons, reported: reported)
}

/// One read of Guard at a time, and a read asked for during one is not
/// lost: it runs once that one ends, so the menu catches up after a change
/// such as Pause or Allow.
struct RefreshGate {
    private var running = false
    private var again = false

    /// Whether to start a read now; if one is running, one more is queued.
    mutating func begin() -> Bool {
        if running {
            again = true
            return false
        }
        running = true
        return true
    }

    /// The read has ended: whether to start the one queued meanwhile.
    mutating func end() -> Bool {
        running = false
        defer { again = false }
        return again
    }
}

/// Whether a phrase shown in an open window, read at READAT, is due to be
/// read again: `guard phrase --rotate` may have changed it meanwhile. Nil is
/// one still being read.
func phraseDue(readAt: Date?, now: Date) -> Bool {
    guard let age = readAt.map({ now.timeIntervalSince($0) }) else { return false }
    return age >= 30 || age < 0
}

/// When the reads for an open window may begin: one at a time, at most one
/// waiting, and none sooner than APART seconds after the last began, so that
/// a state that keeps changing never fills the queue.
struct SpacedReads {
    enum Step: Equatable {
        case read
        /// Come back, with `waited`, after so many seconds.
        case wait(TimeInterval)
        /// One is running or waiting already, and another follows it.
        case joined
    }

    let apart: TimeInterval
    private var began: Date?
    private var running = false
    /// Whether one was asked for since the one running began.
    private(set) var waiting = false

    init(apart: TimeInterval = 3) { self.apart = apart }

    mutating func ask(_ now: Date) -> Step {
        if running || waiting {
            waiting = true
            return .joined
        }
        return next(now)
    }

    mutating func ended(_ now: Date) -> Step? {
        running = false
        return waiting ? next(now) : nil
    }

    mutating func waited(_ now: Date) -> Step { next(now) }

    private mutating func next(_ now: Date) -> Step {
        // A clock set back says nothing of how long ago that was.
        let age = began.map { now.timeIntervalSince($0) } ?? apart
        let left = age < 0 ? 0 : apart - age
        waiting = left > 0
        if waiting { return .wait(left) }
        began = now
        running = true
        return .read
    }
}
