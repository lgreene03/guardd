import Foundation

/// Alerts that say the same thing, close together in time: shown once, with
/// how many there were.
struct AlertGroup: Equatable {
    /// Newest first; never empty.
    let blocks: [WordedBlock]
    /// Whether there may be more like these, older than the oldest read.
    var more = false

    var latest: WordedBlock { blocks[0] }
    var count: Int { blocks.count }
    /// How many different acts they are, by program, rule and file: one
    /// card describes only one.
    var acts: Int { Set(blocks.map(Alike.act.key)).count }
    var times: String { more ? "\(count) or more times" : "\(count) times" }

    init(_ blocks: [WordedBlock], more: Bool = false) {
        self.blocks = blocks
        self.more = more
    }

    init(_ b: WordedBlock) { blocks = [b] }
}

/// What makes two alerts alike.
enum Alike {
    /// The same act by the same session: one line of History.
    case act
    /// The same words of the same session, whatever the file, program or
    /// rule: one line of the menu. Guard's self-test is one line however many
    /// files it tried and whenever, so it never crowds out the rest.
    case words

    func key(_ b: WordedBlock) -> [String] {
        if self == .words, b.selfTest { return ["self-test", b.block.outcome] }
        let words = [b.words.title, b.block.outcome, b.block.session]
        return self == .words ? words : words + [b.block.rule, b.words.file, b.words.tool]
    }
}

/// BLOCKS, oldest first as `guard log` gives them, as groups, newest first.
/// An alert joins the group like it if that group's last came within GAP
/// seconds, so one said again tomorrow is a line of its own. OLDEST is when
/// the first alert read came, where there may be earlier ones (`oldestRead`).
func grouped(_ blocks: [WordedBlock], _ alike: Alike, gap: TimeInterval = 600, oldest: UInt64? = nil) -> [AlertGroup] {
    func near(_ later: WordedBlock, _ earlier: UInt64) -> Bool {
        (alike == .words && later.selfTest) || Double(later.block.unixMs) - Double(earlier) <= gap * 1000
    }
    var groups: [[WordedBlock]] = []
    var open: [[String]: Int] = [:]
    for b in blocks.reversed() {
        let key = alike.key(b)
        if let i = open[key], let last = groups[i].last, near(last, b.block.unixMs) {
            groups[i].append(b)
        } else {
            open[key] = groups.count
            groups.append([b])
        }
    }
    // Only a line that reaches back to the end of what was read can go on
    // beyond it.
    return groups.map { g in AlertGroup(g, more: oldest.map { near(g[g.count - 1], $0) } ?? false) }
}

/// When the first of BLOCKS came, where LIMIT cut them short; else nil.
func oldestRead(_ blocks: [WordedBlock], limit: Int) -> UInt64? {
    blocks.count >= limit ? blocks.first?.block.unixMs : nil
}

/// How many of the newest alerts the menu reads.
let menuAlerts = 200

/// One of the latest alerts, as the menu lists it.
struct RecentItem: Equatable {
    let title: String
    let group: AlertGroup
}

/// The MOST newest, and the self-test's line where it falls among them,
/// which takes the place of none.
func recentItems(_ blocks: [WordedBlock], now: Date, tz: TimeZone = .current, most: Int = 3) -> [RecentItem] {
    var items: [RecentItem] = []
    var others = 0
    for g in grouped(blocks, .words, oldest: oldestRead(blocks, limit: menuAlerts)) where others < most {
        let test = g.latest.selfTest
        if !test { others += 1 }
        let outcome = g.latest.block.outcome
        let title = !test ? Say.marked(g.latest.words.title)
            : outcome == "denied" ? "Guard’s self-test was stopped" : "Guard’s self-test: \(outcomeWords(outcome).lowercased())"
        items.append(RecentItem(title: "\(Say.when(g.latest.date, now: now, tz))  \(title)\(g.count == 1 ? "" : ", \(g.times)")", group: g))
    }
    return items
}

/// What History is searched for to list the alerts of the menu's line G.
func historySearch(_ g: AlertGroup) -> String {
    g.latest.selfTest ? "Guard's self-test" : "\(g.latest.words.title) \(g.latest.block.session)"
}

/// When a card's alerts came: "Today at 21:32, 25 times since 21:20." Where
/// there may be more, the first read may not be the first.
func whenWords(_ g: AlertGroup, now: Date, tz: TimeZone = .current) -> String {
    let last = Say.day(g.latest.date, now: now, tz)
    guard g.count > 1, let first = g.blocks.last else { return "\(last)." }
    return "\(last), \(g.times) since \(Say.since(first.date, g.latest.date, tz))\(g.more ? " or earlier" : "")."
}

/// Where the act was aimed, as History lists it. An address and the host it
/// was looked up as are two names; the analyser's ids are Guard's own.
func placeWords(_ b: WordedBlock, home: String) -> String {
    if b.block.event == "analyser" { return Say.marked(b.words.file) }
    if b.words.host != nil, b.words.file.hasSuffix(")"), let r = b.words.file.range(of: " (") {
        return "\(Say.name(String(b.words.file[..<r.lowerBound]))) (\(Say.name(String(b.words.file[r.upperBound...].dropLast()))))"
    }
    return Say.file(b.words.file, home: home)
}

/// BODY as a card says it. The words are a notification's, which send the
/// reader to the guard command for what a card has a button for. Only what
/// is outside quotation marks is changed: inside them is a name.
func cardBody(_ body: String, allow: Bool) -> String {
    let swaps = [("To allow it once you know why, see guard log.", allow ? "To allow it once you know why, choose Allow for 8 Hours." : ""),
                 ("To allow it once you do, see guard log.", allow ? "To allow it once you do, choose Allow for 8 Hours." : ""),
                 ("guard log shows what it tried.", ""), ("guard log shows what it did.", "")]
    var out = ""
    for (i, part) in body.split(separator: "“", omittingEmptySubsequences: false).enumerated() {
        let end = i == 0 ? part.startIndex : (part.firstIndex(of: "”") ?? part.endIndex)
        out += (i == 0 ? "" : "“") + part[..<end] + swaps.reduce(String(part[end...])) { $0.replacingOccurrences(of: $1.0, with: $1.1) }
    }
    return out.replacingOccurrences(of: "  ", with: " ").trimmingCharacters(in: .whitespaces)
}

/// The names the words of B's card cut short, whole, one per line.
func cutNames(_ b: WordedBlock, home: String) -> [String] {
    let body = b.words.body
    guard body.contains("…"), b.block.event != "analyser" else { return [] }
    var names: [String] = []
    if let host = b.words.host {
        if !body.contains(host) { names.append("Host: \(Say.name(host))") }
    } else if !body.contains(Say.tilde(b.words.file, home: home)) {
        names.append("File: \(Say.file(b.words.file, home: home))")
    }
    // guard cuts the name it gives by itself too.
    let program = b.words.tool.hasSuffix("…") ? b.block.process.split(separator: "/").last.map(String.init) ?? b.words.tool : b.words.tool
    if !body.contains(program) { names.append("Program: \(Say.name(program))") }
    return names
}

/// Which alerts History shows.
enum HistoryFilter: String, CaseIterable {
    case all = "Everything"
    case stopped = "Stopped"
    case letThrough = "Let Through"

    func keeps(_ b: WordedBlock) -> Bool {
        switch self {
        case .all: true
        case .stopped: b.block.outcome == "denied"
        case .letThrough: b.block.outcome != "denied"
        }
    }
}

/// History's lines for BLOCKS, oldest first: those FILTER keeps that hold
/// every word of SEARCH, whatever its case, in what History or the card says.
func historyRows(_ blocks: [WordedBlock], filter: HistoryFilter = .all, search: String = "", oldest: UInt64? = nil, home: String) -> [AlertGroup] {
    let wanted = search.split(whereSeparator: \.isWhitespace)
    return grouped(blocks.filter { b in
        guard filter.keeps(b) else { return false }
        if wanted.isEmpty { return true }
        let said = [b.words.title, b.words.line, chainWords(b), Say.tilde(b.words.file, home: home), outcomeWords(b.block.outcome), b.block.rule, b.block.session].joined(separator: "\n")
        return wanted.allSatisfy { said.range(of: $0, options: [.caseInsensitive, .diacriticInsensitive]) != nil }
    }, .act, oldest: oldest)
}

/// What an empty History says: why it is empty, in the middle of the table.
/// READ is how many were read, nil before the first answer.
func historyEmpty(read: Int?, error: ServiceError?) -> String {
    if let error { return "Guard’s history cannot be read now: \(error.plain)." }
    guard let read else { return "Reading Guard’s history…" }
    return read == 0 ? "Nothing stopped yet.\nWhat Guard stops, and what it lets through and tells you of, is listed here."
        : "Nothing matches. Clear the search or show everything."
}
