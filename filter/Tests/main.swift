import Foundation

// Tests for how guard-filter holds a flow for guardd's answer and reads a
// reply: everything below NetworkExtension. A plain program, so it needs
// only the Command Line Tools: filter/test.sh builds and runs it. It exits
// non-zero on the first failure. Time is virtual, so an eight-second hold
// takes no time to test.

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

/// A scheduler on virtual time: work runs in time order when `run` is
/// called, and `now` is the time of the work running.
final class VirtualTime: Scheduler {
    var now: TimeInterval = 0
    private var queue: [(at: TimeInterval, seq: Int, work: () -> Void)] = []
    private var seq = 0

    func after(_ delay: TimeInterval, _ work: @escaping () -> Void) {
        seq += 1
        queue.append((now + delay, seq, work))
    }

    func run() {
        while !queue.isEmpty {
            queue.sort { ($0.at, $0.seq) < ($1.at, $1.seq) }
            let next = queue.removeFirst()
            now = next.at
            next.work()
        }
    }
}

/// A transport that answers each send as `answer` says, given the send's
/// number from zero: a reply at once, a reply after a delay, a failure, or
/// nothing at all.
final class FakeGuardd: Transport {
    enum Answer {
        case reply(String?)
        case replyAfter(TimeInterval, String)
        case fail
        case silent
    }
    let time: VirtualTime
    let answer: (Int) -> Answer
    var sends: [TimeInterval] = []

    init(_ time: VirtualTime, _ answer: @escaping (Int) -> Answer) {
        self.time = time
        self.answer = answer
    }

    func send(_ line: String, _ done: @escaping (SendOutcome) -> Void) {
        let n = sends.count
        sends.append(time.now)
        switch answer(n) {
        case .reply(let text): done(.reply(text))
        case .replyAfter(let delay, let text): time.after(delay) { done(.reply(text)) }
        case .fail: done(.failed)
        case .silent: break
        }
    }
}

let allowLine = #"{"v":1,"verdict":"allow"}"#
let dropLine = #"{"v":1,"verdict":"drop"}"#

/// Holds one flow against `guardd` to the end of virtual time, and gives
/// every verdict it resolved with and when.
func hold(_ answer: @escaping (Int) -> FakeGuardd.Answer) -> (verdicts: [FlowVerdict], at: [TimeInterval], sends: [TimeInterval]) {
    let time = VirtualTime()
    let guardd = FakeGuardd(time, answer)
    var verdicts: [FlowVerdict] = []
    var at: [TimeInterval] = []
    FlowHold(line: "{}", transport: guardd, scheduler: time) { v in
        verdicts.append(v)
        at.append(time.now)
    }.start()
    time.run()
    return (verdicts, at, guardd.sends)
}

// The figure guardd holds its own answers by (control::network::HOLD).
equal(holdBudget, 8.0, "the hold")

// A reply is read strictly; anything but an allow is a drop.
equal(verdict(fromReply: allowLine), .allow, "allow")
equal(verdict(fromReply: dropLine), .drop, "drop")
for bad in [
    "",
    "allow",
    #""allow""#,
    #"{"v":2,"verdict":"allow"}"#,
    #"{"v":1.5,"verdict":"allow"}"#,
    #"{"v":true,"verdict":"allow"}"#,
    #"{"v":"1","verdict":"allow"}"#,
    #"{"verdict":"allow"}"#,
    #"{"v":1,"verdict":"maybe"}"#,
    #"{"v":1,"verdict":"allow","extra":1}"#,
    #"{"v":1,"verdict":["allow"]}"#,
    #"[{"v":1,"verdict":"allow"}]"#,
] {
    equal(verdict(fromReply: bad), .drop, "unreadable reply \(bad)")
}

// guardd answers at once: its verdict, once.
var r = hold { _ in .reply(allowLine) }
equal(r.verdicts, [.allow], "an answer at once")
r = hold { _ in .reply(dropLine) }
equal(r.verdicts, [.drop], "a drop at once")

// A reply with no "reply" string, as a panicking handler gives: a drop.
r = hold { _ in .reply(nil) }
equal(r.verdicts, [.drop], "a reply holding nothing")

// guardd never answers: the flow is dropped at the end of the hold, not
// allowed, and not before.
r = hold { _ in .silent }
equal(r.verdicts, [.drop], "no answer")
equal(r.at, [holdBudget], "dropped when the hold ends")

// guardd stopped and started again: the first sends fail, then it
// answers, well within the hold, and its verdict is the flow's.
r = hold { n in n < 12 ? .fail : .reply(allowLine) }
equal(r.verdicts, [.allow], "answered once started again")
equal(r.sends.count, 13, "sent again after each failure")
expect(r.at[0] < holdBudget, "within the hold")

// guardd answers late, past one second, but within the hold: its verdict, not a
// guess.
r = hold { _ in .replyAfter(5.0, dropLine) }
equal(r.verdicts, [.drop], "a late drop")
equal(r.at, [5.0], "when it came")
r = hold { _ in .replyAfter(5.0, allowLine) }
equal(r.verdicts, [.allow], "a late allow")

// guardd answers only after the hold: the flow was already dropped, and
// the late allow changes nothing.
r = hold { _ in .replyAfter(holdBudget + 1, allowLine) }
equal(r.verdicts, [.drop], "an answer after the hold")
equal(r.at, [holdBudget], "dropped when the hold ended")

// guardd stays down: sent again every retry until the hold ends, then
// dropped, and never sent after.
r = hold { _ in .fail }
equal(r.verdicts, [.drop], "guardd down throughout")
expect(r.sends.allSatisfy { $0 <= holdBudget }, "nothing sent after the hold")
expect(r.sends.count >= Int(holdBudget / retryDelay), "sent again throughout the hold: \(r.sends.count)")

// The ask line: one flow gives one line, byte for byte, the line the Rust
// side's own test (crates/control/src/network.rs) reads back as an ask. The
// fixture holds one line for each case below, in order.
let fixturePath = ProcessInfo.processInfo.environment["ASK_LINES"] ?? "Tests/ask-lines.txt"
let fixture = (try? String(contentsOfFile: fixturePath, encoding: .utf8)) ?? ""
let fixtureLines = fixture.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)

func tokenOf(_ first: UInt32) -> Data {
    tokenData((0..<8).map { first + UInt32($0) })
}
let app = tokenOf(1)
let process = tokenOf(11)

struct AskCase {
    let name: String
    let app: Data
    let process: Data?
    let address: String?
    let hostname: String?
    let port: UInt16?
}
let askCases = [
    AskCase(name: "app token only", app: app, process: nil, address: nil, hostname: nil, port: nil),
    AskCase(name: "both tokens, a name and a port", app: app, process: process, address: "93.184.216.34", hostname: "example.com", port: 443),
    AskCase(name: "no name", app: app, process: process, address: "203.0.113.9", hostname: nil, port: 8080),
    AskCase(name: "no port", app: app, process: process, address: "198.51.100.7", hostname: "registry.example.test", port: nil),
    AskCase(name: "a port with no name or process token", app: app, process: nil, address: "192.0.2.1", hostname: nil, port: 22),
    AskCase(name: "an IPv6 address", app: app, process: process, address: "2001:db8::1", hostname: nil, port: 443),
    AskCase(name: "words of the full width", app: tokenData([4294967295, 0, 1, 0, 2, 0, 3, 0]), process: nil, address: nil, hostname: nil, port: nil),
]
equal(fixtureLines.count, askCases.count, "the fixture holds one ask line for each case, read from \(fixturePath)")
for (i, c) in askCases.enumerated() where i < fixtureLines.count {
    let line = askLine(appToken: c.app, processToken: c.process, address: c.address, hostname: c.hostname, port: c.port)
    equal(line, fixtureLines[i], "the ask line for \(c.name)")
}
// The same flow, asked again, is the same line, whatever the order the
// dictionary holds its keys in.
for _ in 0..<20 {
    equal(askLine(appToken: app, processToken: process, address: "93.184.216.34", hostname: "example.com", port: 443), fixtureLines[1], "one flow, one line")
}
// A name or an address with characters JSON escapes is still one line.
let odd = askLine(appToken: app, processToken: nil, address: "a/b\"c", hostname: "d\\e", port: nil) ?? ""
expect(!odd.contains("\n") && odd.contains("a/b"), "slashes are not escaped and a line holds no newline: \(odd)")

// The words of a token and back.
equal(tokenWords(tokenOf(1)), [1, 2, 3, 4, 5, 6, 7, 8], "a token read as eight words")
equal(tokenData(tokenWords(tokenOf(21))), tokenOf(21), "words and back")
equal(tokenWords(Data([1, 0, 0, 0])), [1, 0, 0, 0, 0, 0, 0, 0], "a short token is padded with zero words, not read past its end")

// The stand-in's command line.
func parsed(_ args: [String]) -> StandinAsk? {
    if case .success(let ask) = parseStandinArguments(args) { return ask }
    return nil
}
func refused(_ args: [String]) -> Bool {
    if case .failure = parseStandinArguments(args) { return true }
    return false
}
equal(parsed([]), StandinAsk(), "no arguments: its own tokens, no destination, the filter's service")
let words = "1,2,3,4,5,6,7,8"
let withDestination = parsed(["--address", "93.184.216.34", "--hostname", "example.com", "--port", "443"])
equal(withDestination?.address, "93.184.216.34", "an address")
equal(withDestination?.hostname, "example.com", "a name")
equal(withDestination?.port, 443, "a port")
equal(parsed(["--token", words])?.token, [1, 2, 3, 4, 5, 6, 7, 8], "a token's words")
equal(parsed(["--process-token", words])?.processToken, [1, 2, 3, 4, 5, 6, 7, 8], "a process token's words")
equal(parsed(["--no-process-token"])?.noProcessToken, true, "no process token")
equal(parsed(["--print-token"])?.printToken, true, "print the token, send nothing")
equal(parsed(["--address", "1.2.3.4"])?.printToken, false, "an ask is not a print")
do {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("filter-slot-\(getpid())")
    try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let file = dir.appendingPathComponent("active-slot").path
    func named(_ text: String, mode: Int = 0o644, owner: uid_t = getuid()) -> String {
        try! Data(text.utf8).write(to: URL(fileURLWithPath: file))
        try! FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: file)
        return networkServiceName(path: file, owner: owner)
    }
    equal(networkServiceName(path: file, owner: getuid()), networkService, "no active-slot: the bare name")
    equal(named("a\n"), "local.guard.network.a", "slot a's service")
    equal(named("b"), "local.guard.network.b", "slot b's service")
    for bad in ["", "c\n", "a\n\n", "ab", "../a"] {
        equal(named(bad), networkService, "\(bad.debugDescription) names no slot")
    }
    equal(named("b\n", mode: 0o666), networkService, "a file others can write names no slot")
    equal(named("b\n", owner: getuid() + 1), networkService, "nor one another user owns")
    _ = named("b\n")
    let link = dir.appendingPathComponent("link").path
    try! FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: file)
    equal(networkServiceName(path: link, owner: getuid()), networkService, "nor a link")
    for f in [link, file, dir.path] { try! FileManager.default.removeItem(atPath: f) }
}
do {
    var name = "local.guard.filter-test.a"
    let channel = NetworkChannel(serviceName: { name })
    let first = channel.current()
    equal(channel.current() === first, true, "one connection while the name stays")
    name = "local.guard.filter-test.b"
    let second = channel.current()
    equal(second === first, false, "another connection once the name changes")
    equal(channel.current() === second, true, "and that one is kept")
}
equal(parsed(["--service", "local.guard.other"])?.service, "local.guard.other", "another service")
for bad in [
    ["--token"], ["--token", "1,2,3"], ["--token", "1,2,3,4,5,6,7,x"], ["--token", "1,2,3,4,5,6,7,4294967296"], ["--token", "1,2,3,4,5,6,7,8,9"], ["--token", ",,,,,,,"],
    ["--print-token", "--address", "1.2.3.4"], ["--print-token", "--token", "1,2,3,4,5,6,7,8"], ["--print-token", "--no-process-token"],
    ["--process-token", "1,2"], ["--process-token", words, "--no-process-token"],
    ["--address"], ["--address", ""], ["--hostname", "example.com"], ["--port", "443"], ["--address", "1.2.3.4", "--port", "65536"], ["--address", "1.2.3.4", "--port", "-1"],
    ["--address", "1.2.3.4", "--port", "http"], ["--address", "1.2.3.4", "--hostname", ""], ["--service", ""], ["--bogus"], ["address"],
] {
    expect(refused(bad), "a bad command line is refused: \(bad)")
}

print("guard-filter tests: \(checks) checks passed")
