import Foundation

// The stand-in filter's command line, read by a pure function so that its
// host test needs no filter, no guardd and no run of the stand-in itself.

/// What one run of the stand-in asks: whose tokens, which destination.
struct StandinAsk: Equatable {
    /// The app token's eight words; nil for the stand-in's own.
    var token: [UInt32]?
    /// The process token's eight words; nil for the stand-in's own, and
    /// ignored where `noProcessToken` is set.
    var processToken: [UInt32]?
    var noProcessToken = false
    /// Print the stand-in's own token's eight words and send nothing, so that a
    /// later run can send a process's token that has since gone.
    var printToken = false
    var address: String?
    var hostname: String?
    var port: UInt16?
    /// The service to ask, or nil for the one the filter would ask.
    var service: String?
}

enum StandinArgumentError: Error, Equatable {
    case message(String)
}

let standinUsage = """
usage: guard-filter-standin [--token W0,...,W7] [--process-token W0,...,W7 | --no-process-token] [--address ADDRESS [--hostname NAME] [--port PORT]] [--service NAME] | --print-token
Sends one ask for a flow to guardd's network service and prints the verdict, allow or drop; the exit status is 0 for allow, 1 for drop and 2 for a bad command line.
With no --token it sends its own audit token for both; --address names the flow's remote endpoint, and with none the ask is by tokens alone. --print-token prints its own token's words and sends nothing.
"""

/// Eight 32-bit words, decimal, comma separated.
func parseTokenWords(_ text: String) -> [UInt32]? {
    let parts = text.split(separator: ",", omittingEmptySubsequences: false)
    guard parts.count == 8 else { return nil }
    var words: [UInt32] = []
    for part in parts {
        guard let word = UInt32(part) else { return nil }
        words.append(word)
    }
    return words
}

/// The words' bytes, as `audit_token_t` holds them.
func tokenData(_ words: [UInt32]) -> Data {
    var data = Data()
    for var word in words {
        withUnsafeBytes(of: &word) { data.append(contentsOf: $0) }
    }
    return data
}

/// `arguments` as the stand-in's ask, or the first thing wrong with them.
/// A name or address is taken as given, however odd: the stand-in sends
/// what it is told, so that guardd's own refusal of a bad one is what shows.
func parseStandinArguments(_ arguments: [String]) -> Result<StandinAsk, StandinArgumentError> {
    var ask = StandinAsk()
    var rest = arguments[...]
    func fail(_ why: String) -> Result<StandinAsk, StandinArgumentError> { .failure(.message(why)) }
    while let flag = rest.popFirst() {
        switch flag {
        case "--no-process-token":
            ask.noProcessToken = true
        case "--print-token":
            ask.printToken = true
        case "--token", "--process-token", "--address", "--hostname", "--port", "--service":
            guard let value = rest.popFirst() else { return fail("\(flag) needs a value") }
            switch flag {
            case "--token":
                guard let words = parseTokenWords(value) else { return fail("--token is eight comma separated 32-bit numbers, not \(value)") }
                ask.token = words
            case "--process-token":
                guard let words = parseTokenWords(value) else { return fail("--process-token is eight comma separated 32-bit numbers, not \(value)") }
                ask.processToken = words
            case "--address":
                guard !value.isEmpty else { return fail("--address is empty") }
                ask.address = value
            case "--hostname":
                guard !value.isEmpty else { return fail("--hostname is empty") }
                ask.hostname = value
            case "--port":
                guard let port = UInt16(value) else { return fail("--port is a number from 0 to 65535, not \(value)") }
                ask.port = port
            default:
                guard !value.isEmpty else { return fail("--service is empty") }
                ask.service = value
            }
        default:
            return fail("unknown argument \(flag)")
        }
    }
    if ask.noProcessToken && ask.processToken != nil {
        return fail("--process-token and --no-process-token are both given")
    }
    if ask.printToken && (ask.token != nil || ask.processToken != nil || ask.noProcessToken || ask.address != nil || ask.hostname != nil || ask.port != nil) {
        return fail("--print-token sends nothing, so it takes no token or destination")
    }
    if ask.address == nil && (ask.hostname != nil || ask.port != nil) {
        return fail("--hostname and --port describe a destination; give --address too")
    }
    return .success(ask)
}
