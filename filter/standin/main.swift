import Darwin
import Foundation

// guard-filter-standin: a small program that stands in for the filter in a VM
// that cannot approve the real one. It builds the ask line with the function
// the filter builds its own with (`askLine`), sends it over the same channel
// (`NetworkChannel`) and holds for the answer as the filter holds a flow
// (`FlowHold`), so what guardd does with an ask is shown with real tokens.
// It is signed ad hoc with the filter's identifier by filter/build.sh and
// never placed in the bundle or in an install.
//
// It shows nothing of what the system delivers to a real filter: which
// token a flow carries, whether a name is present, whether a flow is held;
// and nothing of activation or the approvals. Never run on the development
// host: it asks the guardd of the machine it runs on.

/// This process's own audit token, whole, as `task_info` gives it.
func ownAuditToken() -> Data? {
    var token = audit_token_t()
    var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
    let status = withUnsafeMutablePointer(to: &token) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
        }
    }
    guard status == KERN_SUCCESS else { return nil }
    return withUnsafeBytes(of: &token) { Data($0) }
}

func say(_ text: String) {
    FileHandle.standardError.write(Data("guard-filter-standin: \(text)\n".utf8))
}

/// The verdict a hold resolved to.
final class Answer {
    var verdict = FlowVerdict.drop
}

switch parseStandinArguments(Array(CommandLine.arguments.dropFirst())) {
case .failure(.message(let why)):
    say("\(why)\n\(standinUsage)")
    exit(2)
case .success(let ask):
    guard let own = ownAuditToken() else {
        say("cannot read this process's own audit token")
        exit(2)
    }
    if ask.printToken {
        print(tokenWords(own).map(String.init).joined(separator: ","))
        exit(0)
    }
    let appToken = ask.token.map(tokenData) ?? own
    let processToken: Data? = ask.noProcessToken ? nil : (ask.processToken.map(tokenData) ?? own)
    guard let line = askLine(appToken: appToken, processToken: processToken, address: ask.address, hostname: ask.hostname, port: ask.port) else {
        say("no ask line could be made")
        exit(2)
    }
    let answer = Answer()
    let done = DispatchSemaphore(value: 0)
    FlowHold(line: line, transport: NetworkChannel(serviceName: { ask.service ?? networkServiceName() }), scheduler: DispatchScheduler()) { verdict in
        answer.verdict = verdict
        done.signal()
    }.start()
    done.wait()
    print(answer.verdict == .allow ? "allow" : "drop")
    exit(answer.verdict == .allow ? 0 : 1)
}
