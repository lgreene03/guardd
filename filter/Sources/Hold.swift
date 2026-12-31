import Foundation

// How guard-filter holds a flow for guardd's answer, kept apart from
// NetworkExtension so its host tests need neither a filter nor a guardd.

/// How long a flow is held for an answer before it is dropped: under the
/// ten seconds a paused UDP flow lasts (`NEFilterNewFlowVerdict.pause()`'s
/// own documentation), and long enough for launchd
/// to start `guardd` again and for its seed. The same figure as
/// `control::network::HOLD`, which `guardd` reads.
let holdBudget: TimeInterval = 8.0

/// How long after a failed send the ask is sent again, as when `guardd`
/// has just stopped and launchd has not yet started it.
let retryDelay: TimeInterval = 0.25

enum FlowVerdict: Equatable {
    case allow
    case drop
}

/// `control::network::Reply` read strictly: exactly `v` 1 and a `verdict`
/// of `allow` or `drop`. Anything else is a drop, never an allow.
func verdict(fromReply line: String) -> FlowVerdict {
    guard let data = line.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data),
          let reply = object as? [String: Any],
          Set(reply.keys) == ["v", "verdict"],
          let version = reply["v"] as? NSNumber, CFGetTypeID(version) == CFNumberGetTypeID(), version.doubleValue == 1,
          let verdict = reply["verdict"] as? String
    else {
        return .drop
    }
    return verdict == "allow" ? .allow : .drop
}

/// What one send gave back.
enum SendOutcome {
    /// A reply, its "reply" string, or nil where it held none.
    case reply(String?)
    /// No reply: the connection was interrupted or is not there.
    case failed
}

protocol Transport {
    func send(_ line: String, _ done: @escaping (SendOutcome) -> Void)
}

protocol Scheduler {
    func after(_ delay: TimeInterval, _ work: @escaping () -> Void)
}

/// One flow held for its answer. It is sent once, and sent again after
/// `retry` each time the send fails, until a reply comes or `budget`
/// passes; then the flow is dropped. `resolve` is called exactly once.
final class FlowHold {
    private let line: String
    private let transport: Transport
    private let scheduler: Scheduler
    private let retry: TimeInterval
    private let budget: TimeInterval
    private let resolve: (FlowVerdict) -> Void
    private let lock = NSLock()
    private var done = false

    init(line: String, transport: Transport, scheduler: Scheduler, budget: TimeInterval = holdBudget, retry: TimeInterval = retryDelay, resolve: @escaping (FlowVerdict) -> Void) {
        self.line = line
        self.transport = transport
        self.scheduler = scheduler
        self.budget = budget
        self.retry = retry
        self.resolve = resolve
    }

    func start() {
        scheduler.after(budget) { self.finish(.drop) }
        attempt()
    }

    private var finished: Bool {
        lock.lock()
        defer { lock.unlock() }
        return done
    }

    private func attempt() {
        if finished {
            return
        }
        transport.send(line) { outcome in
            switch outcome {
            case .reply(let text):
                self.finish(text.map { verdict(fromReply: $0) } ?? .drop)
            case .failed:
                self.scheduler.after(self.retry) { self.attempt() }
            }
        }
    }

    private func finish(_ v: FlowVerdict) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first {
            resolve(v)
        }
    }
}
