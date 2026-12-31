import Foundation
import NetworkExtension
import os.log

// guard-filter's data provider: a minimal NEFilterDataProvider holding no
// policy of its own. On a new flow it reads the flow's two tokens and its
// destination, pauses the flow, and asks guardd for a verdict over the
// channel of Channel.swift, holding the flow for guardd's answer (`FlowHold`). With
// no answer within the hold, or an answer it cannot read, the flow is
// dropped, closed when guardd cannot answer.

let log = OSLog(subsystem: "local.guard", category: "filter")

final class FilterDataProvider: NEFilterDataProvider {
    private let channel = NetworkChannel(serviceName: { networkServiceName() })

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        os_log("startFilter", log: log, type: .default)
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        os_log("stopFilter reason=%d", log: log, type: .default, reason.rawValue)
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        // A bare marker, naming no flow: the flow's own description too,
        // `%{public}@`, would put every flow's endpoints in the persistent
        // unified log, the developer's own and ones outside any session
        // included.
        os_log("handleNewFlow", log: log, type: .default)
#if PROBE
        os_log("probe flow %{public}@", log: log, type: .default, Self.probeFacts(for: flow))
#endif
        guard let line = Self.ask(for: flow) else {
            return NEFilterNewFlowVerdict.drop()
        }
        FlowHold(line: line, transport: channel, scheduler: DispatchScheduler()) { verdict in
            self.resumeFlow(flow, with: verdict == .allow ? NEFilterNewFlowVerdict.allow() : NEFilterNewFlowVerdict.drop())
        }.start()
        return NEFilterNewFlowVerdict.pause()
    }

#if PROBE
    /// The facts of a flow a probe reads, in a probe build alone and in a VM
    /// alone: each token's process identifier and its version (words 5 and 7
    /// of an `audit_token_t`), whether the flow carries a name, and its
    /// address and port.
    private static func probeFacts(for flow: NEFilterFlow) -> String {
        func ids(_ token: Data?) -> String {
            guard let token else { return "none" }
            let words = tokenWords(token)
            return "pid \(words[5]) version \(words[7])"
        }
        let socket = flow as? NEFilterSocketFlow
        let host = socket.flatMap { $0.remoteEndpoint as? NWHostEndpoint }
        return "app \(ids(flow.sourceAppAuditToken)), process \(ids(flow.sourceProcessAuditToken)), name \(socket?.remoteHostname == nil ? "absent" : "present"), address \(host?.hostname ?? "none"), port \(host?.port ?? "none")"
    }
#endif

    /// `flow`'s own ask, as `control::network::Ask` reads one, or nil with
    /// no source application token, or where no line could be made, which
    /// is a drop. A flow whose remote endpoint is not yet known
    /// [NEFilterFlow.h] is asked about by its tokens alone, with no
    /// destination, so `guardd` can still refuse it to a session refused
    /// anything unlisted. The line itself is `askLine`'s, which the
    /// stand-in for this filter builds too.
    private static func ask(for flow: NEFilterFlow) -> String? {
        guard let appToken = flow.sourceAppAuditToken else { return nil }
        let socket = flow as? NEFilterSocketFlow
        let host = socket.flatMap { $0.remoteEndpoint as? NWHostEndpoint }
        return askLine(appToken: appToken, processToken: flow.sourceProcessAuditToken, address: host?.hostname, hostname: socket?.remoteHostname, port: host.flatMap { UInt16($0.port) })
    }
}
