import Foundation

// guard-filter's channel to guardd and the ask line it sends, kept apart from
// NetworkExtension so that the filter, its host tests and the stand-in that
// stands for it in a VM all build the same line and use the same channel.

/// `guard-filter`'s own channel to `guardd`: a new flow's two tokens and
/// its destination, sent as one line of JSON over the launchd Mach service
/// `networkServiceName` gives, answered with one verdict. Plain libxpc, not
/// `NSXPCConnection`: `guardd`'s listener answers a "request"/"reply"
/// string pair (`crates/xpc`), the same raw shape `guard` reaches the
/// control service with from Rust, not Foundation's object-proxying
/// protocol, which has nothing of that shape on the other end here.
///
/// The name is asked for at each send, since an upgrade moves `guardd` to its
/// other slot, whose service has another name; a connection to the name
/// before is cancelled, which fails its asks, and they are sent again. One
/// libxpc reports invalid is made again on the next send. One interrupted is
/// kept: it is shared by every ask in flight, and launchd sends on to
/// `guardd` once it has been started again.
final class NetworkChannel: Transport {
    private let serviceName: () -> String
    private let lock = NSLock()
    private var connection: xpc_connection_t?
    private var connectedTo = ""

    init(serviceName: @escaping () -> String) {
        self.serviceName = serviceName
    }

    func current() -> xpc_connection_t {
        lock.lock()
        defer { lock.unlock() }
        let name = serviceName()
        if let c = connection {
            if name == connectedTo {
                return c
            }
            xpc_connection_cancel(c)
        }
        let c = xpc_connection_create_mach_service(name, nil, UInt64(XPC_CONNECTION_MACH_SERVICE_PRIVILEGED))
        xpc_connection_set_event_handler(c) { _ in }
        xpc_connection_activate(c)
        connection = c
        connectedTo = name
        return c
    }

    private func discard(_ c: xpc_connection_t) {
        lock.lock()
        defer { lock.unlock() }
        if let held = connection, held === c {
            xpc_connection_cancel(c)
            connection = nil
        }
    }

    func send(_ line: String, _ done: @escaping (SendOutcome) -> Void) {
        let c = current()
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_string(message, "request", line)
        xpc_connection_send_message_with_reply(c, message, nil) { reply in
            if xpc_get_type(reply) == XPC_TYPE_DICTIONARY {
                done(.reply(xpc_dictionary_get_string(reply, "reply").map { String(cString: $0) }))
                return
            }
            if reply === XPC_ERROR_CONNECTION_INVALID {
                self.discard(c)
            }
            done(.failed)
        }
    }

    deinit {
        if let c = connection {
            xpc_connection_cancel(c)
        }
    }
}

/// `control::paths::NETWORK_SERVICE`, the filter's service before its slot.
let networkService = "local.guard.network"

/// `control::paths::ACTIVE_SLOT`: the slot of the `guardd` that enforces.
let activeSlotPath = "/Library/Application Support/Guard/active-slot"

/// The service of the `guardd` in the slot the file at `path` names; the bare
/// name where there is no such file, or where it is not a
/// plain file only `owner` can write, or names no slot.
func networkServiceName(path: String = activeSlotPath, owner: uid_t = 0) -> String {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return networkService }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == owner, st.st_mode & 0o022 == 0 else { return networkService }
    var bytes = [UInt8](repeating: 0, count: 3)
    let n = read(fd, &bytes, 3)
    guard n > 0 else { return networkService }
    switch String(decoding: bytes[0..<n], as: UTF8.self) {
    case "a", "a\n": return networkService + ".a"
    case "b", "b\n": return networkService + ".b"
    default: return networkService
    }
}

/// `Scheduler` on a global dispatch queue: nothing waits on a thread while
/// a flow is held.
struct DispatchScheduler: Scheduler {
    func after(_ delay: TimeInterval, _ work: @escaping () -> Void) {
        DispatchQueue.global().asyncAfter(deadline: .now() + delay, execute: work)
    }
}

/// An audit token's eight 32-bit words, read whole, matching
/// `audit_token_t` (`bsm/audit.h`): kept opaque here, as
/// `control::network::AuditToken` is, since decoding one to a process
/// identifier and its version is `guardd`'s own job, by `libbsm.h`.
func tokenWords(_ token: Data) -> [UInt32] {
    var words = [UInt32](repeating: 0, count: 8)
    token.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
        for i in 0..<min(8, raw.count / 4) {
            words[i] = raw.loadUnaligned(fromByteOffset: i * 4, as: UInt32.self)
        }
    }
    return words
}

/// One flow's ask, as `control::network::Ask` reads one: the app's token,
/// the process's where there is one, and the destination where the flow's
/// remote endpoint is known (`address` nil for a flow whose is not yet,
/// asked about by its tokens alone). `hostname` is the name the client
/// chose, where the flow carries one; `port` is absent for a flow with none.
/// Keys are sorted, so one flow gives one line, byte for byte.
func askLine(appToken: Data, processToken: Data?, address: String?, hostname: String?, port: UInt16?) -> String? {
    var ask: [String: Any] = ["v": 1, "app_token": tokenWords(appToken)]
    if let processToken {
        ask["process_token"] = tokenWords(processToken)
    }
    if let address {
        var destination: [String: Any] = ["address": address]
        if let hostname {
            destination["hostname"] = hostname
        }
        if let port {
            destination["port"] = port
        }
        ask["destination"] = destination
    }
    guard let data = try? JSONSerialization.data(withJSONObject: ask, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
    return String(data: data, encoding: .utf8)
}
