// GuardFilterHarness: the app that embeds and activates guard-filter
// in a VM. A system extension is discovered
// from Contents/Library/SystemExtensions of a main application bundle at
// activation [Installing]; a bare .systemextension cannot be activated on
// its own. This app holds no policy of its own and is not Guard.app: it
// exists only to carry the extension into the VM and drive the two
// developer dialogs macOS asks for.
//
// Usage, run as the embedding app in the dedicated AMFI-off VM:
//   GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness activate
//   GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness enable
//   GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness status
//   GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness disable
//   GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness deactivate
// disable turns the filter's configuration off and deactivate removes the
// extension, so that a VM is left as it was found.
import Foundation
import NetworkExtension
import SystemExtensions
import os.log

private let log = OSLog(subsystem: "local.guard", category: "filter-harness")
let extensionIdentifier = "local.guard.filter"

final class Delegate: NSObject, OSSystemExtensionRequestDelegate {
    let done: () -> Void
    init(done: @escaping () -> Void) { self.done = done }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        os_log("actionForReplacingExtension: existing=%{public}@ new=%{public}@ -> replace", log: log, type: .default, existing.bundleVersion, ext.bundleVersion)
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        os_log("requestNeedsUserApproval: the first developer dialog is now pending at the VM's console", log: log, type: .default)
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        if properties.isEmpty {
            print("extension \(extensionIdentifier): none known to the system")
        }
        for p in properties {
            print("extension \(p.bundleIdentifier) \(p.bundleShortVersion) (\(p.bundleVersion)): enabled \(p.isEnabled), awaiting approval \(p.isAwaitingUserApproval), uninstalling \(p.isUninstalling)")
        }
        done()
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        os_log("didFinishWithResult: %{public}@", log: log, type: .default, result == .completed ? "completed" : "willCompleteAfterReboot")
        done()
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        os_log("didFailWithError: %{public}@", log: log, type: .default, String(describing: error))
        done()
    }
}

func activate() {
    let group = DispatchGroup()
    group.enter()
    let delegate = Delegate(done: { group.leave() })
    let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main)
    request.delegate = delegate
    os_log("submitting activation request for %{public}@", log: log, type: .default, extensionIdentifier)
    OSSystemExtensionManager.shared.submitRequest(request)
    // Pending user approval can wait indefinitely; bound this run's own wait.
    let result = group.wait(timeout: .now() + 600)
    os_log("%{public}@", log: log, type: .default, result == .timedOut ? "timed out after 600s waiting for the extension request" : "activation request finished")
}

// The requests below are answered on a global queue: the main thread waits
// for them, so the main queue would never deliver the reply.
func deactivate() {
    let group = DispatchGroup()
    group.enter()
    let delegate = Delegate(done: { group.leave() })
    let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .global())
    request.delegate = delegate
    os_log("submitting deactivation request for %{public}@", log: log, type: .default, extensionIdentifier)
    OSSystemExtensionManager.shared.submitRequest(request)
    let result = group.wait(timeout: .now() + 600)
    os_log("%{public}@", log: log, type: .default, result == .timedOut ? "timed out after 600s waiting for the deactivation request" : "deactivation request finished")
}

func enableFilter() {
    let manager = NEFilterManager.shared()
    let group = DispatchGroup()
    group.enter()
    manager.loadFromPreferences { loadError in
        if let loadError { os_log("loadFromPreferences error: %{public}@", log: log, type: .error, String(describing: loadError)) }
        let configuration = NEFilterProviderConfiguration()
        configuration.filterSockets = true
        configuration.filterPackets = false
        configuration.filterDataProviderBundleIdentifier = extensionIdentifier
        manager.providerConfiguration = configuration
        manager.localizedDescription = "Guard Filter"
        manager.isEnabled = true
        manager.saveToPreferences { saveError in
            if let saveError {
                os_log("saveToPreferences error: %{public}@", log: log, type: .error, String(describing: saveError))
            } else {
                os_log("saveToPreferences ok: the second developer dialog, filtering network traffic, is now pending if not already granted", log: log, type: .default)
            }
            group.leave()
        }
    }
    _ = group.wait(timeout: .now() + 60)
}

func disableFilter() {
    let manager = NEFilterManager.shared()
    let group = DispatchGroup()
    group.enter()
    manager.loadFromPreferences { loadError in
        if let loadError { os_log("loadFromPreferences error: %{public}@", log: log, type: .error, String(describing: loadError)) }
        manager.isEnabled = false
        manager.saveToPreferences { saveError in
            if let saveError {
                os_log("saveToPreferences error: %{public}@", log: log, type: .error, String(describing: saveError))
            } else {
                os_log("saveToPreferences ok: the filter's configuration is saved as off", log: log, type: .default)
            }
            group.leave()
        }
    }
    _ = group.wait(timeout: .now() + 60)
}

func status() {
    let manager = NEFilterManager.shared()
    let loaded = DispatchGroup()
    loaded.enter()
    manager.loadFromPreferences { loadError in
        if let loadError {
            print("filter configuration: not read (\(loadError))")
        } else {
            print("filter configuration: enabled \(manager.isEnabled)")
        }
        loaded.leave()
    }
    _ = loaded.wait(timeout: .now() + 30)
    let group = DispatchGroup()
    group.enter()
    let delegate = Delegate(done: { group.leave() })
    let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .global())
    request.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(request)
    _ = group.wait(timeout: .now() + 30)
}

let arguments = CommandLine.arguments
switch arguments.count > 1 ? arguments[1] : "" {
case "activate": activate()
case "enable": enableFilter()
case "status": status()
case "disable": disableFilter()
case "deactivate": deactivate()
default:
    print("usage: GuardFilterHarness [activate|enable|status|disable|deactivate]")
    exit(2)
}
