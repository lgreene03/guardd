import Foundation
import NetworkExtension
import os.log

os_log("guard-filter starting", log: log, type: .default)
NEProvider.startSystemExtensionMode()
dispatchMain()
