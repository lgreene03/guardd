import Foundation

/// What to do when Guard is not doing its whole job: what is wrong, what it
/// means now, and what to try, in order. No AppKit, so it can be tested.
struct Help: Equatable {
    let title: String
    let text: String
    let steps: [String]
    /// Whether one of the steps is in System Settings, Full Disk Access.
    let settings: Bool
    /// What to copy and run in Terminal, when a step asks for it. Always one
    /// of the two fixed lines below, never made from anything read.
    let command: String?
    /// The cause as a program gave it, for whoever helps.
    let technical: String

    /// Guard's own programs, asked what is wrong and to remove Guard. The app
    /// runs neither: both are for the developer's own Terminal.
    static let ask = "sudo '\(Change.setup)' status"
    static let remove = "sudo '\(Change.setup)' uninstall"

    static let settingsPage = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

    static let notInstalled = Help(
        title: "Guard Is Not Installed",
        text: "This app only shows what Guard does. Guard itself is not on this Mac, so nothing is guarded.",
        steps: ["To use Guard, run its installer. The shield in the menu bar turns green once Guard is on.",
                "If you removed Guard on purpose, choose Quit Guard’s Menu and move this app to the Trash."],
        settings: false, command: nil, technical: "Not found: \(CommandService.installed)")

    static func notRunning(_ why: String) -> Help {
        Help(title: "Guard Is Not Running",
             text: "Nothing is guarded now: an agent or an install script can read your credential files. If you can, stop your agents until the shield is green again.",
             steps: ["Wait half a minute. macOS starts Guard again by itself.",
                     "Until Apple grants Guard the right to run everywhere, it starts only on a Mac with System Integrity Protection off, such as a test Mac. Do not turn that off on the Mac you work on.",
                     "Check Full Disk Access, without which Guard cannot start. In System Settings, Privacy & Security, Full Disk Access, Guard Daemon must be on. It may be listed as guardd.",
                     "Restart the Mac.",
                     "If the shield is still red, copy the command below and run it in Terminal. It changes nothing and says how Guard’s program last ended. Terminal asks for your password, as for any command run with sudo. Then run Guard’s installer again."],
             settings: true, command: ask, technical: why)
    }

    static func noAnswer(_ why: String) -> Help {
        Help(title: "Guard Did Not Answer",
             text: "Guard may be busy. What it guards may still be guarded, but this app cannot say so.",
             steps: ["Wait a minute. The app asks again every few seconds, and the shield turns green when Guard answers.",
                     "If it goes on, restart the Mac."],
             settings: false, command: ask, technical: why)
    }

    static func refused(_ why: String) -> Help {
        Help(title: "This App Cannot Tell How Guard Is",
             text: "Guard was asked, and did not say how it is. What it guards may still be guarded, but this app cannot say so.",
             steps: ["Wait a minute. The app asks again every few seconds.",
                     "If it goes on, choose Quit Guard’s Menu, then open Guard from Applications again.",
                     "If that does not help, copy the command below and run it in Terminal. It changes nothing and says how Guard is. Terminal asks for your password, as for any command run with sudo."],
             settings: false, command: ask, technical: why)
    }

    static func unreadable(_ why: String) -> Help {
        Help(title: "This App Cannot Read Guard’s Answer",
             text: "Guard is running, but this app cannot say how well. The two are most likely different versions.",
             steps: ["Choose Quit Guard’s Menu, then open Guard from Applications again.",
                     "If that does not help, run Guard’s installer again. It puts in the app and Guard of one version."],
             settings: false, command: nil, technical: why)
    }

    static let observing = Help(
        title: "Guard Is Only Observing",
        text: "Guard writes down what it would stop, and stops nothing. An agent or an install script can read your credential files.",
        steps: ["Guard’s installer always sets it to stop things, so this was set by hand. To have Guard stop things again, run its installer again."],
        settings: false, command: nil, technical: "guardd’s mode is not enforce.")

    static func unprotected(_ why: String) -> Help {
        Help(title: "Guard Cannot Protect Itself",
             text: "Guard still stops agents reading your credential files, but an agent with administrator rights could stop or change Guard.",
             steps: ["Do not run an agent with sudo until this is put right.", "Restart the Mac.", "If this does not go away, run Guard’s installer again."],
             settings: false, command: ask, technical: why)
    }
}

/// What is said when there is no phrase to show, so no change is offered: a
/// confirmation or a password prompt without the phrase is what a look-alike
/// is. A Guard that is not running can still be removed, from Terminal.
func phraseRefusal(_ e: ServiceError, uninstalling: Bool) -> (text: String, command: String?) {
    let why = "Guard starts every confirmation and password prompt with your phrase, so it makes no change without it. "
    switch e {
    case .notInstalled:
        return ("Guard is not installed on this Mac, so there is nothing to change.", nil)
    case .notRunning where uninstalling:
        return (why + "Guard is not running, so it cannot give the phrase. Nothing was changed.\n\n"
            + "You can still remove Guard: copy the command and run it in Terminal, which asks for your password itself.", Help.remove)
    case .notRunning:
        return (why + "Guard is not running, so it cannot give the phrase. Nothing was changed. Choose What to Do… in Guard’s menu.", nil)
    case .noAnswer, .refused, .unreadable:
        return (why + "It cannot show it now: \(e.words). Nothing was changed.", nil)
    }
}
