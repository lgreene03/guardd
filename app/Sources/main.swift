import AppKit

// Guard's menu bar app. With no argument it runs as a menu bar item with no
// Dock icon. Two arguments are for checking it without a screen:
//
//   --dump            print the menu as it would show now, and the card's
//                     buttons for the latest blocks
//   --snapshot DIR    draw the icons, the block card, the confirmations,
//                     History, Coverage and the first run to PNG files in DIR

let args = Array(CommandLine.arguments.dropFirst())
let app = NSApplication.shared
// The developer's login shell is asked for its PATH on the first read, off
// the main thread, not before the app starts.
let searchPath = Once { developerSearchPath() }
let guardMenu = GuardMenu(service: CommandService(searchPath: { searchPath.get() }))

switch args.first {
case nil:
    app.setActivationPolicy(.accessory)
    app.delegate = guardMenu
    app.run()
case "--dump" where args.count == 1:
    guardMenu.dump()
case "--snapshot" where args.count == 2:
    app.setActivationPolicy(.prohibited)
    // Drawn off screen, an alert's background is transparent, which in dark
    // mode leaves white text on nothing: draw every file in light mode, so
    // they look the same wherever they are made. The icon strip draws both.
    app.appearance = NSAppearance(named: .aqua)
    do {
        try guardMenu.snapshot(to: URL(fileURLWithPath: args[1], isDirectory: true))
    } catch {
        FileHandle.standardError.write(Data("snapshot: \(error)\n".utf8))
        exit(1)
    }
default:
    FileHandle.standardError.write(Data("usage: Guard [--dump | --snapshot DIR]\n".utf8))
    exit(2)
}
