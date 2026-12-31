import AppKit

// Draws the app's menu, cards and windows from a stand-in Guard, to PNG files
// in a folder, for looking at without an installed Guard or a screen. It is a
// program of its own: Guard.app holds none of this and cannot be told to use
// it. Nothing is put on the screen.
// Usage: pictures DIR

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: pictures DIR\n".utf8))
    exit(2)
}
let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try! FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

enum Look: String, CaseIterable {
    case light, dark
    var appearance: NSAppearance { NSAppearance(named: self == .light ? .aqua : .darkAqua)! }
}

/// What drawing alone does not show, checked as the pictures are made.
func expect(_ ok: Bool, _ what: String) {
    if ok { return }
    FileHandle.standardError.write(Data("FAILED: \(what)\n".utf8))
    exit(1)
}

func each<T: NSView>(_ type: T.Type, in view: NSView) -> [T] {
    ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { each(type, in: $0) }
}

func says(_ window: NSWindow, _ words: String) -> Bool {
    each(NSTextField.self, in: window.contentView!).contains { $0.stringValue.contains(words) }
}

/// Every button and picture in VIEW says to VoiceOver what it is, no two
/// buttons say the same, and Tab stops at nothing that only holds words.
func audit(_ view: NSView, _ name: String) {
    let buttons = each(NSButton.self, in: view).filter { !$0.isHidden && !($0.superview is NSScroller) }
    let names = buttons.map { b in b.accessibilityLabel().flatMap { $0.isEmpty ? nil : $0 } ?? b.title }
    expect(!names.contains(""), "\(name): a button has no name")
    expect(Set(names).count == names.count, "\(name): two buttons have one name: \(names)")
    for i in each(NSImageView.self, in: view) where i.image != nil {
        let said = i.accessibilityLabel() ?? ""
        expect(!said.isEmpty || i.image?.accessibilityDescription?.isEmpty == false, "\(name): a picture has no name")
    }
    for t in each(NSTextField.self, in: view) where !t.isEditable {
        expect(!t.canBecomeKeyView, "\(name): Tab stops at “\(t.stringValue.prefix(40))”")
    }
}

func wait(_ seconds: TimeInterval) { RunLoop.main.run(until: Date().addingTimeInterval(seconds)) }

/// VIEW on a window's own background, which a view drawn alone lacks.
func draw(_ view: NSView, _ name: String, _ look: Look) {
    let window = view.window ?? {
        let w = NSWindow(contentRect: view.frame, styleMask: [.titled], backing: .buffered, defer: true)
        w.contentView = view
        return w
    }()
    window.appearance = look.appearance
    audit(view, name)
    view.layoutSubtreeIfNeeded()
    // A table makes its rows on the next turn of the run loop.
    RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    view.layoutSubtreeIfNeeded()
    let size = view.bounds.size
    guard let content = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { fatalError(name) }
    view.cacheDisplay(in: view.bounds, to: content)
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: content.pixelsWide, pixelsHigh: content.pixelsHigh, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = size
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    look.appearance.performAsCurrentDrawingAppearance {
        NSColor.windowBackgroundColor.setFill()
        NSRect(origin: .zero, size: size).fill()
        content.draw(in: NSRect(origin: .zero, size: size), from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: false, hints: nil)
    }
    NSGraphicsContext.restoreGraphicsState()
    let file = folder.appendingPathComponent("\(name)-\(look.rawValue).png")
    try! rep.representation(using: .png, properties: [:])!.write(to: file)
}

func draw(_ alert: NSAlert, _ name: String, _ look: Look) {
    alert.window.appearance = look.appearance
    alert.layout()
    draw(alert.window.contentView!, name, look)
}

/// The menu's items as rows: macOS draws a real menu only on the screen, so
/// this shows its words, order and what can be chosen, not its exact look.
func rows(_ menu: NSMenu) -> NSView {
    let stack = NSStackView()
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 6
    stack.edgeInsets = NSEdgeInsets(top: 10, left: 14, bottom: 10, right: 14)
    for item in menu.items {
        if item.isSeparatorItem {
            let line = NSBox()
            line.boxType = .separator
            line.widthAnchor.constraint(equalToConstant: 380).isActive = true
            stack.addArrangedSubview(line)
            continue
        }
        let text = NSTextField(labelWithString: item.title)
        if let styled = item.attributedTitle { text.attributedStringValue = styled } else {
            text.font = .menuFont(ofSize: 0)
            text.textColor = item.isEnabled ? .labelColor : .disabledControlTextColor
        }
        var parts: [NSView] = [text]
        if let image = item.image { parts.insert(NSImageView(image: image), at: 0) }
        if item.submenu != nil { parts.append(NSTextField(labelWithString: "▸")) }
        stack.addArrangedSubview(NSStackView(views: parts))
    }
    stack.frame = NSRect(origin: .zero, size: stack.fittingSize)
    return stack
}

func menu(_ service: StandIn) -> NSMenu {
    let m = GuardMenu(service: service)
    m.dump()
    let menu = NSMenu()
    menu.autoenablesItems = false
    m.fill(menu)
    return menu
}

let user = NSHomeDirectory()
let aws = StandIn.exception("\(user)/.aws/credentials", "agent session 800.2 only", 7 * 3600 + 58 * 60)
let host: [String: Any] = ["host": "docs.example.com", "grantee": "agent session 800.2 only", "expires_unix": StandIn.now + 5 * 3600]
let sshHeld = StandIn.exception("\(user)/.ssh/id_ed25519", "the Apple program com.apple.ssh", 3600, held: "SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add")
let longGrant = StandIn.exception("\(user)/" + (0 ..< 10).map { "a-very-long-folder-name-\($0)" }.joined(separator: "/") + "/credentials", "agent session 800.2 only", 3600)

let on = StandIn(state: .success(StandIn.status(seen: 7)), blocks: .success(StandIn.someDay))
let stopped = ServiceError.notRunning(StandIn.notAnswering)
let states: [(String, StandIn)] = [
    ("on", on),
    ("on-no-blocks", StandIn(state: .success(StandIn.status()))),
    ("on-one-block", StandIn(state: .success(StandIn.status(seen: 1)), blocks: .success([StandIn.block("read", seq: 1, ago: 240)]))),
    ("on-forty-in-a-minute", StandIn(state: .success(StandIn.status(seen: 47)), blocks: .success(StandIn.burst))),
    ("on-one-repeated", StandIn(state: .success(StandIn.status(seen: 32)), blocks: .success(StandIn.repeated))),
    ("on-two-hundred", StandIn(state: .success(StandIn.status(seen: 200)), blocks: .success(StandIn.many))),
    ("on-after-self-test", StandIn(state: .success(StandIn.status(seen: 12)), blocks: .success(StandIn.afterSelfTest))),
    ("on-odd-names", StandIn(state: .success(StandIn.status(exceptions: [longGrant], seen: 3)), blocks: .success(StandIn.odd))),
    ("observing", StandIn(state: .success(StandIn.status(mode: "observe", seen: 1)), blocks: .success([StandIn.block("read_observed", seq: 1, ago: 240)]))),
    ("no-self-protection", StandIn(state: .success(StandIn.status(protected: false)))),
    ("paused", StandIn(state: .success(StandIn.status(pause: StandIn.now + 900, seen: 7)), blocks: .success(StandIn.someDay))),
    ("exception", StandIn(state: .success(StandIn.status(exceptions: [aws, sshHeld], hosts: [host], seen: 7)), blocks: .success(StandIn.someDay))),
    ("exception-host-only", StandIn(state: .success(StandIn.status(hosts: [host], seen: 7)), blocks: .success(StandIn.someDay))),
    ("stopped", StandIn(state: .failure(stopped), blocks: .failure(stopped), words: .failure(stopped), running: false)),
    ("not-installed", StandIn(state: .failure(.notInstalled), blocks: .failure(stopped), words: .failure(stopped), running: false)),
    ("no-answer", StandIn(state: .failure(.noAnswer("Guard took too long to answer")), blocks: .success([]))),
    ("refused", StandIn(state: .failure(.refused(StandIn.refusal)), blocks: .failure(.refused(StandIn.refusal)))),
    ("unreadable", StandIn(state: .failure(.unreadable("guard status gave an answer the app cannot read")), blocks: .failure(.unreadable("guard log gave a line the app cannot read")))),
]

// An open menu whose words alone change keeps its items, so the one chosen
// with the keyboard or VoiceOver stays chosen.
do {
    let m = GuardMenu(service: on)
    let menu = NSMenu()
    func state(_ s: StandIn) -> MenuModel { makeModel(status: s.state, latest: try? s.blocks.get(), now: StandIn.now, home: user) }
    m.show(state(on))
    m.fill(menu)
    let before = menu.items
    m.show(state(StandIn(state: .success(StandIn.status(seen: 8)), blocks: on.blocks)))
    m.fill(menu)
    expect(zip(before, menu.items).allSatisfy { $0 === $1 } && menu.items[0].title == "Guard on. 8 blocks since it started.", "the same items, with the new words")
    expect(menu.items[0].attributedTitle?.string == menu.items[0].title, "as drawn too")
    m.show(state(StandIn(state: .success(StandIn.status(pause: StandIn.now + 900, seen: 8)), blocks: on.blocks)))
    m.fill(menu)
    expect(menu.items.contains { $0.title == "Resume Now…" } && !menu.items.contains { $0.title == "Pause" }, "and other items for another state")
}

let main = GuardMenu(service: on)

// What was read before Guard changed, or before the display slept, is not said
// of how it is now.
do {
    let service = Changing(StandIn(state: .success(StandIn.status(pause: StandIn.now + 900, seen: 7))))
    let m = GuardMenu(service: service)
    func line() -> String {
        let menu = NSMenu()
        m.fill(menu)
        return menu.items[0].title
    }
    func screens(_ name: Notification.Name) { m.onlookerChanged(Notification(name: name)) }
    m.dump()
    m.take(on.state)
    expect(line() == "Guard on. 7 blocks since it started.", "coverage read during a pause is not counted after it: \(line())")
    screens(NSWorkspace.screensDidSleepNotification)
    expect(line() == "Reading Guard’s state…", "with the display asleep nothing is known: \(line())")

    service.now = on
    service.slow = 0.5
    screens(NSWorkspace.screensDidWakeNotification)
    wait(0.1)
    screens(NSWorkspace.screensDidSleepNotification)
    service.now = StandIn(state: .failure(stopped))
    wait(1.5)
    expect(line() == "Reading Guard’s state…", "an answer that comes after the display slept is dropped: \(line())")
    // A wake that goes unheard: opening the menu is enough.
    m.menuNeedsUpdate(NSMenu())
    wait(1.5)
    expect(line() == "Not protected: Guard is not running.", "opened, the menu reads again: \(line())")
    screens(NSWorkspace.screensDidSleepNotification)
}

// A click that goes on is followed by another read of the phrase: macOS's
// prompt carries the one it is then, shown first where it changed. No choice
// made meanwhile is lost, and none comes between a click and its prompt.
do {
    let old = "amber ladder quiet river", new = "other words here now"
    let cancelled: NSDictionary = [NSAppleScript.errorNumber: -128]
    /// What is shown and run, in order, after CHOOSE, each dialog answered as
    /// REPLY says: COUNT of them, however long they take, and any that follow.
    func follow(_ count: Int, _ choose: (GuardMenu) -> Void, made: ((GuardMenu, Changing) -> String)? = nil, _ reply: @escaping (GuardMenu, Changing, NSAlert, Int) -> NSApplication.ModalResponse) -> [String] {
        let service = Changing(on)
        service.now.words = .success(old)
        let m = GuardMenu(service: service)
        var seen: [String] = []
        m.answer = { a in
            let said = a.informativeText
            seen.append(a.messageText + (said.contains(old) ? " old" : said.contains(new) ? " new" : ""))
            return reply(m, service, a, seen.count)
        }
        m.runScript = { script in
            seen.append("macOS: " + (script.contains("'uninstall'") ? "uninstall" : script.contains("'allow'") ? "allow" : script.contains("'revoke'") ? "revoke" : script.contains("'60m'") ? "pause 60" : "pause 15")
                + (script.contains("'--export-history'") ? " exporting" : "") + (script.contains(old) ? " old" : script.contains(new) ? " new" : ""))
            return made.map { ($0(m, service), nil) } ?? (nil, cancelled)
        }
        choose(m)
        let until = Date().addingTimeInterval(20)
        while Date() < until, seen.count < count { wait(0.05) }
        wait(0.5)
        return seen
    }
    func pause(_ m: GuardMenu, _ minutes: Int) { m.confirmThenPerform(.pause(minutes: minutes)) { .pause(minutes: minutes, phrase: $0) } }
    func same(_ got: [String], _ want: [String], _ what: String) { expect(got == want, "\(what): \(got)") }

    same(follow(2, { pause($0, 15) }) { _, _, _, _ in .alertSecondButtonReturn }, ["Pause Guard? old", "macOS: pause 15 old"], "a phrase that has not changed")
    same(follow(3, { pause($0, 15) }) { _, s, _, n in
        if n == 1 { s.now.words = .success(new) }
        return .alertSecondButtonReturn
    }, ["Pause Guard? old", "Pause Guard? new", "macOS: pause 15 new"], "one changed while the confirmation was open")
    same(follow(2, { pause($0, 15) }) { _, s, _, n in
        if n == 1 { s.now.words = .failure(stopped) }
        return .alertSecondButtonReturn
    }, ["Pause Guard? old", "Guard Made No Change"], "none to be had after the click")
    same(follow(3, { $0.openUninstall() }) { _, s, a, n in
        if n == 1 {
            s.now.words = .success(new)
            each(NSButton.self, in: a.accessoryView!).first { $0.title.hasPrefix("Export") }?.performClick(nil)
        }
        return .alertSecondButtonReturn
    }, ["Uninstall Guard? old", "Uninstall Guard? new", "macOS: uninstall exporting new"], "the uninstall sheet, its history choice kept")

    same(follow(5, { pause($0, 15) }) { m, s, _, n in
        if n == 1 {
            s.now.words = .success(new)
            pause(m, 60)
            pause(m, 60)
            pause(m, 15)
        }
        return .alertSecondButtonReturn
    }, ["Pause Guard? old", "Pause Guard? new", "macOS: pause 15 new", "Pause Guard? new", "macOS: pause 60 new"],
         "a change chosen while another's confirmation is open waits, once, and neither click is lost")
    for (how, first) in [("given up", NSApplication.ModalResponse.alertFirstButtonReturn), ("made", .alertSecondButtonReturn)] {
        var again = false
        let seen = follow(first == .alertSecondButtonReturn ? 5 : 4, { pause($0, 15) }) { m, _, _, n in
            if n == 1 { m.openUninstall() } else if !again {
                again = true
                pause(m, 60)
                return .alertFirstButtonReturn
            }
            return n == 1 ? first : .alertSecondButtonReturn
        }
        same(seen.filter { !$0.hasPrefix("macOS: pause 15") }, ["Pause Guard? old", "Uninstall Guard? old", "Pause Guard? old", "macOS: pause 60 old"], "what waits comes when the first is \(how)")
    }
    same(follow(4, { $0.openUninstall() }) { _, _, _, n in n == 1 ? .alertThirdButtonReturn : .alertSecondButtonReturn },
         ["Uninstall Guard? old", "Pause Guard Instead?", "Pause Guard? old", "macOS: pause 60 old"], "Pause Instead")

    same(follow(4, { pause($0, 15) }) { m, s, _, n in
        if n == 1 {
            pause(m, 60)
            s.now.words = .failure(stopped)
        } else { s.now.words = .success(old) }
        return .alertSecondButtonReturn
    }, ["Pause Guard? old", "Guard Made No Change", "Pause Guard? old", "macOS: pause 60 old"], "what waits is asked about after one with no phrase")
    same(follow(2, { $0.openUninstall() }, made: { _, _ in "" }) { m, _, _, n in
        if n == 1 { pause(m, 60) }
        return .alertSecondButtonReturn
    }, ["Uninstall Guard? old", "macOS: uninstall old"], "nothing is asked of a Guard that is being removed")
    NSApp.windows.first { $0.title == "Uninstalling Guard" }?.close()

    // The Allow made first adds to who may read the file, and a read of the
    // state from before it is still on its way.
    let file = "\(user)/.aws/credentials"
    let allow = Change.allow(file: file, tool: "cat", block: nil, grantee: nil)
    func ask(_ m: GuardMenu) { m.confirmThenPerform(allow) { .allow(StandIn.someDay[0], home: user, phrase: $0) } }
    func holding(_ who: [String]) -> StandIn {
        StandIn(state: .success(StandIn.status(exceptions: who.map { StandIn.exception(file, $0, 3600) })), words: .success(old))
    }
    var named = ""
    let one = "agent session 800.2 only", two = "agent session 900.1 only"
    _ = follow(5, {
        $0.take(holding([one]).state)
        ask($0)
    }, made: { m, s in
        if s.slow == 0 {
            s.now = holding([one])
            s.slow = 0.3
            m.menuNeedsUpdate(NSMenu())
            Thread.sleep(forTimeInterval: 0.1)
            s.now = holding([one, two])
        }
        return "Done."
    }) { m, _, a, n in
        if n == 1 { m.confirmRevoke(.revoke(file: file)) }
        if a.messageText == "Revoke the Exception?" { named = a.informativeText }
        return .alertSecondButtonReturn
    }
    expect(named.contains("May read it now: \(one); \(two)"), "a revoke that waited names everyone it ends: \(named)")

    // The same change, chosen again while what came of it is shown.
    var twice = false
    let again = follow(6, ask, made: { _, _ in "Done." }) { m, _, a, _ in
        if a.messageText == "Exception Granted", !twice {
            twice = true
            ask(m)
        }
        return .alertSecondButtonReturn
    }
    same(again.map { $0.replacingOccurrences(of: " old", with: "") }, Array(repeating: [again[0].replacingOccurrences(of: " old", with: ""), "macOS: allow", "Exception Granted"], count: 2).flatMap { $0 },
         "one chosen again while its result is shown is asked about after it")
}

// A window drawn again leaves the keyboard on the button it was on, and one
// narrower than its lines scrolls to them, cutting none.
do {
    let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 500, height: 400), styleMask: [.titled, .resizable], backing: .buffered, defer: true)
    let help = Help.notRunning(StandIn.notAnswering)
    w.contentView = main.helpContent(help).scrolled()
    let copy = each(NSButton.self, in: w.contentView!).first { $0.title == "Copy Command" }!
    if w.makeFirstResponder(copy), w.firstResponder === copy {
        main.redraw(w, main.helpContent(help, checked: Date()).scrolled())
        expect((w.firstResponder as? NSButton)?.title == "Copy Command" && w.firstResponder !== copy, "the keyboard stays on Copy Command")
        main.redraw(w, main.helpContent(.observing).scrolled())
        expect((w.firstResponder as? NSButton)?.title == "Check Again", "or goes to the first button where that has gone")
    } else { print("not checked: this account's keyboard does not move to buttons") }
    let welcome = main.exposureContent(StandIn.exposureView(running: true)).scrolled()
    w.contentView = welcome
    w.setContentSize(NSSize(width: 500, height: 400))
    w.layoutIfNeeded()
    expect(w.contentView!.frame.width == 500 && welcome.documentView!.frame.width > 940, "a narrow window scrolls: \(w.contentView!.frame.width), \(welcome.documentView!.frame.width)")
}
for look in Look.allCases {
    app.appearance = look.appearance
    for (name, service) in states {
        draw(rows(menu(service)), "menu-\(name)", look)
    }
    for name in ["read", "read_script", "network", "bulk", "settings", "analyser", "read_excepted", "read_observed"] {
        draw(main.card(StandIn.block(name, seq: 1, ago: 240)), "card-\(name)", look)
    }
    for (b, name) in zip(StandIn.odd, ["long-path", "forged-name", "long-program"]) {
        draw(main.card(b), "card-odd-\(name)", look)
    }
    draw(main.card(grouped(StandIn.repeated, .act)[0]), "card-repeated", look)
    for (name, service) in states where ["on", "on-no-blocks", "on-forty-in-a-minute", "on-one-repeated", "on-odd-names", "exception", "stopped"].contains(name) {
        // Kept while it is drawn: the table only points at what fills it.
        let owner = GuardMenu(service: service)
        let window = owner.historyWindow(now: true)
        withExtendedLifetime(owner) { draw(window.contentView!, "history-\(name)", look) }
    }
    for (name, help) in [("stopped", Help.notRunning(StandIn.notAnswering)), ("not-installed", .notInstalled), ("observing", .observing),
                         ("no-answer", .noAnswer("Guard took too long to answer")), ("refused", .refused(StandIn.refusal)), ("unreadable", .unreadable("guard status gave an answer the app cannot read"))] {
        draw(main.helpContent(help).sized(), "help-\(name)", look)
    }
    // The phrase is changed, then Guard stops, while the Welcome window is
    // open, which is never shown here.
    let changing = Changing(on)
    let watcher = GuardMenu(service: changing)
    watcher.show(makeModel(status: on.state, now: StandIn.now, home: user))
    let welcome = watcher.exposureWindow(GuardMenu.welcomeTitle)
    wait(0.3)
    expect(says(welcome, "Your Guard phrase: amber ladder quiet river"), "Welcome says the phrase")
    changing.now.words = .success("other words here now")
    watcher.readPhraseAgain(GuardMenu.welcomeTitle)
    expect(!says(welcome, "amber ladder") && says(welcome, "Reading your Guard phrase…"), "a phrase being read again is not left up")
    draw(welcome.contentView!, "welcome-phrase-being-read", look)
    wait(SpacedReads().apart + 0.3)
    expect(says(welcome, "Your Guard phrase: other words here now"), "Welcome says the new phrase")
    // A read begun before the phrase and the state change again ends after.
    wait(SpacedReads().apart)
    changing.slow = 0.5
    watcher.readPhraseAgain(GuardMenu.welcomeTitle)
    wait(0.1)
    changing.now.words = .success("third set of words")
    watcher.show(makeModel(status: .success(StandIn.status(pause: StandIn.now + 900)), now: StandIn.now, home: user))
    for _ in 0 ..< 12 {
        wait(0.1)
        expect(!says(welcome, "other words"), "a phrase read before one was asked for again is dropped")
    }
    wait(SpacedReads().apart + 0.3)
    expect(says(welcome, "Your Guard phrase: third set of words"), "and the one asked for again is shown")
    changing.slow = 0
    changing.now = StandIn(state: .failure(stopped), words: .failure(stopped), running: false)
    watcher.show(makeModel(status: .failure(stopped), now: StandIn.now, home: user))
    expect(!says(welcome, "third set"), "nor when Guard's state changes")
    wait(SpacedReads().apart + 0.3)
    expect(says(welcome, "Guard cannot show your phrase now"), "Welcome says why there is no phrase")
    withExtendedLifetime(watcher) { draw(welcome.contentView!, "welcome-guard-stops-while-open", look) }
    let refusal = phraseRefusal(stopped, uninstalling: true)
    draw(main.notice("Guard Made No Change", refusal.text, copy: refusal.command), "uninstall-stopped", look)
    let phrase = "amber ladder quiet river"
    let read = StandIn.block("read", seq: 1, ago: 240)
    draw(main.confirmationAlert(.allow(read, home: user, phrase: phrase)), "confirm-allow", look)
    draw(main.confirmationAlert(.pause(minutes: 60, phrase: phrase)), "confirm-pause", look)
    draw(main.confirmationAlert(.revoke(file: "\(user)/.aws/credentials", grantees: ["agent session 800.2 only"], home: user, phrase: phrase)), "confirm-revoke", look)
    draw(main.uninstallSheet(phrase: phrase).0, "uninstall", look)
    draw(main.confirmationAlert(.pause(minutes: 60, phrase: "other words here now").asked(again: true)), "confirm-pause-phrase-changed", look)
    draw(main.uninstallSheet(phrase: "other words here now", again: true, exporting: true).0, "uninstall-phrase-changed", look)
    for running in [true, false] {
        let suffix = running ? "" : "-stopped"
        draw(main.coverageDocument(StandIn.coverageView(running: running)), "coverage\(suffix)", look)
        first(running, "welcome\(suffix)", look)
        let test = FirstRunDrawing.SelfTest(target: main, done: Selector(("done")))
        _ = StandIn(state: on.state, running: running).selfTest { test.add($0) }
        test.end()
        draw(test.growing.sized(), "self-test\(suffix)", look)
    }
}
print("pictures in \(folder.path)")

func first(_ running: Bool, _ name: String, _ look: Look) {
    let state = makeModel(status: running ? on.state : .failure(stopped), now: StandIn.now, home: user)
    draw(main.exposureContent(StandIn.exposureView(running: running), phrase: running ? .success("amber ladder quiet river") : .failure(stopped), welcome: state).sized(), name, look)
}
