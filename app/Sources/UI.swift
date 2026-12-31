import AppKit

/// The menu bar app: the icon, its menu, the block card, History and the
/// reports. It reads Guard through a GuardService, always off the main
/// thread, and changes it only through an installed program run as root
/// after its own confirmation, then macOS's own prompt.
final class GuardMenu: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let service: GuardService
    private let home = NSHomeDirectory()
    private var statusItem: NSStatusItem?
    private var model = MenuModel.reading
    private var timer: Timer?
    /// One window per title, reused.
    private var windows: [String: NSWindowController] = [:]
    private var history: HistoryController?
    /// Guard's state, the menu's alerts and a confirmation's phrase are read
    /// here, one at a time; what takes longer is read on the two below, so
    /// that none of it holds up the icon.
    private let work = DispatchQueue(label: "local.guard.menu.work", qos: .userInitiated)
    private let reports = DispatchQueue(label: "local.guard.menu.reports", qos: .userInitiated)
    private let tests = DispatchQueue(label: "local.guard.menu.self-test", qos: .userInitiated)
    /// Guard's state as last read.
    private var status: Result<GuardStatus, ServiceError>?
    private var onlooker = Onlooker()
    /// Coverage as last read, for the first line's counts, and when it was
    /// last tried; it reads code signatures, so it is read less often.
    private var coverage: CoverageView?
    private var coverageTried = Date.distantPast
    private var coverageFailures = 0
    /// How often the shield has changed, and how often it had when the
    /// coverage above was asked for: Guard may have changed since.
    private var turns = 0
    private var coverageTurn: Int?
    private var coverageOld: Bool { coverageTurn != turns }
    /// What the Coverage window shows; nil while it is being read.
    private var coverageDrawn: Result<CoverageView, ServiceError>?
    /// The menu bar's appearance the icon was drawn for.
    private var iconFor: NSAppearance.Name?
    /// One refresh at a time, with at most one more queued behind it.
    private var refreshing = RefreshGate()
    private var menuOpen = false
    /// The latest alerts for the menu, read again only when Guard has seen
    /// more; nil until first read.
    private var latest: [WordedBlock]?
    private var latestSeen: UInt64?
    private var uninstallWatch: Timer?
    /// The developer's folder for Guard's notes: reports as wrong, the first
    /// run's mark; the guard command keeps the last self-test here.
    private let support = supportFolder()
    /// Whether the self-test window is part of the first run.
    private var firstRun = false
    static let welcomeTitle = "Welcome to Guard"
    static let exposureTitle = "Exposure Report"
    static let coverageTitle = "Coverage"
    /// What the Welcome and Exposure Report windows were drawn from, by
    /// title; none for one that is closed or shows something else.
    private struct Drawn {
        var view: ExposureView?
        var error: String?
        /// Nil while it is being read.
        var phrase: Result<String, ServiceError>?
        var phraseRead: Date?
        /// The Welcome window's first words.
        var words: WelcomeWords?
        /// Where the window says the phrase.
        var label: NSTextField?
    }

    private var drawn: [String: Drawn] = [:]
    /// The reads of the exposure report and the phrase, by window.
    private var reads: [String: SpacedReads] = [:]
    /// The windows whose next read is of the report too, not of the phrase
    /// alone.
    private var reportWanted: Set<String> = []
    /// The self-test that is running, if any.
    private var testing: FirstRunDrawing.SelfTest?
    private var copying: Set<Report> = []
    /// The changes chosen and not yet done with, oldest first. Only the first
    /// is asked about, so no other dialog comes between a click and its
    /// prompt, and the phrase in that prompt has just been read.
    private var chosen: [(key: [String], ask: () -> Void)] = []
    /// Whether one is being asked about, or what came of it shown.
    private var asking = false
    /// How a dialog is answered and a script run: the tests stand in for the
    /// person and for macOS here.
    var answer: (NSAlert) -> NSApplication.ModalResponse = { $0.runModal() }
    var runScript: (String) -> (String?, NSDictionary?) = {
        var error: NSDictionary?
        let result = NSAppleScript(source: $0)?.executeAndReturnError(&error)
        return (result?.stringValue, error)
    }

    init(service: GuardService) {
        self.service = service
    }

    // MARK: State

    private func model(_ status: Result<GuardStatus, ServiceError>) -> MenuModel {
        makeModel(status: status, counts: coverage?.running == true && !coverageOld ? coverage?.counts : nil,
                  latest: latest, now: UInt64(Date().timeIntervalSince1970), home: home)
    }

    /// Read on the calling thread: only for checking without a screen.
    private func readNow() -> MenuModel {
        let status = service.status()
        keepLatest(readLatest(status, unless: nil), status)
        return model(status)
    }

    /// Read Guard's state on the work queue and show it, then the latest
    /// alerts where there are more.
    private func refresh() {
        guard onlooker.there, refreshing.begin() else { return }
        let seen = latestSeen
        let spell = onlooker.spell
        work.async { [weak self] in
            guard let self else { return }
            let status = self.service.status()
            onMain { if self.onlooker.holds(spell) { self.take(status) } }
            let latest = self.readLatest(status, unless: seen)
            onMain {
                if latest != nil, self.onlooker.holds(spell) {
                    self.keepLatest(latest, status)
                    self.show(self.model(status))
                }
                if self.refreshing.end() {
                    self.refresh()
                }
            }
        }
    }

    /// The latest alerts, when Guard has seen more than SEEN.
    private func readLatest(_ status: Result<GuardStatus, ServiceError>, unless seen: UInt64?) -> [WordedBlock]? {
        guard let st = try? status.get(), st.blocksSeen != seen else { return nil }
        return try? service.recentBlocks(limit: menuAlerts).get()
    }

    private func keepLatest(_ blocks: [WordedBlock]?, _ status: Result<GuardStatus, ServiceError>) {
        guard let blocks, let st = try? status.get() else { return }
        latest = blocks
        latestSeen = st.blocksSeen
        if windows["History"]?.window?.isVisible == true { history?.reload() }
    }

    /// Show Guard as it says it is, or as not read where STATUS is nil. A
    /// change is counted first, so that no count of coverage read before it
    /// is said of after it.
    func take(_ status: Result<GuardStatus, ServiceError>?) {
        self.status = status
        func now() -> MenuModel { status.map(model) ?? .reading }
        if now().symbol != model.symbol { turns += 1 }
        show(now())
    }

    func show(_ m: MenuModel) {
        let changed = m != model
        let turned = m.symbol != model.symbol
        model = m
        if changed || checking, let w = windows[Self.helpTitle]?.window, w.isVisible {
            redraw(w, helpContent(m.help, checked: checking && !changed ? Date() : nil).scrolled())
            if checking { announce(changed ? m.help?.title ?? m.firstLine : "Nothing has changed yet.", w) }
        }
        checking = false
        // A Guard that stops, pauses or comes back while the Welcome window
        // is open: its words change at once, then the report and the phrase.
        if var d = drawn[Self.welcomeTitle], d.words != welcomeWords(m) {
            (d.phrase, d.phraseRead) = (nil, nil)
            draw(Self.welcomeTitle, d)
            readExposure(Self.welcomeTitle)
        }
        if turned {
            if drawn[Self.exposureTitle] != nil {
                readPhraseAgain(Self.exposureTitle)
                readExposure(Self.exposureTitle)
            }
            // An open Coverage window would go on saying what was true.
            if isOpen(Self.coverageTitle) { showCoverage(present: false) } else if statusItem != nil { readCoverageIfDue(looking: true) }
        }
        if let button = statusItem?.button, changed || iconFor != button.effectiveAppearance.name {
            iconFor = button.effectiveAppearance.name
            button.image = image(m.symbol, m.tint, accessibility: m.spoken)
            button.toolTip = m.spoken
            button.setAccessibilityLabel(m.spoken)
        }
        if changed, menuOpen, let menu = statusItem?.menu {
            fill(menu)
        }
    }

    /// The state's symbol in the state's colour, which the system adjusts
    /// for a light or dark menu bar.
    func icon(_ state: MenuState, accessibility: String, pointSize: CGFloat = 15) -> NSImage? {
        let (symbol, tint) = look(state)
        return image(symbol, tint, accessibility: accessibility, pointSize: pointSize)
    }

    private func image(_ symbol: String, _ tint: Tint, accessibility: String, pointSize: CGFloat = 15) -> NSImage? {
        let config = NSImage.SymbolConfiguration(pointSize: pointSize, weight: .semibold)
            .applying(NSImage.SymbolConfiguration(paletteColors: [CoverageDrawing.color(tint)]))
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: accessibility)?.withSymbolConfiguration(config)
        image?.isTemplate = false
        return image
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        statusItem = item
        NSApp.mainMenu = keys()
        show(model)
        refresh()
        // The first run, once per account.
        if !welcomed(folder: support) {
            openWelcome()
        }
        startLooking()
        let screens = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.screensDidSleepNotification, NSWorkspace.screensDidWakeNotification,
                     NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.sessionDidBecomeActiveNotification] {
            screens.addObserver(self, selector: #selector(onlookerChanged(_:)), name: name, object: nil)
        }
    }

    /// A fault shows in the menu bar within seconds, with the menu or a
    /// dialog open too.
    private func startLooking() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: 5, repeats: true) { [weak self] _ in self?.tick() }
        t.tolerance = 1
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func tick() {
        refresh()
        readCoverageIfDue(looking: menuOpen || visible(Self.coverageTitle))
        for (title, d) in drawn where phraseDue(readAt: d.phraseRead, now: Date()) && visible(title) { readPhraseAgain(title) }
    }

    @objc func onlookerChanged(_ n: Notification) {
        switch n.name {
        case NSWorkspace.screensDidSleepNotification: onlooker.asleep = true
        case NSWorkspace.screensDidWakeNotification: onlooker.asleep = false
        case NSWorkspace.sessionDidResignActiveNotification: onlooker.away = true
        default: onlooker.away = false
        }
        guard onlooker.there else {
            timer?.invalidate()
            timer = nil
            // Nothing is read from now on, so nothing is known: the icon may
            // still be seen, by screen sharing or where a wake goes unheard.
            return take(nil)
        }
        startLooking()
        tick()
    }

    /// Whether the window is open, though it may be hidden or in the Dock.
    private func isOpen(_ title: String) -> Bool { windows[title]?.window.map { $0.isVisible || $0.isMiniaturized } == true }

    /// Whether any of it can be seen.
    private func visible(_ title: String) -> Bool { windows[title]?.window?.occlusionState.contains(.visible) == true }

    // MARK: The keyboard

    /// An app with no Dock icon shows no menu bar of its own, but its keys
    /// come from one all the same: without it Close, Copy and Find do nothing
    /// in the windows.
    func keys() -> NSMenu {
        let bar = NSMenu()
        func menu(_ title: String, _ items: [(String, Selector, String)]) {
            let m = NSMenu(title: title)
            for (name, action, key) in items { m.addItem(withTitle: name, action: action, keyEquivalent: key) }
            bar.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = m
        }
        // macOS takes the first for the app's own menu.
        menu("Guard", [])
        menu("File", [("Close", #selector(NSWindow.performClose(_:)), "w")])
        menu("Edit", [("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"),
                      ("Select All", #selector(NSText.selectAll(_:)), "a"), ("Find in History", #selector(findInHistory), "f")])
        bar.items.last?.submenu?.items.last?.target = self
        return bar
    }

    @objc private func findInHistory() {
        openHistory()
        history?.focusSearch()
    }

    // MARK: The menu

    /// The menu is built from the state as last read, so opening it never
    /// waits for Guard; a fresh read refills it if the state has changed.
    func menuNeedsUpdate(_ menu: NSMenu) {
        // Whoever opens it is there, whatever macOS has said.
        if !onlooker.there {
            onlooker.asleep = false
            onlooker.away = false
            startLooking()
        }
        fill(menu)
        refresh()
        readCoverageIfDue(looking: true)
    }

    func menuWillOpen(_ menu: NSMenu) { menuOpen = true }
    func menuDidClose(_ menu: NSMenu) { menuOpen = false }

    @discardableResult
    private func add(_ menu: NSMenu, _ title: String, _ action: Selector?, enabled: Bool = true, object: Any? = nil) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: action, keyEquivalent: "")
        i.target = self
        i.isEnabled = enabled && action != nil
        i.representedObject = object
        menu.addItem(i)
        return i
    }

    /// Put the menu's items in MENU. In one that is open, items that are
    /// still the same kind only change their words, so the one chosen with
    /// the keyboard or VoiceOver stays chosen.
    func fill(_ menu: NSMenu) {
        let fresh = NSMenu()
        items(fresh)
        put(fresh, in: menu)
    }

    private func put(_ fresh: NSMenu, in menu: NSMenu) {
        let same = menu.items.count == fresh.items.count && zip(menu.items, fresh.items).allSatisfy {
            $0.isSeparatorItem == $1.isSeparatorItem && $0.isSectionHeader == $1.isSectionHeader && $0.action == $1.action && ($0.submenu == nil) == ($1.submenu == nil)
        }
        guard same else {
            menu.removeAllItems()
            for i in fresh.items {
                fresh.removeItem(i)
                menu.addItem(i)
            }
            return
        }
        for (old, new) in zip(menu.items, fresh.items) where !old.isSeparatorItem {
            if old.title != new.title { old.title = new.title }
            if old.attributedTitle != new.attributedTitle { old.attributedTitle = new.attributedTitle }
            old.isEnabled = new.isEnabled
            old.representedObject = new.representedObject
            old.toolTip = new.toolTip
            if let a = old.submenu, let b = new.submenu { put(b, in: a) }
        }
    }

    /// The state line, the exceptions in force and the latest alerts, then
    /// Open Coverage, Run Self-Test, History and Pause.
    private func items(_ menu: NSMenu) {
        let bold = NSFont.systemFont(ofSize: NSFont.menuFont(ofSize: 0).pointSize, weight: .semibold)
        // Nothing to choose, but the first thing to read: not greyed out.
        add(menu, model.firstLine, nil, enabled: false).attributedTitle = NSAttributedString(
            string: model.firstLine, attributes: [.font: bold, .foregroundColor: NSColor.labelColor])
        if let d = model.detail {
            add(menu, d, nil, enabled: false).attributedTitle = NSAttributedString(
                string: d, attributes: [.font: NSFont.menuFont(ofSize: 0), .foregroundColor: NSColor.secondaryLabelColor])
        }
        if model.help != nil {
            add(menu, "What to Do…", #selector(openHelp))
        }
        // Active exceptions, with time left, each revoked in one click.
        for e in model.exceptions {
            let item = add(menu, e.title, #selector(revoke(_:)), enabled: e.revoke != nil, object: e.revoke)
            item.toolTip = e.full
        }
        if let recent = model.recent {
            menu.addItem(.separator())
            menu.addItem(.sectionHeader(title: "Latest"))
            if recent.isEmpty { add(menu, "Nothing stopped yet.", nil, enabled: false) }
            for r in recent {
                add(menu, r.title, #selector(openRecent(_:)), object: r.group).toolTip = r.group.latest.words.line
            }
        }
        menu.addItem(.separator())
        add(menu, "Open Coverage…", #selector(openCoverage))
        add(menu, "Run Self-Test…", #selector(runSelfTest), enabled: model.running)
        add(menu, "History…", #selector(openHistory), enabled: model.running)
        if model.paused {
            add(menu, "Resume Now…", #selector(resume), enabled: model.running)
        } else {
            let pause = add(menu, "Pause", nil)
            let sub = NSMenu()
            sub.autoenablesItems = false
            for (m, title) in zip(Change.pauses, ["15 Minutes…", "1 Hour…", "4 Hours…"]) {
                add(sub, title, #selector(pauseFor(_:)), enabled: model.running, object: m)
            }
            pause.submenu = sub
            pause.isEnabled = model.running
        }
        menu.addItem(.separator())
        add(menu, "Exposure Report…", #selector(openExposure))
        add(menu, "Welcome to Guard…", #selector(openWelcome))
        menu.addItem(.separator())
        add(menu, "Uninstall Guard…", #selector(openUninstall), enabled: model.installed)
        let quit = add(menu, "Quit Guard’s Menu", #selector(quit))
        quit.toolTip = "Guard keeps protecting. This only removes the icon."
    }

    // MARK: Changes

    @objc private func revoke(_ sender: NSMenuItem) {
        guard let change = sender.representedObject as? Change else { return }
        confirmRevoke(change)
    }

    /// One act's card; for several, by different programs or on different
    /// files, History, where each has its own line.
    @objc private func openRecent(_ sender: NSMenuItem) {
        guard let g = sender.representedObject as? AlertGroup else { return }
        if g.acts == 1 { showCard(g) } else {
            openHistory()
            history?.search(for: historySearch(g))
        }
    }

    /// From the menu or History. Who may read the file is read when this is
    /// asked about: an Allow chosen before it may have added to them.
    func confirmRevoke(_ change: Change) {
        func grantees() -> [String] { model.exceptions.filter { $0.revoke == change }.map(\.grantee) }
        switch change {
        case let .revoke(file): confirmThenPerform(change, readingState: true) { .revoke(file: file, grantees: grantees(), home: self.home, phrase: $0) }
        case let .revokeHost(host): confirmThenPerform(change, readingState: true) { .revokeHost(host, grantees: grantees(), phrase: $0) }
        default: break
        }
    }

    @objc private func pauseFor(_ sender: NSMenuItem) {
        guard let m = sender.representedObject as? Int else { return }
        confirmThenPerform(.pause(minutes: m)) { .pause(minutes: m, phrase: $0) }
    }

    @objc private func resume() {
        confirmThenPerform(.resume) { .resume(phrase: $0) }
    }

    /// The confirmation in the app's own window. The first button, which
    /// Return presses, changes nothing; the one that goes on has no key. No
    /// button is titled Cancel, which an alert moves and treats as its own.
    func confirmationAlert(_ c: Confirmation) -> NSAlert {
        let a = NSAlert()
        a.icon = shieldImage()
        a.messageText = c.title
        a.informativeText = c.text
        a.addButton(withTitle: c.stay)
        a.addButton(withTitle: c.go).keyEquivalent = ""
        return a
    }

    /// Ask about one chosen change at a time: another waits its turn, and the
    /// same one chosen again is the one there already.
    private func choose(_ key: [String], _ ask: @escaping () -> Void) {
        if !chosen.contains(where: { $0.key == key }) { chosen.append((key, ask)) }
        guard asking else { return askNext() }
        // What it waits for, brought to the front.
        NSApp.activate(ignoringOtherApps: true)
        NSApp.modalWindow?.makeKeyAndOrderFront(nil)
    }

    private func askNext() {
        asking = !chosen.isEmpty
        chosen.first?.ask()
    }

    /// The first chosen change is made or given up. It goes before SHOW says
    /// what came of it, so that it can be chosen again meanwhile; the next is
    /// asked about after.
    private func settled(_ show: () -> Void = {}) {
        chosen.removeFirst()
        show()
        askNext()
    }

    /// Run CHANGE only once the developer has confirmed it here, so macOS's
    /// prompt always follows a click in Guard's own window. The phrase is
    /// asked for first, off the main thread; with none, nothing is shown and
    /// nothing runs. BUILD is run on the main thread, after Guard's state is
    /// read again if READINGSTATE.
    func confirmThenPerform(_ change: Change, readingState: Bool = false, _ build: @escaping (String) -> Confirmation) {
        choose(change.arguments) { [weak self] in
            guard let self else { return }
            self.work.async {
                let state = readingState ? self.service.status() : nil
                let phrase = self.service.phrase()
                DispatchQueue.main.async {
                    if let state { self.take(state) }
                    switch presented(change, home: self.home, phrase: phrase, build) {
                    case let .failure(e): self.cannotShowPhrase(e)
                    case let .success(p): self.confirm(change, p.confirmation, build)
                    }
                }
            }
        }
    }

    private func confirm(_ change: Change, _ c: Confirmation, _ build: @escaping (String) -> Confirmation) {
        NSApp.activate(ignoringOtherApps: true)
        guard answer(confirmationAlert(c)) == .alertSecondButtonReturn else { return settled() }
        whenStillTheirs(c.phrase, goOn: { self.perform(change, prompt: change.prompt(home: self.home, phrase: c.phrase)) },
                        again: { self.confirm(change, build($0).asked(again: true), build) })
    }

    /// After a click that goes on, ask for the phrase again: GOON only if it
    /// is still SHOWN, AGAIN with the one it is now, and neither with none.
    private func whenStillTheirs(_ shown: String, uninstalling: Bool = false, goOn: @escaping () -> Void, again: @escaping (String) -> Void) {
        work.async { [weak self] in
            guard let self else { return }
            let check = checkPhrase(shown: shown, service: self.service)
            DispatchQueue.main.async {
                switch check {
                case .goOn: goOn()
                case let .showAgain(p): again(p)
                case let .stop(e): self.cannotShowPhrase(e, uninstalling: uninstalling)
                }
            }
        }
    }

    /// What is said when guardd gives no phrase: the change is not offered.
    private func cannotShowPhrase(_ e: ServiceError, uninstalling: Bool = false) {
        let (text, command) = phraseRefusal(e, uninstalling: uninstalling)
        settled { tell("Guard Made No Change", text, copy: command) }
    }

    /// Run the change through macOS's administrator prompt, whose text is
    /// PROMPT. Called only after the app's own confirmation, or the uninstall
    /// sheet. Cancelling the prompt changes nothing and says nothing.
    private func perform(_ change: Change, prompt: String) {
        let script = adminScript([change.program] + change.arguments, prompt: prompt, detached: change.detached)
        let started = Date()
        let (result, error) = runScript(script)
        refresh()
        history?.reload()
        // Nothing more is asked of a Guard that is being removed.
        if case .uninstall = change, error == nil { chosen.removeLast(chosen.count - 1) }
        settled { showResult(of: change, result, error, since: started) }
    }

    private func showResult(of change: Change, _ result: String?, _ error: NSDictionary?, since started: Date) {
        if let error {
            if let (title, text) = changeFailure(number: error[NSAppleScript.errorNumber] as? Int, message: error[NSAppleScript.errorMessage] as? String) { tell(title, text) }
            return
        }
        switch change {
        case .allow, .allowHost: tell("Exception Granted", result ?? "")
        case .revoke, .revokeHost: tell("Exception Revoked", result ?? "")
        case .uninstall:
            // The uninstaller runs on; it ends this app once the receipt is
            // written and shown.
            let note = CoverageDrawing.text(
                "Guard is being removed. When it is done, its receipt opens in TextEdit, listing each part removed, and this menu goes. The receipt stays in your Downloads folder.",
                width: 460, size: 13)
            let box = NSStackView(views: [note])
            box.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
            present(window("Uninstalling Guard", size: NSSize(width: 520, height: 120), content: box))
            if let pid = pid_t((result ?? "").trimmingCharacters(in: .whitespacesAndNewlines)), pid > 0 {
                watchUninstall(pid: pid, since: started)
            }
        default: break
        }
    }

    // MARK: Uninstall

    /// One sheet: what goes, the history choice with Delete History as the
    /// default, and Pause Instead beside Uninstall. Keep Guard is the
    /// default button: removing protection is never the easy click.
    func uninstallSheet(phrase: String, again: Bool = false, exporting: Bool = false) -> (NSAlert, NSButton) {
        let a = NSAlert()
        a.icon = shieldImage()
        a.messageText = "Uninstall Guard?"
        a.informativeText = Confirmation.uninstallText(phrase: phrase, again: again)
        let label = NSTextField(labelWithString: "Guard’s history lives only on this Mac:")
        let delete = NSButton(radioButtonWithTitle: "Delete History", target: self, action: #selector(historyChoice(_:)))
        let export = NSButton(radioButtonWithTitle: "Export, Then Delete (to your Downloads folder)", target: self, action: #selector(historyChoice(_:)))
        (exporting ? export : delete).state = .on
        // Placed by frame: an alert lays out its accessory view by its frame.
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 70))
        for (v, y) in [(label, 50.0), (delete, 26.0), (export, 2.0)] as [(NSControl, CGFloat)] {
            v.sizeToFit()
            v.setFrameOrigin(NSPoint(x: 0, y: y))
            box.addSubview(v)
        }
        box.setAccessibilityElement(true)
        box.setAccessibilityRole(.radioGroup)
        box.setAccessibilityLabel(label.stringValue)
        a.accessoryView = box
        // Not titled Cancel, which an alert moves and treats as its own:
        // Keep Guard is first, so Return keeps it; the others have no key.
        a.addButton(withTitle: "Keep Guard")
        a.addButton(withTitle: "Uninstall…").keyEquivalent = ""
        a.addButton(withTitle: "Pause Instead").keyEquivalent = ""
        return (a, export)
    }

    /// Radio buttons with the same action form one group.
    @objc private func historyChoice(_ sender: NSButton) {}

    private var downloads: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads") }

    @objc func openUninstall() {
        choose(["uninstall"]) { [weak self] in
            guard let self else { return }
            self.work.async {
                let phrase = self.service.phrase()
                DispatchQueue.main.async {
                    switch phrase {
                    case let .failure(e): self.cannotShowPhrase(e, uninstalling: true)
                    case let .success(p): self.runUninstallSheet(phrase: p)
                    }
                }
            }
        }
    }

    private func runUninstallSheet(phrase: String, again: Bool = false, exporting: Bool = false) {
        let (a, export) = uninstallSheet(phrase: phrase, again: again, exporting: exporting)
        NSApp.activate(ignoringOtherApps: true)
        switch answer(a) {
        case .alertSecondButtonReturn:
            let exporting = export.state == .on
            whenStillTheirs(phrase, uninstalling: true, goOn: { self.uninstall(phrase: phrase, exporting: exporting) },
                            again: { self.runUninstallSheet(phrase: $0, again: true, exporting: exporting) })
        case .alertThirdButtonReturn:
            pauseInstead()
            settled()
        default:
            settled()
        }
    }

    private func uninstall(phrase: String, exporting: Bool) {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_GB")
        f.dateFormat = "yyyy-MM-dd HHmm"
        let folder = exporting ? "\(downloads.path)/Guard history \(f.string(from: Date()))" : nil
        let change = Change.uninstall(exportTo: folder, receiptDir: downloads.path, owner: getuid())
        perform(change, prompt: change.prompt(home: home, phrase: phrase))
    }

    /// A whole uninstall ends this app before the uninstaller ends. If the
    /// uninstaller ends first, say what happened, from its receipt if any.
    private func watchUninstall(pid: pid_t, since: Date) {
        uninstallWatch?.invalidate()
        uninstallWatch = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] t in
            guard let self, !processRunning(pid) else { return }
            t.invalidate()
            self.uninstallWatch = nil
            // A moment for the receipt to be copied and this app ended.
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in self?.uninstallEnded(since: since) }
        }
    }

    /// The outcome is read from what is installed; the receipt only adds
    /// detail.
    private func uninstallEnded(since: Date) {
        let folder = downloads
        work.async { [weak self] in
            let left = Leftovers.read()
            let receipt = newestReceipt(in: folder, since: since).flatMap { try? String(contentsOf: $0, encoding: .utf8) }
            DispatchQueue.main.async {
                guard let self else { return }
                let outcome = uninstallOutcome(left: left, receipt: receipt)
                self.windows["Uninstalling Guard"]?.window?.close()
                self.tell(outcome.title, outcome.text)
                if outcome.removed {
                    NSApp.terminate(nil)
                }
                self.refresh()
            }
        }
    }

    /// Pause Instead: the pause's three lengths, then the pause's own
    /// confirmation.
    private func pauseInstead() {
        let a = NSAlert()
        a.icon = shieldImage()
        a.messageText = "Pause Guard Instead?"
        a.informativeText = "For how long?"
        for title in ["15 Minutes", "1 Hour", "4 Hours"] {
            a.addButton(withTitle: title)
        }
        a.addButton(withTitle: "Cancel")
        let r = answer(a).rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
        if Change.pauses.indices.contains(r) {
            let m = Change.pauses[r]
            confirmThenPerform(.pause(minutes: m)) { .pause(minutes: m, phrase: $0) }
        }
    }

    /// COPY, when given, is a command offered to be copied; it is never run.
    private func tell(_ title: String, _ text: String, copy: String? = nil) {
        let a = notice(title, text, copy: copy)
        NSApp.activate(ignoringOtherApps: true)
        if answer(a) == .alertSecondButtonReturn, let copy { putOnClipboard(copy) }
    }

    func notice(_ title: String, _ text: String, copy: String? = nil) -> NSAlert {
        let a = NSAlert()
        a.icon = shieldImage()
        a.messageText = title
        a.informativeText = text
        a.addButton(withTitle: "OK")
        if copy != nil { a.addButton(withTitle: "Copy Command") }
        return a
    }

    /// The button pressed says so for a moment, since a copy shows nothing.
    private func putOnClipboard(_ text: String, _ button: NSButton? = nil) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        guard let button, button.title != "Copied" else { return }
        let title = button.title
        button.title = "Copied"
        NSAccessibility.post(element: button, notification: .titleChanged)
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { button.title = title }
    }

    // MARK: What to do

    private static let helpTitle = "What to Do"

    @objc private func openHelp() {
        // The window follows the state (show), so a Guard that is back says so.
        present(window(Self.helpTitle, size: NSSize(width: HelpDrawing.width + 60, height: 520), content: helpContent(model.help).scrolled()))
    }

    func helpContent(_ help: Help?, checked: Date? = nil) -> FirstRunDrawing.Growing {
        HelpDrawing.document(help, state: model.firstLine, checked: checked, target: self, settings: #selector(openFullDiskAccess),
                             copy: #selector(copyHelpCommand(_:)), again: #selector(checkAgain))
    }

    /// macOS's own page, at a fixed address; the developer makes the change.
    @objc private func openFullDiskAccess() {
        if let url = URL(string: Help.settingsPage) { NSWorkspace.shared.open(url) }
    }

    @objc private func copyHelpCommand(_ sender: NSButton) {
        if let c = model.help?.command { putOnClipboard(c, sender) }
    }

    /// Asked for by the developer, so the window says when it was done, even
    /// where nothing has changed.
    private var checking = false

    @objc private func checkAgain() {
        checking = true
        refresh()
    }

    // MARK: The block card

    /// One card per block, as cardWords says it. Allow is confirmed with its
    /// scope before macOS asks.
    func card(_ b: WordedBlock) -> NSAlert { card(AlertGroup(b)) }

    func card(_ g: AlertGroup) -> NSAlert {
        let words = cardWords(g, now: Date())
        let a = NSAlert()
        a.icon = shieldImage()
        a.messageText = words.title
        a.informativeText = words.text
        for title in words.buttons {
            a.addButton(withTitle: title)
        }
        return a
    }

    func showCard(_ g: AlertGroup) {
        let b = g.latest
        NSApp.activate(ignoringOtherApps: true)
        switch answer(card(g)) {
        case .alertSecondButtonReturn:
            do {
                _ = try reportAsWrong(b, folder: support, now: UInt64(Date().timeIntervalSince1970))
                tell("Reported as Wrong", cardWords(b).reported)
            } catch {
                tell("Not Recorded", error.localizedDescription)
            }
        case .alertThirdButtonReturn where b.allowOffered:
            confirmThenPerform(Change.allow(b)) { .allow(b, home: self.home, phrase: $0) }
        default:
            break
        }
    }

    private func shieldImage() -> NSImage? {
        let config = NSImage.SymbolConfiguration(pointSize: 48, weight: .regular)
        return NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "Guard")?.withSymbolConfiguration(config)
    }

    // MARK: Windows

    private func window(_ title: String, size: NSSize, content: NSView) -> NSWindow {
        if let c = windows[title], let w = c.window {
            w.contentView = content
            return w
        }
        let w = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                         styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        w.title = title
        w.isReleasedWhenClosed = false
        w.autorecalculatesKeyViewLoop = true
        w.contentView = content
        // A display set to larger text is a small one.
        if let room = NSScreen.main?.visibleFrame.size {
            w.setFrame(NSRect(origin: .zero, size: NSSize(width: min(w.frame.width, room.width), height: min(w.frame.height, room.height))), display: false)
        }
        w.center()
        windows[title] = NSWindowController(window: w)
        return w
    }

    /// Draw W again with CONTENT, where it was scrolled to and with the
    /// keyboard on the button it was on, or the first where that has gone.
    func redraw(_ w: NSWindow, _ content: NSView) {
        let at = (w.contentView as? NSScrollView)?.contentView.bounds.origin
        let on = (w.firstResponder as? NSButton).map(name)
        w.contentView = content
        if let on {
            let all = buttons(content)
            w.makeFirstResponder(all.first { name($0) == on } ?? all.first)
        }
        guard let at, let scroll = content as? NSScrollView else { return }
        scroll.layoutSubtreeIfNeeded()
        scroll.contentView.scroll(to: at)
        scroll.reflectScrolledClipView(scroll.contentView)
    }

    private func buttons(_ v: NSView) -> [NSButton] { ((v as? NSButton).map { [$0] } ?? []) + v.subviews.flatMap(buttons) }

    private func name(_ b: NSButton) -> String { (b as? WhyButton)?.credential ?? b.title }

    /// Have VoiceOver say what has changed in W away from where it reads.
    private func announce(_ words: String, _ w: NSWindow) {
        NSAccessibility.post(element: w, notification: .announcementRequested,
                             userInfo: [.announcement: words, .priority: NSAccessibilityPriorityLevel.high.rawValue])
    }

    private func present(_ w: NSWindow) {
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
    }

    // MARK: Coverage

    /// The coverage document for VIEW, or a line saying why there is none.
    func coverageDocument(_ view: CoverageView?, error: String? = nil) -> FlippedView {
        CoverageDrawing.document(view, error: error, target: self, runSelfTest: #selector(runSelfTest),
                                 copyText: #selector(copyCoverageText(_:)), why: #selector(showWhy(_:)))
    }

    /// A bypassable row's reason, in plain words.
    @objc private func showWhy(_ sender: WhyButton) {
        tell("Why \(sender.credential) Can Still Be Used", sender.why)
    }

    private func coverageContent(_ view: CoverageView?, error: String? = nil) -> NSView {
        let doc = coverageDocument(view, error: error)
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.documentView = doc
        return scroll
    }

    /// Read coverage afresh and draw it in the Coverage window. What was
    /// read before Guard changed, or long ago, is not shown meanwhile.
    private func showCoverage(present shouldPresent: Bool) {
        if shouldPresent {
            let known = coverageOld || Date().timeIntervalSince(coverageTried) > 60 ? nil : coverage
            coverageDrawn = known.map { .success($0) }
            present(window(Self.coverageTitle, size: NSSize(width: CoverageDrawing.width + 60, height: 720), content: coverageContent(known)))
        } else if coverageOld, isOpen(Self.coverageTitle) {
            coverageDrawn = nil
            windows[Self.coverageTitle]?.window.map { redraw($0, coverageContent(nil)) }
        }
        step(Self.coverageTitle, reads[Self.coverageTitle, default: SpacedReads()].ask(Date()))
    }

    private func readCoverageIfDue(looking: Bool) {
        guard coverageDue(lastTry: coverageTried, failures: coverageFailures, looking: looking || coverageOld, now: Date()) else { return }
        step(Self.coverageTitle, reads[Self.coverageTitle, default: SpacedReads()].ask(Date()))
    }

    private func startCoverage() {
        coverageTried = Date()
        let turn = turns
        reports.async { [weak self] in
            guard let self else { return }
            let result = self.service.coverage()
            onMain {
                switch result {
                case let .success(v): (self.coverage, self.coverageTurn, self.coverageFailures) = (v, turn, 0)
                case .failure: self.coverageFailures += 1
                }
                if let s = self.status { self.show(self.model(s)) }
                if turn == self.turns { self.drawCoverage(result) }
                self.step(Self.coverageTitle, self.reads[Self.coverageTitle]?.ended(Date()))
            }
        }
    }

    private func drawCoverage(_ result: Result<CoverageView, ServiceError>) {
        guard isOpen(Self.coverageTitle), result != coverageDrawn, let w = windows[Self.coverageTitle]?.window else { return }
        coverageDrawn = result
        switch result {
        case let .success(v): redraw(w, coverageContent(v))
        case let .failure(e): redraw(w, coverageContent(nil, error: "Guard could not read its coverage: \(e.plain)."))
        }
    }

    @objc private func openCoverage() { showCoverage(present: true) }

    @objc private func copyCoverageText(_ sender: NSButton) { copyReport(.coverage, sender) }

    // MARK: The first run: exposure, then the self-test

    /// The self-test, from the menu, the coverage view or the first run: its
    /// lines build in its window as each attempt is known; guard keeps its
    /// result for the health panel.
    @objc private func runSelfTest() {
        // One at a time: asked for again, the one running is shown.
        if let w = testing?.growing.doc.window { return present(w) }
        if firstRun { drawn[Self.welcomeTitle] = nil }
        let view = testing ?? FirstRunDrawing.SelfTest(target: self, done: firstRun ? #selector(finishFirstRun(_:)) : nil)
        present(window(firstRun ? Self.welcomeTitle : "Self-Test", size: NSSize(width: FirstRunDrawing.width + 60, height: 640),
                       content: view.growing.scrolled()))
        guard testing == nil else { return }
        testing = view
        tests.async { [weak self] in
            guard let self else { return }
            let result = self.service.selfTest { e in onMain { view.add(e) } }
            onMain {
                if case let .failure(e) = result {
                    view.end(error: "Guard could not run its self-test: \(e.plain).")
                } else {
                    view.end()
                }
                self.testing = nil
                if let w = view.growing.doc.window { self.announce(view.verdict, w) }
                self.showCoverage(present: false)
            }
        }
    }

    /// WELCOME, the state it opens with, is for the first run: with Guard not
    /// doing its whole job, what to do comes before a test of it.
    func exposureContent(_ v: ExposureView?, error: String? = nil, phrase: Result<String, ServiceError>? = nil, welcome: MenuModel? = nil) -> FirstRunDrawing.Growing {
        var items: [(String, Selector, Bool)] = [("Run Self-Test", #selector(runSelfTest), true), ("Copy Report", #selector(copyExposureText(_:)), false)]
        if let welcome {
            if welcome.help != nil { items[0] = ("What to Do…", #selector(openHelp), true) }
            items.append(("Done", #selector(finishFirstRun(_:)), false))
        }
        return FirstRunDrawing.exposure(v, error: error, buttons: FirstRunDrawing.buttons(items, target: self), phrase: phrase, welcome: welcome.map(welcomeWords))
    }

    /// The exposure report, or the Welcome window, which says first how Guard
    /// is; made without showing it.
    func exposureWindow(_ title: String) -> NSWindow {
        let w = window(title, size: NSSize(width: FirstRunDrawing.width + 60, height: 700), content: NSView())
        NotificationCenter.default.removeObserver(self, name: nil, object: w)
        for (name, action) in [(NSWindow.willCloseNotification, #selector(exposureClosed(_:))), (NSWindow.didBecomeKeyNotification, #selector(exposureSeen(_:))),
                               (NSWindow.didChangeOcclusionStateNotification, #selector(exposureSeen(_:)))] {
            NotificationCenter.default.addObserver(self, selector: action, name: name, object: w)
        }
        drawn[title] = nil
        draw(title, Drawn())
        readExposure(title)
        return w
    }

    private func readExposure(_ title: String) {
        reportWanted.insert(title)
        step(title, reads[title, default: SpacedReads()].ask(Date()))
    }

    /// The phrase shown may have been changed in Terminal since it was read,
    /// so it is not left up while it is read again. One not yet shown is on
    /// its way.
    func readPhraseAgain(_ title: String) {
        guard var d = drawn[title], d.phrase != nil else { return }
        (d.phrase, d.phraseRead) = (nil, nil)
        d.label?.stringValue = Confirmation.welcomeNote(nil)
        drawn[title] = d
        step(title, reads[title, default: SpacedReads()].ask(Date()))
    }

    /// The window has come to the front, or into sight.
    @objc private func exposureSeen(_ n: Notification) {
        guard let w = n.object as? NSWindow, w.occlusionState.contains(.visible) else { return }
        readPhraseAgain(w.title)
    }

    private func step(_ title: String, _ step: SpacedReads.Step?) {
        switch step {
        // Asked for again once someone is there, when the shield changes.
        case .read? where !onlooker.there: self.step(title, reads[title]?.ended(Date()))
        case .read?: title == Self.coverageTitle ? startCoverage() : startRead(title)
        case let .wait(left)?:
            DispatchQueue.main.asyncAfter(deadline: .now() + left) { [weak self] in
                guard let self else { return }
                self.step(title, self.reads[title]?.waited(Date()))
            }
        case .joined?, nil: break
        }
    }

    private func startRead(_ title: String) {
        // Closed, or showing something else, while the read waited.
        guard drawn[title] != nil else { return step(title, reads[title]?.ended(Date())) }
        let wanted = reportWanted.remove(title) != nil
        let spell = onlooker.spell
        reports.async { [weak self] in
            guard let self else { return }
            let phrase = self.service.phrase()
            onMain { if self.onlooker.holds(spell) { self.showPhrase(title, phrase) } }
            let report = wanted ? self.service.exposure() : nil
            onMain {
                if let report, self.onlooker.holds(spell) { self.showReport(title, report) }
                self.step(title, self.reads[title]?.ended(Date()))
            }
        }
    }

    private func showPhrase(_ title: String, _ phrase: Result<String, ServiceError>) {
        // One asked for again since this read began may have changed since.
        guard var d = drawn[title], reads[title]?.waiting != true else { return }
        (d.phrase, d.phraseRead) = (phrase, Date())
        d.label?.stringValue = Confirmation.welcomeNote(phrase)
        drawn[title] = d
    }

    private func showReport(_ title: String, _ report: Result<ExposureView, ServiceError>) {
        guard var d = drawn[title] else { return }
        let before = (d.view, d.error)
        switch report {
        case let .success(v): (d.view, d.error) = (v, nil)
        case let .failure(e): (d.view, d.error) = (nil, "Guard could not look: \(e.plain).")
        }
        if before != (d.view, d.error) { draw(title, d) }
    }

    /// Draw the window for Guard as it is now, where it was scrolled to.
    private func draw(_ title: String, _ d: Drawn) {
        guard let w = windows[title]?.window else { return }
        let again = drawn[title] != nil
        let welcome = title == Self.welcomeTitle ? model : nil
        var d = d
        d.words = welcome.map(welcomeWords)
        let content = exposureContent(d.view, error: d.error, phrase: d.phrase, welcome: welcome)
        d.label = content.phrase
        drawn[title] = d
        if again { redraw(w, content.scrolled()) } else { w.contentView = content.scrolled() }
    }

    @objc private func openExposure() {
        firstRun = false
        present(exposureWindow(Self.exposureTitle))
    }

    /// Shown once per account, on the first start after Guard is installed,
    /// and from the menu whenever asked for.
    @objc private func openWelcome() {
        firstRun = true
        present(exposureWindow(Self.welcomeTitle))
    }

    @objc private func finishFirstRun(_ sender: NSButton) { sender.window?.close() }

    /// A Welcome window closed is seen, so it does not come back at every
    /// login; but one closed with a fault to show comes back at the next.
    @objc private func exposureClosed(_ n: Notification) {
        guard let title = (n.object as? NSWindow)?.title else { return }
        drawn[title] = nil
        guard title == Self.welcomeTitle else { return }
        firstRun = false
        if model.endsFirstRun { markWelcomed(folder: support) }
    }

    /// Locations and states, never contents.
    @objc private func copyExposureText(_ sender: NSButton) { copyReport(.exposure, sender) }

    private func copyReport(_ r: Report, _ sender: NSButton) {
        guard copying.insert(r).inserted else { return }
        reports.async { [weak self] in
            guard let self else { return }
            let text = self.service.report(r)
            onMain {
                self.copying.remove(r)
                if case let .success(t) = text { self.putOnClipboard(t, sender) }
            }
        }
    }

    /// History, read on the reports queue; NOW reads it on the calling thread,
    /// for drawing without a screen.
    func historyWindow(now: Bool = false) -> NSWindow {
        let h = history ?? HistoryController(service: service, work: reports, open: { [weak self] g in self?.showCard(g) },
                                             revoke: { [weak self] change in self?.confirmRevoke(change) },
                                             copy: { [weak self] text, button in self?.putOnClipboard(text, button) })
        history = h
        if now { h.reloadNow() } else { h.reload() }
        return window("History", size: NSSize(width: 1080, height: 500), content: h.view)
    }

    /// A search from before is cleared, unless the window is open with it.
    @objc private func openHistory() {
        let open = windows["History"]?.window?.isVisible == true
        let w = historyWindow()
        if !open { history?.search(for: "") }
        present(w)
    }

    @objc private func quit() { NSApp.terminate(nil) }

    // MARK: Checking without a screen

    /// The menu as it would show now, one line per item: for checking the
    /// app against a running Guard over SSH.
    func dump() {
        (coverage, coverageTurn) = (try? service.coverage().get(), turns)
        show(readNow())
        let menu = NSMenu()
        menu.autoenablesItems = false
        fill(menu)
        print("icon: \(model.symbol), \(model.tint.rawValue)")
        func lines(_ m: NSMenu, _ indent: String) {
            for i in m.items {
                if i.isSeparatorItem { print("\(indent)---"); continue }
                print("\(indent)\(i.isEnabled ? "" : "(disabled) ")\(i.title)")
                if let s = i.submenu { lines(s, indent + "    ") }
            }
        }
        lines(menu, "  ")
        switch service.phrase() {
        case let .success(p): print("confirmations start: \(Confirmation.lead(p))")
        case let .failure(e): print("confirmations: none offered, no phrase (\(e.words))")
        }
        switch service.recentBlocks(limit: 5) {
        case let .success(blocks):
            print("recent blocks: \(blocks.count)")
            let guards = (try? service.status().get())?.guards
            let now = UInt64(Date().timeIntervalSince1970)
            if let held = notInForceNote(guards?.exceptions ?? [], now: now, home: NSHomeDirectory()) {
                print("history note: \(held)")
            }
            for b in blocks.reversed() {
                let buttons = card(b).buttons.map(\.title).joined(separator: " | ")
                let revoke = revocable(b, guards, now: now) == nil ? "" : "  (History: Revoke Exception…)"
                print("  \(blockTime(b, .current))  \(b.words.title)  [\(buttons)]\(revoke)")
            }
        case let .failure(e):
            print("recent blocks: none read (\(e.words))")
        }
    }

    /// The card for the newest block, History and Coverage, drawn off screen
    /// to PNG files in DIR, so they can be looked at without a screen.
    func snapshot(to dir: URL) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        func save(_ view: NSView, _ name: String) throws {
            view.layoutSubtreeIfNeeded()
            guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw SnapshotError(name) }
            view.cacheDisplay(in: view.bounds, to: rep)
            guard let png = rep.representation(using: .png, properties: [:]) else { throw SnapshotError(name) }
            try png.write(to: dir.appendingPathComponent(name))
            print("wrote \(dir.appendingPathComponent(name).path)")
        }
        show(readNow())
        try save(iconStrip(dark: false), "icons-light.png")
        try save(iconStrip(dark: true), "icons-dark.png")
        let blocks = (try? service.recentBlocks(limit: 50).get()) ?? []
        if let b = blocks.last(where: { $0.refused && $0.allowOffered }) ?? blocks.last {
            let a = card(b)
            a.layout()
            if let v = a.window.contentView { try save(v, "card.png") }
        }
        if let b = blocks.last(where: { $0.refused && !$0.allowOffered }) {
            let a = card(b)
            a.layout()
            if let v = a.window.contentView { try save(v, "card-no-exception.png") }
        }
        // The confirmations that come before macOS's prompt, each starting
        // with the phrase, and none drawn where guardd gives none.
        let phrase = try? service.phrase().get()
        var confirmations: [(Confirmation, String)] = []
        if let phrase {
            confirmations.append((.pause(minutes: 60, phrase: phrase), "confirm-pause.png"))
            if let b = blocks.last(where: { $0.allowOffered }) {
                confirmations.append((.allow(b, home: home, phrase: phrase), "confirm-allow.png"))
            }
        } else {
            print("no confirmation drawn: guardd gave no phrase")
        }
        for (c, name) in confirmations {
            let a = confirmationAlert(c)
            a.layout()
            if let v = a.window.contentView { try save(v, name) }
        }
        let h = historyWindow(now: true)
        if let v = h.contentView { try save(v, "history.png") }
        if let phrase {
            let (sheet, _) = uninstallSheet(phrase: phrase)
            sheet.layout()
            if let v = sheet.window.contentView { try save(v, "uninstall.png") }
        }
        switch service.coverage() {
        case let .success(v): try save(coverageDocument(v), "coverage.png")
        case let .failure(e): try save(coverageDocument(nil, error: e.words), "coverage.png")
        }
        // The first run: what an agent could have opened, then the
        // self-test, run for real, its lines as they came.
        let note = service.phrase()
        switch service.exposure() {
        case let .success(v): try save(exposureContent(v, phrase: note, welcome: model).sized(), "welcome-exposure.png")
        case let .failure(e): try save(exposureContent(nil, error: e.words, phrase: note, welcome: model).sized(), "welcome-exposure.png")
        }
        let selfTest = FirstRunDrawing.SelfTest(target: self, done: #selector(finishFirstRun(_:)))
        if case let .failure(e) = service.selfTest({ selfTest.add($0) }) {
            selfTest.end(error: "Guard could not run its self-test: \(e.words).")
        } else {
            selfTest.end()
        }
        try save(selfTest.growing.sized(), "welcome-self-test.png")
    }
}

extension GuardMenu {
    /// Every state's icon side by side, at menu bar size and larger, on a
    /// light or a dark bar, with its name: how the colours read.
    func iconStrip(dark: Bool) -> NSView {
        let cells: [NSView] = everyState.map { state, name in
            let small = NSImageView(image: icon(state, accessibility: name) ?? NSImage())
            let large = NSImageView(image: icon(state, accessibility: name, pointSize: 30) ?? NSImage())
            let label = NSTextField(labelWithString: name)
            label.font = .systemFont(ofSize: 12)
            label.alignment = .center
            let column = NSStackView(views: [small, large, label])
            column.orientation = .vertical
            column.spacing = 8
            column.alignment = .centerX
            column.widthAnchor.constraint(equalToConstant: 130).isActive = true
            return column
        }
        let row = NSStackView(views: cells)
        row.orientation = .horizontal
        row.spacing = 0
        row.edgeInsets = NSEdgeInsets(top: 14, left: 10, bottom: 14, right: 10)
        let box = NSBox()
        box.boxType = .custom
        box.borderWidth = 0
        box.cornerRadius = 0
        box.fillColor = dark ? NSColor(white: 0.16, alpha: 1) : NSColor(white: 0.96, alpha: 1)
        box.contentViewMargins = .zero
        box.contentView = row
        box.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        box.frame = NSRect(x: 0, y: 0, width: 670, height: 120)
        return box
    }
}

struct SnapshotError: Error, CustomStringConvertible {
    let name: String
    init(_ name: String) { self.name = name }
    var description: String { "could not draw \(name)" }
}
