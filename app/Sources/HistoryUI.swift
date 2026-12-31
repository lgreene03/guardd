import AppKit

/// A table whose Return key opens the selected line.
final class HistoryTable: NSTableView {
    var opened: () -> Void = {}

    override func keyDown(with event: NSEvent) {
        if ["\r", "\u{3}"].contains(event.charactersIgnoringModifiers), selectedRow >= 0 { opened() } else { super.keyDown(with: event) }
    }
}

/// History: newest first, alike alerts on one line with how many, found by
/// searching or by outcome. A double click, Return or Show Card opens the
/// line's card; Revoke Exception ends the exception in force for its file or
/// host; Copy Details copies its lines. Report as Wrong is on the card.
final class HistoryController: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    /// How many of the newest alerts are read: as many as guard gives.
    static let limit = 1000

    private let service: GuardService
    private let work: DispatchQueue
    private var reading = RefreshGate()
    private let open: (AlertGroup) -> Void
    private let revoke: (Change) -> Void
    private let copy: (String, NSButton) -> Void
    /// Nil until first read.
    private var blocks: [WordedBlock]?
    private var failure: ServiceError?
    private var rows: [AlertGroup] = []
    private var guards: GuardStatus.Guards?
    private let table = HistoryTable()
    private let empty = NSTextField(wrappingLabelWithString: "")
    private let note = NSTextField(wrappingLabelWithString: "")
    private let field = NSSearchField()
    private let filter = NSPopUpButton()
    private let revokeButton = NSButton(title: "Revoke Exception…", target: nil, action: nil)
    private let copyButton = NSButton(title: "Copy Details", target: nil, action: nil)
    private let showButton = NSButton(title: "Show Card…", target: nil, action: nil)
    let view = NSView()

    init(service: GuardService, work: DispatchQueue, open: @escaping (AlertGroup) -> Void, revoke: @escaping (Change) -> Void,
         copy: @escaping (String, NSButton) -> Void) {
        self.service = service
        self.work = work
        self.open = open
        self.revoke = revoke
        self.copy = copy
        super.init()
        build()
    }

    private var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    private func build() {
        for (id, title, width) in [("time", "Time", 110.0), ("what", "What Happened", 370.0), ("times", "Times", 45.0),
                                   ("file", "File or Address", 235.0), ("outcome", "Outcome", 130.0), ("rule", "Rule", 50.0)] {
            let c = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
            c.title = title
            c.width = width
            c.resizingMask = ["what", "file"].contains(id) ? [.autoresizingMask, .userResizingMask] : .userResizingMask
            table.addTableColumn(c)
        }
        table.dataSource = self
        table.delegate = self
        table.usesAlternatingRowBackgroundColors = true
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        table.style = .inset
        table.target = self
        table.doubleAction = #selector(doubleClicked)
        table.opened = { [weak self] in self?.showSelected() }
        table.setAccessibilityLabel("Alerts, newest first")
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true

        filter.addItems(withTitles: HistoryFilter.allCases.map(\.rawValue))
        filter.target = self
        filter.action = #selector(refilter)
        filter.setAccessibilityLabel("Show")
        field.placeholderString = "Search by file, program, agent or rule"
        field.delegate = self
        field.setAccessibilityLabel("Search the history")
        field.widthAnchor.constraint(equalToConstant: 320).isActive = true
        let top = NSStackView(views: [filter, NSView(), field])

        for (b, action) in [(showButton, #selector(showSelected)), (copyButton, #selector(copySelected)), (revokeButton, #selector(revokeSelected))] {
            b.target = self
            b.action = action
        }
        note.textColor = .secondaryLabelColor
        note.isSelectable = false
        note.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        empty.alignment = .center
        empty.textColor = .secondaryLabelColor
        empty.stringValue = historyEmpty(read: nil, error: nil)
        let refresh = NSButton(title: "Refresh", target: self, action: #selector(refreshPressed))
        let buttons = NSStackView(views: [note, NSView(), refresh, copyButton, revokeButton, showButton])
        for v in [top, scroll, buttons, empty] {
            v.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(v)
        }
        NSLayoutConstraint.activate([
            top.topAnchor.constraint(equalTo: view.topAnchor, constant: 10),
            top.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 14),
            top.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -14),
            scroll.topAnchor.constraint(equalTo: top.bottomAnchor, constant: 10),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            empty.centerXAnchor.constraint(equalTo: scroll.centerXAnchor),
            empty.centerYAnchor.constraint(equalTo: scroll.centerYAnchor),
            empty.widthAnchor.constraint(lessThanOrEqualToConstant: 520),
            buttons.topAnchor.constraint(equalTo: scroll.bottomAnchor, constant: 10),
            buttons.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 14),
            buttons.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -14),
            buttons.bottomAnchor.constraint(equalTo: view.bottomAnchor, constant: -12),
        ])
        view.frame = NSRect(x: 0, y: 0, width: 1080, height: 500)
        selectionChanged()
    }

    // MARK: Reading

    /// Read the alerts and the exceptions in force on the work queue, then
    /// show them; asked for while it is at it, once more after that.
    func reload() {
        guard reading.begin() else { return }
        work.async { [weak self] in
            guard let self else { return }
            let blocks = self.service.recentBlocks(limit: Self.limit)
            let guards = (try? self.service.status().get())?.guards
            onMain {
                self.apply(blocks, guards)
                if self.reading.end() { self.reload() }
            }
        }
    }

    /// The same, on the calling thread.
    func reloadNow() {
        apply(service.recentBlocks(limit: Self.limit), (try? service.status().get())?.guards)
    }

    private func apply(_ result: Result<[WordedBlock], ServiceError>, _ listed: GuardStatus.Guards?) {
        switch result {
        case let .success(read): (blocks, failure) = (read, nil)
        case let .failure(e): (blocks, failure) = (nil, e)
        }
        guards = listed
        // An exception Guard holds back, such as one for an SSH key, is
        // named with why it is no longer in force.
        let held = notInForceNote(listed?.exceptions ?? [], now: now, home: NSHomeDirectory())
        note.stringValue = failure == nil ? [historyNote(count: blocks?.count ?? 0, limit: Self.limit), held].compactMap { $0 }.joined(separator: "  ") : ""
        refilter()
    }

    /// Show what the search and the filter keep, the selected line still
    /// selected when it is among them.
    @objc private func refilter() {
        let kept = selected?.blocks.map(\.block.seq)
        let which = HistoryFilter.allCases[max(0, filter.indexOfSelectedItem)]
        let read = blocks ?? []
        rows = historyRows(read, filter: which, search: field.stringValue, oldest: oldestRead(read, limit: Self.limit), home: NSHomeDirectory())
        table.reloadData()
        if let kept, let i = rows.firstIndex(where: { $0.blocks.contains { kept.contains($0.block.seq) } }) {
            table.selectRowIndexes([i], byExtendingSelection: false)
        }
        empty.isHidden = !rows.isEmpty
        empty.stringValue = historyEmpty(read: blocks?.count, error: failure)
        selectionChanged()
    }

    func controlTextDidChange(_ obj: Notification) { refilter() }

    func search(for words: String) {
        field.stringValue = words
        filter.selectItem(at: 0)
        refilter()
    }

    @objc private func refreshPressed() { reload() }

    /// Edit, Find in the app's key equivalents.
    @objc func focusSearch() { view.window?.makeFirstResponder(field) }

    // MARK: The table

    func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let g = rows[row]
        let b = g.latest
        let id = tableColumn?.identifier.rawValue
        let text: String
        switch id {
        case "time": text = blockTime(b, .current)
        case "what": text = Say.marked(b.words.title)
        case "times": text = g.more ? "\(g.count)+" : String(g.count)
        case "file": text = placeWords(b, home: NSHomeDirectory())
        case "outcome": text = outcomeWords(b.block.outcome)
        case "rule": text = b.block.rule
        default: text = ""
        }
        let cell = NSTextField(labelWithString: text)
        // The end of a path names the file.
        cell.lineBreakMode = id == "file" ? .byTruncatingMiddle : .byTruncatingTail
        cell.toolTip = id == "file" ? text : b.words.line
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) { selectionChanged() }

    private func selectionChanged() {
        let g = selected
        showButton.isEnabled = g != nil
        copyButton.isEnabled = g != nil
        revokeButton.isEnabled = g.flatMap { revocable($0.latest, guards, now: now) } != nil
    }

    private func group(at r: Int) -> AlertGroup? { rows.indices.contains(r) ? rows[r] : nil }

    /// The selected row, for the buttons. A double click goes by the row
    /// clicked, which a button press leaves behind.
    private var selected: AlertGroup? { group(at: table.selectedRow) }

    @objc private func doubleClicked() { if let g = group(at: table.clickedRow) { open(g) } }
    @objc private func showSelected() { if let g = selected { open(g) } }

    @objc private func revokeSelected() {
        guard let g = selected, let change = revocable(g.latest, guards, now: now) else { return }
        revoke(change)
    }

    @objc private func copySelected() {
        guard let g = selected else { return }
        copy(g.blocks.map(\.words.line).joined(separator: "\n"), copyButton)
    }
}
