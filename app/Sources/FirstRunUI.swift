import AppKit

/// The first run: what an agent could have opened before today, then the
/// self-test proving the guard on this Mac, its results building line by
/// line as each attempt is known.
enum FirstRunDrawing {
    static let width: CGFloat = CoverageDrawing.width

    /// A document that grows as lines are added: a vertical stack inside a
    /// flipped view, pinned so a scroll view follows its height.
    final class Growing {
        let doc = FlippedView()
        let stack = NSStackView()
        /// The line that says the phrase, whose words change in place.
        var phrase: NSTextField?
        private let width: CGFloat

        init(width: CGFloat = FirstRunDrawing.width, top: [NSView]) {
            self.width = width
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 10
            stack.edgeInsets = NSEdgeInsets(top: 20, left: 22, bottom: 22, right: 22)
            stack.translatesAutoresizingMaskIntoConstraints = false
            doc.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.topAnchor.constraint(equalTo: doc.topAnchor),
                stack.leadingAnchor.constraint(equalTo: doc.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: doc.trailingAnchor),
                stack.bottomAnchor.constraint(equalTo: doc.bottomAnchor),
            ])
            for v in top { stack.addArrangedSubview(v) }
        }

        func add(_ v: NSView, gap: CGFloat? = nil) {
            if let gap, let last = stack.arrangedSubviews.last { stack.setCustomSpacing(gap, after: last) }
            stack.addArrangedSubview(v)
        }

        /// Sized to its content, for drawing to a file.
        func sized() -> FlippedView {
            let size = stack.fittingSize
            doc.frame = NSRect(x: 0, y: 0, width: max(size.width, width + 44), height: size.height)
            return doc
        }

        /// In a scroll view that follows it as it grows, and sideways too in
        /// a window too narrow for its lines.
        func scrolled() -> NSScrollView {
            let scroll = NSScrollView()
            scroll.hasVerticalScroller = true
            scroll.hasHorizontalScroller = true
            scroll.autohidesScrollers = true
            scroll.documentView = doc
            doc.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                doc.topAnchor.constraint(equalTo: scroll.contentView.topAnchor),
                doc.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
                doc.widthAnchor.constraint(greaterThanOrEqualTo: scroll.contentView.widthAnchor),
            ])
            return scroll
        }
    }

    static func title(_ s: String) -> NSTextField {
        CoverageDrawing.text(s, width: width, size: 17, weight: .semibold)
    }

    static func buttons(_ items: [(String, Selector, Bool)], target: AnyObject) -> NSStackView {
        let views: [NSView] = items.map { title, action, primary in
            let b = NSButton(title: title, target: target, action: action)
            if primary { b.keyEquivalent = "\r" }
            return b
        }
        let s = NSStackView(views: views)
        s.orientation = .horizontal
        return s
    }

    /// The exposure report as rows, each line marked fine or a gap, with no
    /// secret in it.
    ///
    /// WELCOME, for the first run, goes first, and its buttons above the long
    /// list; then PHRASE, or that it is being read where it is nil.
    static func exposure(_ v: ExposureView?, error: String?, buttons row: NSStackView, phrase: Result<String, ServiceError>? = nil, welcome: WelcomeWords? = nil) -> Growing {
        let g = Growing(top: [])
        if let welcome {
            g.add(title(welcome.title))
            for l in welcome.lines { g.add(CoverageDrawing.text(l, width: width, size: 13)) }
        }
        let words = CoverageDrawing.text(Confirmation.welcomeNote(phrase), width: width, size: 13, weight: .semibold)
        g.add(words, gap: 18)
        g.phrase = words
        let early = welcome != nil
        if early { g.add(row, gap: 18) }
        guard let v else {
            g.add(CoverageDrawing.text(error ?? "Looking at this Mac. No credential is opened…", width: width, size: 13), gap: 18)
            if !early { g.add(row, gap: 20) }
            return g
        }
        g.add(title(v.heading), gap: early ? 28 : nil)
        g.add(CoverageDrawing.text(v.intro, width: width, size: 12, color: .secondaryLabelColor))
        for s in v.sections {
            g.add(CoverageDrawing.heading(s.title), gap: 20)
            if s.lines.isEmpty, let e = s.empty {
                g.add(CoverageDrawing.line(ok: nil, Say.sentence(e)))
            }
            for l in s.lines {
                g.add(CoverageDrawing.line(ok: l.ok, l.text))
            }
            if let n = s.note {
                g.add(CoverageDrawing.text(n, width: width, size: 12, color: .secondaryLabelColor))
            }
        }
        g.add(CoverageDrawing.line(ok: v.env.ok, v.env.text.replacingOccurrences(of: "\n  ", with: " ")), gap: 20)
        if !early { g.add(row, gap: 22) }
        return g
    }

    /// One self-test line: its mark, Denied or Not enforced, and the rest.
    static func selfTestRow(_ l: SelfTestLine) -> NSView {
        let outcome = CoverageDrawing.text(l.outcome, width: 110, size: 12, weight: .semibold)
        outcome.widthAnchor.constraint(equalToConstant: 110).isActive = true
        let row = NSStackView(views: [CoverageDrawing.mark(l.symbol, l.tint, label: l.outcome), outcome,
                                      CoverageDrawing.text(l.detail, width: width - 160)])
        row.orientation = .horizontal
        row.alignment = .top
        row.spacing = 8
        return row
    }

    /// The self-test window: `add` appends each event's line as it comes;
    /// `end` closes it once the run is over, summary or not, so the first
    /// run can always be finished.
    final class SelfTest {
        let growing: Growing
        private let target: AnyObject
        private let done: Selector?
        private var sawSummary = false
        private var notEnforced: String?
        private var ended = false
        /// How it ended, in one line.
        private(set) var verdict = ""
        private let waiting = CoverageDrawing.text("Testing…", width: FirstRunDrawing.width, size: 12, color: .secondaryLabelColor)

        init(target: AnyObject, done: Selector?) {
            self.target = target
            self.done = done
            growing = Growing(top: [FirstRunDrawing.title("Testing What Guard Stops"),
                                    CoverageDrawing.text("Guard puts a harmless file of its own where each kind of credential is kept, then tries to open it as an agent and as an npm install script. Each try should be denied. It never opens a real credential.",
                                                         width: FirstRunDrawing.width, size: 12, color: .secondaryLabelColor), waiting])
        }

        func add(_ e: SelfTestEvent) {
            guard !ended, let l = selfTestLine(e) else { return }
            let row = FirstRunDrawing.selfTestRow(l)
            switch e.event {
            case "summary":
                sawSummary = true
                verdict = "\(l.outcome). \(l.detail)"
                growing.add(row, gap: 18)
                if let gaps = e.gaps {
                    growing.add(CoverageDrawing.text(gaps, width: FirstRunDrawing.width, size: 12, color: .secondaryLabelColor))
                }
            case "not_enforced", "inconclusive":
                notEnforced = e.text
                growing.add(row)
            default:
                growing.add(row)
            }
        }

        /// The run is over. ERROR is why it could not run at all.
        func end(error: String? = nil) {
            guard !ended else { return }
            ended = true
            waiting.isHidden = true
            if let error {
                verdict = error
                growing.add(CoverageDrawing.line(ok: false, error), gap: 16)
            } else if let note = selfTestEndNote(sawSummary: sawSummary, notEnforced: notEnforced) {
                verdict = note
                growing.add(CoverageDrawing.text(note, width: FirstRunDrawing.width, size: 12), gap: 16)
            }
            if let done { growing.add(FirstRunDrawing.buttons([("Done", done, true)], target: target), gap: 20) }
        }
    }
}
