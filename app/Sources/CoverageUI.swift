import AppKit

/// A view whose origin is its top left, for content that grows downwards.
final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

/// Words that can be selected but that Tab passes by, or it would stop at
/// every line before it came to a button.
final class Words: NSTextField {
    override var canBecomeKeyView: Bool { false }
}

/// The “Why?” beside a bypassable row, carrying its reason.
final class WhyButton: NSButton {
    var why = ""
    var credential = ""
}

/// Coverage drawn as rows: one row per credential with its Read and Use
/// states, each a mark of shape and colour beside its reason; then the
/// agents, the known gaps, and the health checklist with the last
/// self-test at the foot.
enum CoverageDrawing {
    static let width: CGFloat = 940

    static func color(_ t: Tint) -> NSColor {
        switch t {
        case .green: .systemGreen
        case .blue: .systemBlue
        case .orange: .systemOrange
        case .red: .systemRed
        case .grey: .secondaryLabelColor
        }
    }

    static func mark(_ symbol: String, _ tint: Tint, label: String) -> NSImageView {
        // A filled symbol has two layers: the glyph white on the colour, or
        // one colour would fill both and hide the tick or exclamation mark.
        let colours: [NSColor] = symbol.hasSuffix(".fill") ? [.white, color(tint)] : [color(tint)]
        let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
            .applying(NSImage.SymbolConfiguration(paletteColors: colours))
        let v = NSImageView(image: NSImage(systemSymbolName: symbol, accessibilityDescription: label)?
            .withSymbolConfiguration(config) ?? NSImage())
        v.setContentHuggingPriority(.required, for: .horizontal)
        v.setContentCompressionResistancePriority(.required, for: .horizontal)
        return v
    }

    static func text(_ s: String, width: CGFloat, size: CGFloat = 12, weight: NSFont.Weight = .regular,
                     color: NSColor = .labelColor) -> NSTextField {
        let t = Words(wrappingLabelWithString: s)
        t.font = .systemFont(ofSize: size, weight: weight)
        t.textColor = color
        t.preferredMaxLayoutWidth = width
        t.isSelectable = true
        return t
    }

    static func heading(_ s: String) -> NSTextField {
        text(s, width: width, size: 13, weight: .semibold)
    }

    /// A mark beside its words, top aligned.
    static func marked(_ m: NSImageView, _ words: NSView) -> NSStackView {
        let s = NSStackView(views: [m, words])
        s.orientation = .horizontal
        s.alignment = .top
        s.spacing = 6
        return s
    }

    static func line(ok: Bool?, _ s: String, width: CGFloat = CoverageDrawing.width - 30) -> NSStackView {
        let (symbol, tint): (String, Tint) = switch ok {
        case true?: ("checkmark.circle.fill", .green)
        case false?: ("exclamationmark.triangle.fill", .orange)
        case nil: ("minus.circle", .grey)
        }
        return marked(mark(symbol, tint, label: ok.map { $0 ? "OK" : "Gap" } ?? "Note"), text(s, width: width))
    }

    /// The whole view, top to bottom, inside a flipped document view sized
    /// to its content, ready for a scroll view or for drawing to a file.
    static func document(_ v: CoverageView?, error: String?, target: AnyObject, runSelfTest: Selector, copyText: Selector,
                         why: Selector) -> FlippedView {
        var views: [NSView] = []
        // Each heading after the first starts a section, with room above it.
        var sections: [NSView] = []
        func section(_ title: String) {
            if let last = views.last { sections.append(last) }
            views.append(heading(title))
        }
        if let v {
            let (symbol, tint) = stateLook(headlineState(v))
            views.append(marked(mark(symbol, tint, label: v.headline), text(v.headline, width: width - 30, size: 15, weight: .semibold)))
            views.append(rowsGrid(v, target: target, why: why))
            views.append(text(v.explain, width: width, size: 12, color: .secondaryLabelColor))
            section("Agents and Install Scripts")
            views.append(contentsOf: v.agents.map { line(ok: $0.recognised, $0.text) })
            views.append(contentsOf: v.notes.map { line(ok: $0.ok, $0.text) })
            section("Known Gaps")
            views.append(contentsOf: v.gaps.map { g in
                marked(mark("exclamationmark.triangle", .orange, label: "Gap"), text(g, width: width - 30))
            })
            section("Health")
            views.append(healthGrid(v.health))
        } else {
            views.append(text(error ?? "Reading Guard’s coverage…", width: width, size: 13))
        }
        let run = NSButton(title: "Run Self-Test…", target: target, action: runSelfTest)
        let copy = NSButton(title: "Copy as Text", target: target, action: copyText)
        let buttons = NSStackView(views: [run, copy])
        buttons.orientation = .horizontal
        views.append(buttons)

        let stack = NSStackView(views: views)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 22, bottom: 22, right: 22)
        for v in sections {
            stack.setCustomSpacing(22, after: v)
        }
        if let last = views.dropLast().last {
            stack.setCustomSpacing(20, after: last)
        }
        let doc = FlippedView()
        stack.translatesAutoresizingMaskIntoConstraints = false
        doc.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: doc.topAnchor),
            stack.leadingAnchor.constraint(equalTo: doc.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: doc.trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: doc.bottomAnchor),
        ])
        let size = stack.fittingSize
        doc.frame = NSRect(x: 0, y: 0, width: max(size.width, width + 44), height: size.height)
        return doc
    }

    static func rowsGrid(_ v: CoverageView, target: AnyObject, why: Selector) -> NSGridView {
        let head = { (s: String) in text(s, width: 200, size: 11, weight: .semibold, color: .secondaryLabelColor) }
        var rows: [[NSView]] = [[head("Credential"), head("Read"), head("Use")]]
        for r in v.rows {
            let (rs, rt) = stateLook(r.readState)
            let (us, ut) = stateLook(r.useState)
            var use: [NSView] = [text(r.use, width: r.why == nil ? 450 : 400)]
            if let w = r.why {
                // Each bypassable row says how.
                let b = WhyButton(title: "Why?", target: target, action: why)
                b.why = w
                b.credential = r.name
                b.toolTip = w
                b.setAccessibilityLabel("Why \(r.name) can still be used")
                // Not the inline style, whose words are too faint to read.
                b.bezelStyle = .rounded
                b.controlSize = .small
                use.append(b)
            }
            let useStack = NSStackView(views: use)
            useStack.orientation = .horizontal
            useStack.alignment = .top
            useStack.spacing = 6
            rows.append([
                text(r.name, width: 160, weight: .medium),
                marked(mark(rs, rt, label: "Read: \(stateWords(r.readState))"), text(r.read, width: 230)),
                marked(mark(us, ut, label: "Use: \(stateWords(r.useState))"), useStack),
            ])
        }
        let grid = NSGridView(views: rows)
        grid.columnSpacing = 18
        grid.rowSpacing = 9
        grid.rowAlignment = .firstBaseline
        grid.column(at: 0).width = 160
        for c in 0 ..< grid.numberOfColumns {
            grid.column(at: c).xPlacement = .leading
        }
        for i in 0 ..< grid.numberOfRows {
            grid.row(at: i).yPlacement = .top
        }
        return grid
    }

    static func healthGrid(_ health: [CoverageView.Health]) -> NSGridView {
        let rows: [[NSView]] = health.map { h in
            [line(ok: h.ok, h.name, width: 150), text(h.text, width: 700)]
        }
        let grid = NSGridView(views: rows)
        grid.columnSpacing = 14
        grid.rowSpacing = 7
        grid.column(at: 0).width = 170
        grid.column(at: 0).xPlacement = .leading
        grid.column(at: 1).xPlacement = .leading
        for i in 0 ..< grid.numberOfRows {
            grid.row(at: i).yPlacement = .top
        }
        return grid
    }
}
