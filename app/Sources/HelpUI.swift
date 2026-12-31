import AppKit

/// The What to Do window: what is wrong, what it means, and numbered steps.
enum HelpDrawing {
    static let width: CGFloat = 560

    static func document(_ help: Help?, state: String, checked: Date?, target: AnyObject, settings: Selector, copy: Selector, again: Selector) -> FirstRunDrawing.Growing {
        func text(_ s: String, size: CGFloat = 13, color: NSColor = .labelColor) -> NSTextField {
            CoverageDrawing.text(s, width: width, size: size, color: color)
        }
        guard let help else {
            return FirstRunDrawing.Growing(width: width, top: [FirstRunDrawing.title("Nothing to Do"), text(state)])
        }
        let g = FirstRunDrawing.Growing(width: width, top: [FirstRunDrawing.title(help.title), text(help.text)])
        for (i, step) in help.steps.enumerated() {
            let number = CoverageDrawing.text("\(i + 1).", width: 22, size: 13, weight: .semibold)
            number.widthAnchor.constraint(equalToConstant: 22).isActive = true
            let row = NSStackView(views: [number, CoverageDrawing.text(step, width: width - 30, size: 13)])
            row.alignment = .top
            row.spacing = 6
            g.add(row, gap: i == 0 ? 16 : nil)
        }
        if let command = help.command {
            let line = text(command, size: 12)
            line.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
            g.add(line, gap: 16)
        }
        var buttons: [(String, Selector, Bool)] = [("Check Again", again, true)]
        if help.settings { buttons.append(("Open Full Disk Access…", settings, false)) }
        if help.command != nil { buttons.append(("Copy Command", copy, false)) }
        g.add(FirstRunDrawing.buttons(buttons, target: target), gap: 18)
        if let checked {
            g.add(text("Checked at \(checked.formatted(date: .omitted, time: .standard)): nothing has changed yet.", size: 12, color: .secondaryLabelColor))
        }
        g.add(text("For whoever helps you: \(Say.sentence(help.technical))", size: 12, color: .secondaryLabelColor), gap: 18)
        return g
    }
}
