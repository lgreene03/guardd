# Guard’s menu bar app

Guard’s menu bar app shows whether Guard is protecting this Mac, explains each block, and offers the few changes a developer needs: pause, resume, a time-limited exception, revoking one, and uninstalling. It runs as a menu bar item with no Dock icon. It holds no policy of its own and enforces nothing: `guardd` does that.

## Status

The app works with an installed Guard. It runs the `guard` command at its fixed path, `/Library/Application Support/Guard/bin/guard`, so on a Mac without Guard it says only that, and what to do. Guard runs on macOS only in test virtual machines, and there `scripts/vm/app-check.sh` checks the app without a screen: its menu with Guard on, paused, under an exception and stopped, the drawn views, its installation and the uninstall it starts. `scripts/vm/phrase-check.sh` checks the phrase that every confirmation starts with.

Block notifications come from `guard notify`, a separate login item, and have no actions. Touch ID is not used: a change goes through the app’s own confirmation, then macOS’s administrator prompt.

Not tested in a virtual machine:

- macOS’s own administrator prompt with the phrase, and the confirmations and the uninstall sheet on a real screen, which `app/pictures.sh` only draws;
- the steps What to Do opens, and whether its button opens System Settings at Full Disk Access;
- revoking an exception for a host, and History’s search and grouping;
- the first run’s opening words, and the phrase read again in an open window;
- the limits on a run of `guard`, the reading that stops with the display, and the keys;
- VoiceOver, whose words are checked by name in the picture program and have not been heard.

## Requirements

macOS 14 or later, and the Command Line Tools for building. No Xcode project and no dependencies.

## Building and testing

`app/build.sh [BUILD_DIR]` builds `Guard.app` for this Mac’s architecture with `swiftc` and signs it ad hoc, into `app/build` by default. `packaging/make-payload.sh` runs it to put the app in the payload, and `guard-setup install` installs it in `/Applications/Guard.app`, root’s, with a LaunchAgent (`local.guard.menu`) that starts it at each login. Quitting the app is the developer’s choice, so the job does not restart it.

`app/test.sh [BUILD_DIR]` builds and runs `Tests/main.swift`, a plain program that checks everything below AppKit: the menu’s states and words, parsing of the `guard` command’s JSON, the changes, their confirmations and their arguments, the bounded program runner, and the uninstall outcome. It exits non-zero on the first failure.

## How it talks to Guard

The app reads Guard by running the installed `guard` command, always off the main thread:

| Command | When | For |
|---|---|---|
| `guard status --json` | Every five seconds | The icon and the menu |
| `guard coverage --json` | When the shield changes, once a minute while the menu or the Coverage window is open, otherwise every ten minutes, and less often while it fails | The counts on the menu’s first line, and the Coverage window |
| `guard log --json --words` | When `status` counts more alerts | The menu’s latest alerts, History and the block card. What a block did is said in Guard’s words, so they live in one place |
| `guard exposure --json`, `guard self-test --json` | When asked | The first run, the Exposure Report and the self-test |

- **Slow reads do not hold up the icon.** Guard’s state is read apart from the rest, and no kind of read is queued more than once behind itself.
- **It stops reading when nobody is looking.** While the display sleeps or another account is in front the app reads nothing, and the icon goes grey, “Reading Guard’s state…”. Opening the menu starts the reading again.
- **Every run is bounded.** Each has a time limit, and at most 16 MiB of what it prints is taken. A program that goes past either is stopped, then killed.
- **A change has a minute once the password is given.** Then it is killed with every child in its process group, and the app says that Guard took too long. Whenever a change is ended, the app says it may still have been made. The app waits for a change on its main thread, so the menu may not follow Guard until it ends.
- **Your own tools are looked for on your own PATH.** Coverage, the exposure report and the self-test depend on which `aws` or `gh` a session would run, so for them the app asks the developer’s login shell for its PATH once, with a time limit and a fallback. Every program the app itself runs is at a fixed path.

The app tells apart why a run failed, since each cause has its own way out:

- the command is not there;
- nothing answers where `guardd` listens, which alone is shown as not running;
- Guard gave no answer this time: it took too long, was busy or broke off;
- it refused, or failed in words the app does not know;
- the answer cannot be read.

A state the app cannot tell is shown in orange as just that, never as protected and never as not running.

A path, a program or a host in a block was chosen by whoever ran it. The app shows a line break, or a character that does not show or turns the text around, as a visible mark, and puts any name that is not plain in quotation marks it cannot close, so that none reads as Guard’s own words.

Reading sits behind one protocol, `GuardService`, so another channel can replace the command.

## How a change is made

Pause, resume, allow and revoke run the installed `guard` as root, through `do shell script … with administrator privileges`. `guard` refuses any change asked from inside an agent session.

**Another program can draw a look-alike of macOS’s password prompt.** So the app never lets that prompt come first, and shows your Guard phrase, four words that only a program outside every agent session can learn. A password prompt that did not follow a click in the app’s own window, or that lacks your phrase, is not Guard’s.

1. The app asks `guard phrase --json` for the phrase. If it gets none, or not four of Guard’s words, it says why, shows no confirmation or prompt, and makes no change.
2. It shows its own window. This starts with “Your Guard phrase:” and the words, says what the change does, and ends with “Guard asks for your password only after you click Allow here.”, naming its own button. For Allow it gives the program, the file and the scope exactly as `guard log --json --words` does. The button that changes nothing is the default.
3. After a click on the other button it asks for the phrase again. If the phrase changed while the window was open, the window is shown again with the new one, and says why.
4. macOS’s administrator prompt follows, and its text starts with the phrase too.
5. `guard` makes the change. Allow names the block and the grantee it was offered for (`guard allow FILE --tool TOOL --for 8h --block SEQ --grantee WHO`), and `guard` checks both against that block before it grants anything.

One change is asked about at a time. Another chosen meanwhile brings the open window to the front and is asked about after it.

**Uninstall** is confirmed in the same way. It runs the installed `guard-setup uninstall --from-app` detached, and copies the receipt and any history export into the developer’s Downloads folder. The uninstaller ends the app once the receipt is written and opened. If the uninstaller ends first, the app says what happened, judged from what is still installed and never from a file in Downloads, which anyone could have put there. If Guard is not running, the app gives the `guard-setup uninstall` command to copy and run in Terminal, and runs nothing itself.

## What it shows

### The icon

Its shape and colour both change with the state, so no state relies on colour alone:

| Icon | State |
|---|---|
| Green shield with a tick | Guard is on |
| Blue half-filled shield | An exception is active |
| Orange pause sign | Paused |
| Orange shield with an exclamation mark | Guard is only observing, cannot protect itself, does not answer, refuses to say how it is, or answers in a form the app cannot read |
| Red shield with a cross | Not running, or not installed |

### The menu

From top to bottom:

- the state and, for a pause or a fault, what it means;
- for a fault, **What to Do**: a window with numbered steps for that fault, a button for Full Disk Access where it matters, the command that asks Guard’s installer what is wrong, to copy, and the cause as the program gave it;
- each active exception, for a file or a host, with its time left. One click asks to revoke it;
- **Latest**: the three newest alerts, those of one session in the same words counted as one. Alerts of Guard’s own self-test are one more line, which takes no other’s place. The menu reads the newest 200 alerts, so a count that reaches the end of them is given as “or more”. A line opens its card, or History where it holds more than one program, rule or file;
- Open Coverage, Run Self-Test, History, Pause (15 minutes, 1 hour or 4 hours) or Resume Now, the Exposure Report, Welcome to Guard and Uninstall Guard.

### History and the block card

History lists the newest 1,000 alerts, newest first, with time, what happened, how many times, file or address, outcome and rule. The same act by the same session is one line while each came within ten minutes of the one before. A search finds every word typed, in anything the line or its log entry says, and Everything, Stopped or Let Through narrows the list. An empty list says why it is empty.

Not every entry was refused. An agent’s change to settings inside its own project is let through and told (outcome `told`), and an exception or a pause lets a read through.

A double click, or Return, opens the line’s card. It says what happened in the notification’s words, when, how many times, any name that was cut short, whole, and the rule’s reason.

- Where Guard offers an exception, the card offers **Allow for 8 Hours**, and its default button is Don’t Allow. Guard never offers one for a package’s script or a Tier 0 file.
- Every card offers **Report as Wrong**, recorded only in `~/Library/Application Support/local.guard/`, which uninstalling Guard removes.
- **Revoke Exception** ends the exception in force for the selected line’s file or host.
- An alert of Guard’s analyser (R-040, or R-041 for a session it had paused) lists its ATT&CK ids as the file, and offers nothing to allow.

### Coverage

Coverage shows each row as `guard coverage --json` gives it: the credentials, the agents’ own logins, Guard itself and the layers beyond credentials, each with its Read and Use states and their reasons, and a Why? beside each bypassable use; then the agents, the known gaps, and the health panel. The app keeps no list of rules, credentials or outcomes: one it does not know is still shown, in plain words, with a question mark for a state.

### The first run

The first time the app starts on an account it opens Welcome to Guard: how Guard is now, what it does and what the shield’s colours mean, the phrase, then what an agent could have opened before today. Run Self-Test there adds each line as its result arrives. With Guard not doing its whole job, What to Do takes its place. While the window is open it follows Guard. Done or closing it ends the first run, and it comes back at the next login only if there was a fault to show.

The phrase in it and in the Exposure Report is read again when the window comes to the front or into sight, and every half a minute while it can be seen. Until the answer the window shows no words.

### Keys and VoiceOver

Command-W closes, Command-C copies selected text and Command-F finds in History. Tab goes from button to button and passes the words by. Marks, buttons and columns have names for VoiceOver, and it is told when a self-test ends and what Check Again found. A window too narrow for its lines scrolls sideways. The app has no text size setting of its own.

## Source files

- `Sources/Service.swift`: the `GuardService` protocol, the types decoded from the `guard` command’s JSON, the bounded program runner, and `CommandService`, which reads Guard through the installed command.
- `Sources/Model.swift`: the menu’s states and lines, the words for times and outcomes, and small decisions such as when coverage is due, with no AppKit, so they can be tested alone.
- `Sources/Alerts.swift`: alike alerts put together, History’s search and filter, and the words of a card, with no AppKit.
- `Sources/Help.swift` and `Sources/HelpUI.swift`: what to do for each fault, and its window.
- `Sources/Actions.swift`: the changes, the confirmation each needs, and the AppleScript that runs them as root; Report as Wrong, the first run’s mark, and reading the uninstall’s outcome.
- `Sources/UI.swift`: the menu, the block card, the uninstall sheet, the windows, and the headless `--dump` and `--snapshot`.
- `Sources/HistoryUI.swift`: the History window.
- `Sources/CoverageUI.swift`: the Coverage window, drawn as rows.
- `Sources/FirstRunUI.swift`: the exposure report and the self-test window that grows line by line.
- `Sources/main.swift`: starts the app, or one of the headless modes.
- `Tests/main.swift`: the tests that `app/test.sh` runs.
- `Tests/Pictures/`: the picture program that `app/pictures.sh` builds, with its stand-in Guard. It is never part of `Guard.app`.

## Checking it without a screen

`Guard --dump` prints the menu as it would show now, the first line every confirmation starts with (or that none is offered, with no phrase), and each recent block’s card buttons. `Guard --snapshot DIR` draws the icons, the newest block’s card, the Pause confirmation and, where a block offers one, the Allow confirmation, each only where `guard` gives the phrase, History, the uninstall sheet, Coverage and the first run to PNG files in DIR. Both read the installed Guard as the app does. `scripts/vm/app-check.sh VM OUT` uses them in a test VM.

`app/pictures.sh BUILD_DIR OUT` needs no Guard at all. It builds a program of its own from the same sources and a stand-in Guard, and draws the main states to PNG files in OUT, in light and dark: the menu on, observing, paused, under an exception, stopped, not installed, refusing and unreadable; no alert, one, forty in a minute, one repeated, two hundred and the self-test’s own; long and odd names; the cards, the confirmations, History, Coverage and the first run. It puts nothing on the screen, and fails if a button or a picture has no name for VoiceOver, if Tab would stop at words, or if a window drawn again loses the keyboard’s place or shows a phrase that is being read again. macOS draws a real menu only on the screen, so the menu is drawn as rows, with its words, order and what can be chosen, and not its exact look. `Guard.app` holds no stand-in and reads only the installed command, whatever its arguments or environment.
