# What Guard sees

To judge where a program came from, Guard has to watch programs. This page says what it looks at, what it keeps, and who can read that.

## What leaves your machine

Guard sends nothing it records to anyone. It has no account anywhere, sends no usage figures and does not look for updates. Two things can carry its words off the machine all the same:

- What Claude Code or Codex is told when it is refused something becomes part of its conversation, which goes to its provider.
- On macOS, `--forward-blocks` copies each alert to the system’s log, from which a company’s collector may take it. It is off unless you ask for it.

Guard does have the machine’s own name service look up some server names, which that service may ask of your network’s. On a Mac these are the well-known servers, such as package registries and GitHub, that Guard need not tell you about, or tells you about less often. On Linux they are the names a session itself asks for, which pass through a helper of Guard’s. `guard diagnose` writes a folder for a bug report, and it stays where it was written until you pass it on.

## What it looks at

Guard is told when programs start and end, which files they open or change, and what they connect to. It uses the names: the file’s path, the program’s path and the arguments it was started with, the address connected to. For a session it also counts how much is sent, but does not read what. It does not read what is in your credential files, and it does not read what you type.

Guard hears about your own programs too, since it cannot know that a program is yours before it looks. It does not judge them.

## What it keeps

**The log.** Guard writes down each decision one of its rules had a part in: when, which program, which file, which session and what came of it.

- On macOS this includes your own programs opening one of the files Guard protects, although nothing is refused. The log is in `/Library/Logs/Guard`. A file of 50 MB is closed and a new one begun, and five older ones are kept.
- On Linux too, your own programs opening one of those files is written down, and so is one that puts a systemd unit, an autostart entry or a crontab in place. That leaves out one that has ended before Guard looks, most scripts that a system package installed, and a package’s own installation. Nothing else they do is unless a rule decides it. The log is in `/var/lib/guard-linux`, and is kept to the same size.

The log also holds each pause and exception and when it ended, and for an exception who gave it and what it covers.

Only an administrator can read either. The installer’s `--log-level` sets how much is kept. When each session started is kept at every level. At the levels `sessions` and `all`, the programs a session ran are written down as well. A new install of the Linux package uses `sessions`; on macOS the usual level is `decisions`, which leaves them out.

**On macOS, `all` covers you too.** It writes down every program started on the Mac, your own among them. `--analyse`, described below, sets that level unless you also give `--log-level`.

**A record can hold a secret.** For some refusals Guard keeps the arguments a program was given, and people and agents do type passwords into commands. Guard leaves out what looks like a known kind of key or token. A password in no known form can still be kept, so treat the log as private.

**Recent alerts.** The service remembers the newest 1,000, for `guard log` and the menu. Each account is shown its own. An administrator is shown all of them.

**The notifier’s own notes.** On macOS these are in `~/Library/Logs/guard-notify.log`, and on Linux in your account’s journal.

**Reports you make.** On macOS, “Report as Wrong” on an alert writes a note in `~/Library/Application Support/local.guard/`, and sends it nowhere.

## Who else could read it

**The analyser** is a second program of Guard’s that looks through the log for suspicious patterns, on the same machine. The Linux package turns it on, and `--analyse off` turns it off. On macOS it is off unless you install with `--analyse`, which also raises the log’s level to `all`. It uses no language model unless you name one, and then only one that runs on the same machine. It also notes when a program outside every session opens several kinds of saved login within a minute, for an administrator to see with `sudo guard log --findings`. It notes there too when a script, a shell command or a program just fetched adds something for the system to start by itself: a `launchd` job on macOS; a systemd unit or an autostart entry on Linux. A backup can cause the first note, and a tool that adds a service, or a dotfile manager such as Stow or home-manager, the second. Install with `--analyse-detector credential_sweep=off` to turn both off.

**The Mac’s own log.** With `--forward-blocks`, every administrator of the Mac can read the alerts copied there.

## An agent’s view

A program inside a session that runs `guard log` is shown that session alone. When Claude Code or Codex is refused something, it is told which program, which file and which rule, and nothing that is in the file.

## Taking it with you, or away

Removing Guard deletes its logs. On Linux, the lines it wrote to the system’s journal stay there. On macOS the uninstaller first offers to copy the history to a folder you choose. See [Removing Guard](remove.md).

A fuller account, record by record, is in [Privacy](../privacy.md).
