# Changelog

What a user of Guard would notice, by version, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version has been released.

## [Unreleased]

Licensed under the MIT licence or the Apache License 2.0, at your choice.

### Sessions

- Recognises Claude Code, Codex, Gemini CLI, Cursor’s command-line agent, GitHub Copilot CLI, OpenCode, Aider, Kiro CLI (and Amazon Q Developer CLI before it), Cline’s CLI and OpenClaw on macOS and Linux. An upgrade adds those an earlier install did not know.
- Lets OpenCode’s npm package start its own program from its install script on Linux, since its install fails otherwise. That program stays in the script’s session and reads no login.
- Puts the install and build scripts of npm, pnpm, Yarn, Bun, Cargo and Python packages, and the native builds of Ruby gems, in stricter sessions of their own.
- Can treat a remote login, or what a program open to the network starts, as a session.

### Refused by default, inside a session

- Reading credential files, SSH private keys, browsers’ stores, mail and other agents’ logins.
- Writing to startup items, shell profiles, shell history and login records, a browser’s installed extensions, the extensions of Visual Studio Code, VSCodium, Cursor, Windsurf and JetBrains’ editors, another agent’s list of MCP servers in your home, a VPN’s settings, and on Linux the boot files in `/boot`.
- For install and build scripts, writing the files agents read as their instructions, such as `CLAUDE.md`, and reading a private key left in your home.
- On macOS, changing the Mac’s own settings, such as its firewall, and writing to, moving or deleting its logs.
- On Linux, writing to the settings of well-known security products, mail servers and their filters, snapshot tools and the login screen’s list of accounts, and to more files that a desktop session starts from. A package that ships such a file is installed from your own terminal.
- Opening a disk’s device for writing. On macOS, `hdiutil` and `diskutil image` can still make a disk image.
- On macOS, an install or build script’s changes to an installed application, to the folders programs share libraries from, and to what the Dock holds. An application is covered wherever it is kept, but for the project, a folder the session made, and temporary, build and cache folders.
- On macOS, `installer`, which installs a package, to install and build scripts and code from outside, since the package’s own scripts run as root outside the session.
- `sudo` and the other usual ways to root.
- Changing or stopping Guard.
- Changing many files outside the project at once.
- An `rm` of a whole home folder, of a folder above one, or of a standard folder in one, such as `Documents`. It is refused before it starts, so nothing is deleted; on Linux this needs an `rm` that uses shared libraries, as nearly all do. Only `rm` is judged this way.

### Told by default

- Connections to new servers, and large amounts sent. A well-known port is named for what it is, such as a mail server’s, a screen-sharing or a file-transfer port; on Linux so is a pasted-text site, a chat or webhook service or a file-storage service on a short list, once for each kind in a session.
- On macOS, a session that opens another computer’s screen or a file server, by an address such as `vnc://` or `smb://` or by a saved location file. Where Guard watches code from outside, it tells you of that code’s too and does not refuse it.
- A session that renames 20 of your files within an hour to add the same ending, as ransomware does, in its project or in your home folder, once in a session.
- A session’s first read from and first write to each removable disk or network share outside its project.
- On Linux, a session that opens a raw or packet socket, as a tool that watches the network does, once in a session.
- Changes to editor settings, MCP server lists and git hooks in the project.
- On macOS, an agent’s changes to an installed application in any of the places covered, once for each application in a session.
- On macOS, a library an agent puts in `/Library/Frameworks`, `~/Library/Frameworks`, `/usr/local/lib` or Homebrew’s folders, once for each place in a session, and its change to what the Dock holds, once in a session.
- On macOS, a package an agent has the system install, and a program a session starts with libraries set to be loaded into it, once in a session for each set of libraries.
- Files and programs with misleading names, and on macOS a copy of a system program signed again under another name, and a program whose signature claims to be Apple’s.
- On Linux, a session’s changes to the system’s programs and libraries, to installed applications, and, by a program other than the browser, to a browser profile’s settings, once for each kind in a session; and what a package manager installs or changes, once in a session.
- On Linux, a session’s changes in `~/Mail` or `~/mail`, which can be a project, once in a session. Reading the mail there is refused to any session that does not work in that folder.
- On Linux, a session’s removal of a security tool’s settings or of a backup, once for each in a session.
- On macOS, a session’s removal of the mark that has macOS check a downloaded file before it opens, outside its project, once for each folder or application in a session.
- On macOS, a session’s signal that ends or pauses a program outside it, such as a server in another terminal, once for each program in a session.
- On Linux, a command that changes the firewall, the audit’s rules or SELinux’s mode, and on both systems one that changes a kernel setting.
- A browser, or an application built on one, given a flag that has it start another program.
- A command that gives a file a set-ID bit or a capability, lets every account write to it, changes its access list, the mark that locks it or its owner, or gives it a time other than now, and one that sets the machine’s clock, once for each kind in a session. `chmod +x`, `chmod 755` and a plain `touch` are not told.
- On macOS, a file hidden from the Finder, a volume mounted where it is not easily seen, and an encrypted disk image made by `hdiutil`.
- A command that makes or changes an account in a directory, such as `net`, `kadmin` or `ldapmodify`, a program that guesses sign-ins, and a command that stops a well-known security program.
- A program that lets another machine control this one, such as TeamViewer, AnyDesk or a VNC server, once for each in a session.
- On Linux, a command that gives programs started later a loader variable, such as `LD_PRELOAD`, or a `PATH`.
- On Linux, a command that keeps the machine from sleeping or its screen from locking.
- On Linux, a command that deletes a snapshot kept by btrfs, ZFS, LVM, Snapper or Timeshift.
- On Linux, a session’s change to the machine’s accounts or groups, its PAM modules, its list of trusted certificates, or the systemd units and udev rules its packages install, once for each of the five in a session.
- A session’s first sign-in over SSH to each host, but for a code forge you have used before.
- A session that deletes, moves or empties the list of hosts `ssh` knows, once for each file.
- An agent’s first read of your shell history, once in a session.
- On macOS, an agent’s attempt to use Docker Desktop, Colima, OrbStack, Rancher Desktop or a Podman machine, once a week, since their containers can read the folders shared with them. On Linux, a session’s connection to Docker’s socket.
- A session that seems to be probing for a gap.

### Written down for an administrator, outside every session

- With the analyser on, a program that opens several kinds of saved login within a minute.
- With the analyser on, a script, a shell command or a program just fetched that sets something to start by itself: a `launchd` job on macOS; a systemd unit or an autostart entry on Linux.

### Commands and app

- `guard status`, `log`, `coverage`, `self-test`, `exposure`, `tripwire` and `diagnose`.
- `guard get`, for the settings you may want to change: what each is now, what that means and which are not the usual ones. `guard get NAME` shows one, and how to change it. Inside a session it shows none.
- On Linux, `sudo guard set NAME VALUE` changes one of those settings and keeps the others. It says what will change, whether that lowers your protection, and how to undo it. Files stay protected while it takes effect. If Guard does not start with the new value, the old one is put back, and any moment without protection is said. Every session is refused it. On macOS it says which option of the installer’s to use.
- `guard why`, for a command that failed: what Guard refused in the last ten minutes and how to go on, or the last refusal before that. `sudo guard why` reads the decision log too, and says so where Guard refused nothing in that time.
- `sudo guard log` shows the pauses and exceptions among the blocks: when each was given, ended or ran out, and for an exception who gave it and what it covers. The decision log records each at every level.
- The decision log says when each session ended: at every level on Linux, and at the levels `sessions` and `all` on macOS.
- `sudo guard log --session` names the package, with its version, that an npm, pnpm or Yarn install script or a Cargo build script says it belongs to. Guard does not check it, and no rule uses it.
- `sudo guard ran NAME@VERSION`, for when you read that a package was harmful: whether Guard has a record of its install or build script, what it refused or let through, what was open to the script, what Guard cannot say, and what to change first. It is never an all-clear. With no version, it lists the versions seen.
- On macOS the decision log keeps each session’s start at every level, as on Linux.
- `guard --version`, and for a mistyped command one line that names the nearest.
- `guard allow` for one file for up to eight hours, and `guard pause` for up to four.
- A phrase of four words that marks Guard’s own password prompts.
- Notifications on both systems, and a menu bar app on macOS.
- Hooks that tell Claude Code and Codex what was refused and why, and ask them to leave that step if it failed, go on with the rest and tell you. Where an install or build script was refused, they say so. No message about a refusal gives a session a command that allows, pauses or resumes anything, and `guard help` leaves those commands out there.
- `guard coverage` says when each of those hooks last asked, or that it did not in the agent’s last session, as where a company’s own Claude Code settings leave it out.

### Installing

- macOS: `guard-setup`, with reproducible builds, and upgrades that hand over from the old service to the new. It needs a virtual machine with System Integrity Protection off.
- Linux: a `.deb` for Ubuntu 24.04, as a preview.
- Uninstalling Guard from a self-hosted GitHub runner takes away the folder made for the runner’s service, unless it holds something else.
- An install over an installed Guard keeps every setting it is not given, and names at its end those that are not the usual ones. `--ssh-agent`, on macOS `--no-broker`, `--no-root` and `--no-consumer`, and on Linux `--git-helper`, `--ssh-protection` and `--no-bind-tools`, turn back what their opposites set. For the usual settings throughout, remove Guard and install it again. An older macOS install made with `--no-ssh-agent` recorded nothing of it, so the first install of this version turns the agent on once more.

### Off by default, or not finished

- Decoy credentials, and pausing or stopping a session that probes.
- Refusing connections, on Linux alone. The macOS content filter is not installed.
- On Linux, telling of or refusing a request that the kernel load a module, from a remote login, what an open program or a content handler starts, or an install script. Refusing also stops some ordinary commands in a remote login, such as `ss`. `guardd-linux --module-loads told` or `refused` turns it on; the installer has no option for it yet. Coding agents are left alone.
- The analyser, off on macOS and on in the Linux package. It only tells.
- A credential broker on macOS, with a stand-in provider.
- A GitHub Action for CI, not yet run on GitHub’s runners.
