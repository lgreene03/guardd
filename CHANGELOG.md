# Changelog

What a user of Guard would notice, by version, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version has been released.

## [Unreleased]

Licensed under the MIT licence or the Apache License 2.0, at your choice.

### Sessions

- Recognises Claude Code, Codex and Gemini CLI on macOS and Linux, and on macOS Cursor’s command-line agent, GitHub Copilot CLI, OpenCode and Aider.
- Puts the install and build scripts of npm, pnpm, Yarn, Bun, Cargo and Python packages, and the native builds of Ruby gems, in stricter sessions of their own.
- Can treat a remote login, or what a program open to the network starts, as a session.

### Refused by default, inside a session

- Reading credential files, SSH private keys, browsers’ stores, mail and other agents’ logins.
- Writing to startup items, shell profiles, shell history and login records.
- `sudo` and the other usual ways to root.
- Changing or stopping Guard.
- Changing many files outside the project at once.

### Told by default

- Connections to new servers, and large amounts sent.
- Changes to editor settings and git hooks in the project.
- Files and programs with misleading names.
- First sign-ins over SSH to a new host.
- On macOS, an agent’s attempt to use Docker Desktop, Colima, OrbStack, Rancher Desktop or a Podman machine, once a week, since their containers can read the folders shared with them. On Linux, a session’s connection to Docker’s socket.
- A session that seems to be probing for a gap.

### Written down for an administrator, outside every session

- With the analyser on, a program that opens several kinds of saved login within a minute.
- With the analyser on, a script, a shell command or a program just fetched that sets something to start by itself: a `launchd` job on macOS; a systemd unit or an autostart entry on Linux.

### Commands and app

- `guard status`, `log`, `coverage`, `self-test`, `exposure`, `tripwire` and `diagnose`.
- `guard allow` for one file for up to eight hours, and `guard pause` for up to four.
- A phrase of four words that marks Guard’s own password prompts.
- Notifications on both systems, and a menu bar app on macOS.
- Hooks that tell Claude Code and Codex why something was refused.

### Installing

- macOS: `guard-setup`, with reproducible builds, and upgrades that hand over from the old service to the new. It needs a virtual machine with System Integrity Protection off.
- Linux: a `.deb` for Ubuntu 24.04, as a preview.

### Off by default, or not finished

- Decoy credentials, and pausing or stopping a session that probes.
- Refusing connections, on Linux alone. The macOS content filter is not installed.
- The analyser, off on macOS and on in the Linux package. It only tells.
- A credential broker on macOS, with a stand-in provider.
- A GitHub Action for CI, not yet run on GitHub’s runners.
