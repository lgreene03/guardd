# Architecture

How Guard’s parts fit together, and why they are shaped as they are. The [security model](security-model.md) says what each boundary protects and where it stops. [How Guard works](guide/how-it-works.md) is the introduction for users.

## In outline

A service that runs as root hears from the operating system before a program starts and before a file is opened. It works out which **session** the program belongs to, asks a set of pure functions what the rules say, and answers. Everything else, from the command to the app, only reads what the service reports.

```mermaid
flowchart TD
    K["Kernel: Endpoint Security on macOS, fanotify and BPF on Linux"] -->|"may this happen?"| D["guardd or guardd-linux, as root"]
    D -->|allow or refuse| K
    D --> L["lineage: which session?"]
    D --> P["policy: what do the rules say?"]
    D --> G["Decision log"]
    F["Guards file, root’s: exceptions and pause"] --> D
    C["guard, the notifier, the app and the agents’ hooks"] -->|"ask, over a local socket"| D
    C -->|"guard allow, with a password"| F
    G --> A["Analyser: tells, never decides"]
```

## The parts

Guard is a Cargo workspace of 21 crates, a menu bar app and a network filter in Swift, and an installer in shell for each system.

| Part | What it does |
|---|---|
| `model` | The types every crate shares: a process’s key, a session’s tag, a log record |
| `lineage` | The process tree. It gives each process the session it belongs to |
| `policy` | Every rule, as pure functions from an event to an answer |
| `es-client` | `guardd`, the macOS service |
| `linux-client` | `guardd-linux`, the Linux service and its BPF programs; `guard-session`, for a CI step; and small helpers for the SSH agent, the session bus and name look-ups |
| `control` | What a service shares with its clients: the protocol, the guards file, the check that only root could have written a file |
| `guard` | The `guard` command, the notifier, the agents’ hook and the self-test |
| `dlog` | The decision log’s writer |
| `sockets`, `xpc` | Reading processes’ sockets, and macOS’s XPC |
| `launcher` | `guard-launch`, which starts an agent without the credentials in its environment |
| `ssh-agent` | A proxy in front of the developer’s SSH agent on macOS |
| `git-credential-guard` | Git’s stored logins on Linux |
| `handover` | How two copies of `guardd` pass duties during an upgrade |
| `analyse` | The optional analyser |
| `broker`, `broker-wire`, `guard-cred` | The [credential broker](design/broker.md), macOS alone, off by default |
| `windows-client` | The core of a [Windows observer](design/windows.md), wired to nothing |
| `corpus`, `marker` | Test tools |
| `app/` | The menu bar app |
| `filter/` | A macOS content filter that could refuse connections, built and never activated |
| `harness/` | A small app for the virtual machines meant to embed and activate the filter; it never has |
| `action/` | The [GitHub Action](design/ci.md), never run on GitHub’s own runners |
| `packaging/` | The installers and the package builds |
| `scripts/` | The checks that run Guard in virtual machines, and the tests of the scripts themselves |

Dependencies run one way: the services depend on `policy` and `lineage`, which depend on `model`. Only `es-client` touches Endpoint Security.

## Sessions

A session starts when a process outside any runs a **root**: a known agent, a package’s install or build script, or, behind switches, a remote login or what an exposed listener starts. Children inherit it when they fork and keep it when they run another program.

- On macOS a process is known by its process ID and its pidversion, which changes each time it runs a program. A reused number is therefore not mistaken for the old process, and `sudo` does not take one out of its session.
- On Linux, a session is also held by a cgroup of Guard’s own. A cgroup follows the process that made a child, where the kernel’s process events can name another as its parent.
- An agent is known on macOS by its signing identifier and team ID together, since anybody can copy an identifier alone. On Linux, and for agents that are scripts, it is known by its program’s name or by where its installer puts it.
- A script started inside an agent’s session has a session of its own, inside the agent’s. It cannot use an exception given to the agent.

When a service starts, it reads the running processes and rebuilds the sessions from them. A process whose agent has already ended is not recognised again on macOS.

## From an event to an answer

For the opening of a file:

1. **Whose is it?** `lineage` gives the session, or none.
2. **Is the file protected?** It is matched by its path, and by its volume and inode, so a hard link or a renamed copy of the name is known too.
3. **What do the rules say?** Outside a session the open is allowed, and recorded if the file is protected. Inside one it is refused, unless the program is that credential’s own tool, by code identity, or the agent whose login it is.
4. **Is there an exception or a pause?** Either can allow a read, never a write. Neither covers the most sensitive files, nor an install script.
5. **Later rules** judge writes to files that run code later, and count changes outside the project.
6. **Answer, then record.** The log is written by a thread of its own, and no answer waits for it.

Other events, such as renaming, linking, starting a program, connecting to a socket or signalling a process, are judged by the same functions.

**Lateness.** The kernel waits a limited time for an answer. A second thread answers for the first one when half of that time is gone, from the path alone: refused if the act touches a protected file, Guard itself or a place that runs code later, and allowed otherwise. So a flood cannot turn a refused credential into an allowed one while Guard runs. If the worker is stuck for 30 seconds, `guardd` ends and the system starts it again.

**On macOS** `guardd` uses two Endpoint Security clients: one for sessions and credentials, and one for acts aimed at Guard’s own files and processes. The rest of the Mac’s file activity never waits for the second.

**On Linux** fanotify asks before a file is opened or run. It cannot refuse a rename, a removal, a signal or a connection. For those, `guardd-linux` loads small BPF programs that it assembles itself, with no compiler and no added dependency. They run inside the kernel’s own security checks, and keep refusing if the service stops.

**Connections** are told on both systems by default. [The network design](design/network.md) has the detail.

## Talking to the service

`guard`, the notifier, the app and the hooks ask the service over a local socket, and on macOS over an XPC service too.

- **The channel only reports.** Nothing sent on it changes what is enforced, except that on Linux root can resume a paused session over it.
- **The caller is identified by the kernel,** not by what it says. A session is shown its own refusals; an account is shown its own; root sees everything.
- **Changing what is enforced** means writing the guards file, which the service uses only if root alone could have written it. `guard allow` and `guard pause` do that through `sudo`, and refuse to run inside a session.

The agents’ hook runs before and after each of an agent’s tool calls. It asks what was refused in between and hands the agent a short explanation, with the advice to stop and tell the developer. Enforcement never depends on it.

## What is installed

| | macOS | Linux |
|---|---|---|
| Programs | `/Library/Application Support/Guard`, with links in `/usr/local/bin` | `/opt/guard`, with a link in `/usr/local/bin` |
| Settings | The same folder | `/etc/guard-linux` |
| Logs | `/Library/Logs/Guard` | `/var/lib/guard-linux` |
| Service | A launchd daemon | `guardd-linux.service` |
| For each login | The notifier, the menu bar app and the SSH agent | The notifier, a proxy for the session bus and the SSH agent |
| Agents’ hooks | Managed settings for Claude Code and Codex | The same |

On macOS an upgrade starts the new `guardd` beside the old one, checks that it enforces, and then hands over, so that nothing goes unenforced. On Linux a stand-in refuses sessions’ file opens while the service restarts.

The macOS payload is reproducible: the same source and toolchain give the same files, byte for byte.

## Why it is built this way

**No model decides.** The kernel is waiting, so an answer has to come in well under a millisecond. It has to be the same each time, so that it can be tested. And a model reads text, which is what an attacker writes: it can be talked round by the very content it judges. The analyser can ask a model on the same machine about activity already in the log. It can tell the developer, and never refuse or allow.

**Origin, not appearance.** A rule asks where a program came from and what it reaches for. It never judges what the code looks like, so there is no list of bad programs to keep up to date.

**Rust for everything that decides.** The service runs as root and parses what hostile programs send it, so memory safety matters most there. Swift is used where Apple’s frameworks need it: the menu bar app, which has no special rights, and the network filter, a system extension that holds no policy and asks `guardd` for each answer.

**Decisions apart from the system.** `policy` and `lineage` call nothing outside themselves. A log recorded on one machine can be replayed through them on another, and a test holds them to the same answers.

**Separate processes.** The app and the command can fail, or be replaced, without touching the service, and no foreign code runs inside it.

**Answers are not cached.** The system’s own cache remembers a program and a file, and would ignore the session.

**Tools are bound by code, not by path.** A credential’s own tool is known by its signature, or by its exact content. A tool that is upgraded and not signed by a known team loses its access until it is bound again, which fails on the safe side.

**Lists fail open, and say so.** Credentials, startup places and agents are named in tables. What no table names is not judged. `guard coverage` prints what is covered on this machine, and the gaps.

## Changing it

[CONTRIBUTING.md](../CONTRIBUTING.md) has the rules for a change, and [Testing](testing.md) says how to run the tests. A new rule is a function in `policy` with a number of its own, a test that fails without it, a line in `guard coverage`, and an entry in the [security model](security-model.md).
