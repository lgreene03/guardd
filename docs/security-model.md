# Security model

What Guard protects, whom it trusts, what it does when it cannot decide in time, and where it falls short. It is written for a security engineer judging the design and for anyone deciding whether to install it. The [threat model](threat-model.md) is the short form. `docs/architecture.md` describes the parts, and `docs/attack-coverage-rules.tsv` names the test behind each rule.

## Threat model

**In scope.** Code that runs with the developer’s access on behalf of something else: what a coding agent runs after a page, an issue or a tool has misled it, and a package’s install or build script. Guard assumes such code is hostile, knows Guard is there, and will rename files, use the SSH agent and try to switch Guard off. Code that arrives through a remote login, a listening program or a content handler is in scope while the switch for it is on.

**Out of scope.** The developer and whatever they start themselves, malware included; root outside every session; a flaw in the kernel or in a set-ID program; physical access. Secrets a session gets by asking a permitted tool for them, and data an agent already holds being sent somewhere it may connect to, are not prevented either.

A **session** is a recognised program and everything started from it. Guard refuses almost nothing outside a session.

| Kind of session | What starts one | macOS default | Linux default |
|---|---|---|---|
| Coding agent | An agent Guard recognises | Refused | Refused |
| Script | An npm lifecycle script, a Cargo build script, a Python package build, the native build of a Ruby gem being installed | Refused, with no exceptions | Refused, with no exceptions |
| CI step | A step run through Guard’s shell | None | Refused, where a CI job is set up for it |
| Remote login | An SSH login to this machine | Told | Off |
| Exposed | What a program listening beyond this machine starts that is not its own code | Told | Told |
| Content | What a named browser, mail client or viewer starts that is not its own code | Off | Off |

**Refused** means the operation fails and is recorded. **Told** means it goes ahead and the developer is notified. **Off** means the kind makes no session. In a session whose kind is set to told, most refusals become tells; the few that never do are listed under the known limits.

## Trust boundaries

Guard’s daemon runs as root: `guardd` on macOS, through Apple’s Endpoint Security, and `guardd-linux` on Linux, through fanotify and Guard’s own BPF programs in the kernel. It takes the asker’s identity from the kernel, never from the request.

| Who asks | How Guard knows who it is | What it refuses them |
|---|---|---|
| The developer, outside every session | No recognised program among the processes that started it | Almost nothing. The exceptions are the credential broker’s store on macOS, your own `defaults write` of a launch job on macOS, a file a session put in a place that runs code on Linux, any write or run in the startup places on Linux while Guard cannot read its record of such files, an `ssh` that would reach a master connection a session made on macOS, waking a paused session, and what a late answer refuses |
| A coding agent and its children | Code signature on macOS, or the script’s path for an agent that is a script; program file or package script on Linux; then the process tree, and on Linux a cgroup too | What the table of rules says |
| An install or build script | The marker its package manager sets in the environment, or the program’s name | The same and more. No exception or pause ever applies, and it may not start a coding agent |
| Root inside a session | As any other process in the session | On macOS, the same. **On Linux a session that is already root is not contained** |
| Root outside every session | The kernel’s record of the process | On macOS, plain reads of the credential broker’s store. Otherwise nothing: it can stop or change Guard |
| A credential’s own tool | macOS: signing identity or exact code hash, with a valid signature, no debugger and no injected library. Linux: a file only root can change, with its SHA-256 recorded | Every credential but its own, and in most cases writing to its own |
| An agent reading its own login | macOS: its signature, or for a script agent its place in the process chain. Linux: the session’s own program; for Claude Code and Codex, only where no session could have changed it | Every other agent’s login |
| A program asking Guard for a report | The kernel’s record of the connection | Another account’s blocks. A session sees only its own blocks, never the developer’s other sessions |
| Somebody changing Guard’s settings | Administrator rights, asked for anew each time unless you start the command with `sudo` yourself, outside every session | Any change from inside a session, root included, except on Linux a session that is already root |
| A second Guard daemon in a macOS upgrade | Root, in no session, running the program at the code hash the installer recorded | Anything else that claims to be the other daemon |

**Who a caller is.** The report socket reads the caller from the connection. An ordinary caller sees its own account’s blocks, a session its own, and root all. Nothing sent to that socket weakens what is enforced; on Linux, root outside every session may use it to resume a paused session, and that is the one request that changes anything.

**Changes need the developer, every time.** The `guard` command asks through `sudo -k`, and the macOS app through the system’s administrator prompt after a confirmation in its own window, so a change cannot ride on an earlier password. Each confirmation starts with four words that Guard chose for your account and no session can read, so that you can tell Guard’s own prompt from an imitation. On Linux two commands are ones you start with `sudo` yourself, `sudo guard set` and `sudo guard tripwire resume`. They show no phrase, and `sudo` may go by a password you gave a few minutes before. Both are refused inside every session, though one that is already root could find a way round that.

**Settings are root’s.** Guard uses a configuration or exceptions file only if it and every folder above it belong to root and nobody else can write them. An exceptions file that fails this is ignored, which leaves the strict rules in force. The daemon will not start on a configuration that fails it, and nothing is then enforced until it is put right.

## What is protected

**Tiers.** The developer can lift some read refusals for a while. An exception lets one tool, or on Linux always one session, read one file for at most eight hours. A pause lets agents read for at most four hours, and records each read. Both cover reads of Tier 1 files only: credentials under R-001, R-003 to R-005, R-009 to R-011, R-015 and R-100, and a Kerberos ticket on macOS. Neither covers writing, a file with more than one name, a script, or a session of the last three kinds above. Everything else that is refused stays refused, SSH private keys included.

**Consumers.** A credential’s own tool, once bound to it, may read that credential from a session. A binding names a program by its signature, its exact hash or its recorded file, never by its path alone.

In the table, the macOS and Linux columns say what a standard install does by default. “Tests only” marks what has passed automated tests but has not been shown in a virtual machine. “None” means Guard has no such rule there.

| Rule | What it protects | macOS | Linux | What may still use it |
|---|---|---|---|---|
| R-001 | AWS credentials: everything under `~/.aws`, but Amazon Q’s own folder there (R-011) | Refused | Refused | macOS: the official AWS CLI, not Homebrew’s. Linux: nothing unless root binds a tool by hand |
| R-002 | SSH private keys in `~/.ssh`, and keys an `IdentityFile` line names elsewhere | Refused | Refused | Nothing, `ssh` included. Sessions sign in through the SSH agent (R-007) |
| R-003 | The npm token file, `~/.npmrc` | Refused | Refused | Nothing |
| R-004 | The GitHub CLI’s login and git’s stored passwords | Refused | Refused | macOS: the official `gh`, Homebrew’s `gh` if you bind it, Apple’s `git`. Linux: Guard’s own git helper; `git` and `gh` with `--bind-tools` |
| R-005 | Cookies, logins and web data of the Chrome and Firefox families and of Safari, and the signed-in state of nine desktop apps such as Slack and Signal | Refused | Refused | Nothing |
| R-006 | Folders that hold credentials, against being renamed, linked, copied whole or replaced; on macOS also the mounting of snapshots | Refused; snapshots tests only | Refused | Linux: a new file may be moved over an agent’s own login |
| R-007 | SSH agents, so that a session cannot borrow your keys for anything but a sign-in | Refused | Refused for Guard’s agent, gpg-agent’s SSH socket and forwarded agents | `ssh`, to sign in, through Guard’s proxy. Forwarding the agent and signing in to this machine are refused |
| R-008 | Guard itself: its files, jobs and processes; on macOS also shutting down or restarting the machine | Refused | Writes to Guard’s files refused; removal, renaming and signals only with two settings that are off | Nothing in a session |
| R-009 | Logins by host in `~/.netrc` | Refused | Refused | macOS: `curl` and git’s HTTPS helper. Linux: nothing |
| R-010 | Publishing tokens for Cargo, PyPI and RubyGems | Refused | Refused | Nothing |
| R-011 | Coding agents’ own logins | Refused | Refused | Each agent, its own. On Linux, Claude Code and Codex only from an install no session could have changed |
| R-012 | Your agent’s login, against a script that starts a coding agent | Refused | Refused | Agents may start agents |
| R-013 | Files that run code later: startup items, shell profiles, git settings and hooks, agent and editor settings, agents’ instruction files, CI workflows, programs on the PATH, installed applications, shared libraries and what the Dock holds (macOS), scheduled jobs, system modules and settings, the boot files in `/boot` (Linux) | Refused | Writes refused; a file moved or linked into place is locked or removed afterwards; several of the places tests only | An agent is told, not refused, for settings in its own project, for its own settings, for programs it installs on the PATH, and on macOS for applications and libraries it installs or updates and for what the Dock holds; an instruction file such as `CLAUDE.md` is refused to scripts alone; on Linux a change to the machine’s accounts, its PAM modules, its trusted certificates, the systemd units and udev rules of its packages, its programs, libraries and applications, or a browser profile’s settings is told, not refused |
| R-014 | Your files outside the project, against bulk change: the 51st change in 10 seconds is refused, and all of them for five minutes; the 100th file in an hour is told. And your files, the project’s among them, against encryption: 20 renamed to add the same ending within an hour are told, never refused for it. And a home folder, a folder above one and a home’s standard folders, against an `rm` that names one, refused before it starts | Refused, then told | Refused, then told | An agent started in a home folder is told, never refused, but for such an `rm` (Linux: tests only) |
| R-015 | Cloud, cluster and container logins: Kubernetes, Docker, Terraform, Google Cloud, Azure; on Linux eight more tools | Refused | Refused | macOS: the official Terraform, and the `kubectl` and Docker CLI found at install. Linux: nothing unless root binds a tool by hand. Never the Google Cloud or Azure CLI |
| R-016 | Running terminals and connections: tmux and screen, `ssh` master connections, Neovim and Emacs servers | Refused | Refused | The session that started the server |
| R-017 | Scheduled jobs, and the service manager starting work outside the session | Refused | Refused | Commands that only report; on macOS, stopping your own jobs |
| R-018 | Other applications: asking one to act, on macOS a container engine or the system’s installer of packages among them, and taking the place of a program’s socket | Asking is told, and having a package installed is refused to scripts; taking a socket’s place is refused | Taking a socket’s place is refused | Agents may use `open` and `osascript`, and an `open` of a web page, a folder or a document that runs nothing is not told. Sessions of the last three kinds may not, but an `open` of another computer’s screen or a file server is told there too, not refused, unless it also names an app. An agent’s `installer` is told; an install or build script’s and that of the last three kinds is refused |
| R-019 | Wallets and password managers, command-line ones included; on Linux also GnuPG’s private keys | Refused | Refused | Nothing |
| R-020 | The Keychain’s files and bulk export; Linux desktop keyrings | Refused; one saved password asked for through `security` is refused to scripts and told for agents (tests only) | Refused | macOS: Apple’s Keychain clients and most programs signed by a third-party developer |
| R-021 | Your login password: checking, changing or prompting for it, and changes to accounts | Refused | None (see R-013 and R-027) | Nothing |
| R-022 | What scripts have no reason to read: `.env` files, shell history, database and tool logins, agent settings that can hold keys, private keys left in your home | Refused to scripts; an agent’s first read of shell history told | Refused to scripts; an agent’s first read of shell history told | Agents, but for shell history. Templates such as `.env.example` are open to all |
| R-023 | Where a session connects and how much it sends, with the kind of service where a well-known port or, on Linux, a well-known name makes it plain. On Linux also a raw or packet socket, but not one for ICMP, as `ping` opens | Told, never refused; amounts tests only | Told; `--network on` refuses, but never a raw socket’s making | Known registries, an agent’s own provider and `ping` are not told; nor is any other use of a raw ICMP socket, which can carry more than `ping` |
| R-025 | SSH logins to this machine | Told | Told | Everyone |
| R-026 | In CI, the runner’s temporary and command folders | None | Refused, in a CI job set up for it | Nothing in a session |
| R-027 | Becoming root: `sudo`, `su`, set-ID programs, `systemd-run` | None (see R-042) | Refused; sockets as good as root, such as Docker’s, are told | Programs that the kernel gives no privilege |
| R-028 | Signing in to this same machine over SSH | None | Refused | Nothing |
| R-029 | Another process’s environment, read through `/proc` | None | Refused, in part | The session’s own processes |
| R-030 | Decoy credentials, which reveal a session that goes looking | Off; told when on | Off; told when on | Everyone |
| R-031 | Credentials moved into Guard’s broker | Off; every session refused when on | None | The developer |
| R-032 | In CI, credential files the job’s environment names | None | Refused, in a CI job set up for it | Nothing in a session |
| R-033 | Another process’s memory and control | Refused; an attached tracer, an injected thread and a signal that ends or pauses a program are told afterwards | Off | macOS: Apple’s `ps` and `top` |
| R-035 | The screen, the clipboard and input | Stock tools told for agents and refused to scripts; other programs told | Told; `--input refused` refuses | Not applicable |
| R-036 | Removable and shared volumes, and on macOS folders that sync to a cloud | Told; a setting refuses scripts’ writes | Told on a first install, never refused | The volume that holds the project |
| R-037 | The Mac’s own settings: firewall, Gatekeeper, System Integrity Protection, disks, FileVault, network, profiles, logs, trusted certificates; writing, moving or deleting their files | Refused | None | Commands that only report. A certificate trusted for your account alone is told, and so is the removal of a downloaded file’s quarantine mark outside the session’s project |
| R-038 | Guard’s command names, against a look-alike put on the PATH | Refused (tests only) | Refused (tests only) | Nothing in a session |
| R-039 | A session’s first SSH sign-in to each host | Told | Told | A code forge, such as GitHub, that your account has used before |
| R-040 | You, by an alert when the analyser finds a suspicious pattern | Off (tests only) | One pattern, a burst of discovery, is told; the rest are recorded and told to nobody | Not applicable |
| R-041 | The same, by pausing the session the analyser names | Off (tests only) | Off (tests only) | Not applicable |
| R-042 | Becoming root: `sudo`, `su`, `login`, system password helpers, set-ID programs that are not Apple’s | Refused; told in a remote login | None (see R-027) | `sudo` in forms that only report or drop privilege |
| R-043 | The macOS privacy database, against being written | Refused | None | Reading it |
| R-044 | Records of what happened: command history, system logs, login records, mail stores and mail rules, and the hosts `ssh` knows | Changes refused; login records, the audit log and mail tests only; the loss of known hosts told | Writes refused; removal, and the emptying of known hosts, told | Reading, under this rule |
| R-045 | You, against names and programs disguised as something else | Told | Told | Not applicable |
| R-046 | Linux programs run from an open file, and data hidden in file attributes | None | Off | Not applicable |
| R-100 | Mail stores and mail passwords; on macOS also text messages | Refused (tests only) | Refused | Your own mail programs, outside sessions; on Linux, `~/Mail` and `~/mail` to a session that works there |
| R-101 | The machine’s own secrets: SSH host keys, Kerberos files, network and TLS keys, account password files | Refused | Keys refused; password files told | System services, outside sessions |
| R-102 | Hardware devices: packet capture and raw disks on macOS; input, video, sound, raw disks and memory on Linux | Packet capture told for agents and refused to scripts (tests only); writing to a raw disk refused | Capture told; writing to a raw disk or memory refused, reading told | Not applicable |
| R-103 | Runs of programs with a known use, such as password crackers, miners, sniffers, screen grabbers and programs that let another machine control this one, and some telling commands, such as those that change the firewall or a kernel setting, delete snapshots, give a file a set-ID bit or a false time, set the clock, or stop a security program | Told | Told | Everyone; nothing is refused |

R-024 is reserved for a proposal that no daemon enforces. R-050 covers Windows system tools: it exists as tested decision tables, and Guard does not run on Windows.

**Files under other names.** Guard notes each protected file by its identity on disk at the start and follows renames. A hard link found then, or a file renamed while Guard runs, stays protected. A plain copy you made does not, nor on macOS a clone made while Guard was stopped that its bounded start-up scan does not reach. Mail, messages, histories in part, and the machine’s own secrets on macOS are known by name alone.

**Operations refused.** On macOS a session may not open, delete, truncate, rename, link or clone a credential. On Linux it may not open, rename, exchange or hard-link one, but it may delete one or truncate it by path, which gives it nothing to read.

## When Guard is late, flooded, restarted or upgraded

Every decision has a deadline. If Guard has not decided in time, a second thread answers from the path and the file’s identity alone, usually without knowing which session asks.

| | macOS | Linux |
|---|---|---|
| Refused late, to everyone, you included | Credentials; most files that run code later; Guard’s files; starting a coding agent; any `launchctl` or `osascript`; the refused forms of `crontab`, `at`, `dscl`, `sudo` and `security`; connecting to a known terminal, `ssh` or editor server; reading `.env` files and histories; mounting by anyone but root | Credentials and files that run code later; after a further wait of up to 10 seconds, writes to Guard’s files, folders closed in CI, starting a coding agent and programs that give root |
| Refused late unless the asker is shown to be outside every session | Becoming root; the machine’s secrets; mail; the privacy database; some startup places; keys named by `IdentityFile` | The machine’s keys; mail; `.env` files and histories; administrator settings |
| Refused late only if the asker is shown to be in a session | Writing to a disk’s device | None |
| **Let through late, with no record** | The screen and clipboard, packet devices, volumes, the Mac’s settings, records of what happened, the bulk-change count, reads through a mounted copy, most asks for one saved password, and every tell | Records of what happened other than mail stores, opens under the bulk-change count, and every tell |

**Under a flood** the same table applies. A session that keeps Guard busy cannot turn a refusal in the first row into an allow while the daemon runs, but it can do so for the last row, and for a write to a disk where the asker cannot be placed, and it chooses when. It can also have your own `sudo`, `ssh-agent` or credential reads refused for a while. That denies you service and gives the session nothing.

**A file Guard cannot look at is refused.** On Linux the kernel opens each file for Guard, as root, before Guard answers. Where it cannot, that open is refused to whoever asked, you included, and the rest go on. Another program may hold a lease on the file: that is rare outside file servers, and the lease is given up when the file is asked for, so asking again usually works, but a program that does not ask again fails. A file in a locked encrypted folder, or a damaged one, could not have been read anyway. If your home is on a network share that refuses root, as an NFS server set to `root_squash` does, your private files there can be refused to you each time. A home on a share that stops answering still holds up every open until it answers.

**After a crash** the system starts Guard again: about a second on macOS, and at once on Linux. Until then file opens and program runs are not judged. On Linux the BPF programs go on refusing what they refuse. On macOS, processes already running count as outside every session until Guard has rebuilt the process tree, which takes at most 5 seconds. A worker stuck for 30 seconds ends the daemon on purpose, so that it can start afresh; on Linux a stand-in first refuses files to the sessions Guard already holds, for 45 seconds at most. No stand-in covers a daemon that is killed. A session able to stall Guard for 30 seconds can force this restart again and again, and in the short gap each time only the BPF programs refuse anything.

**After a reboot** there is a moment before the system starts Guard when nothing is checked.

**In an upgrade** on macOS the new daemon starts beside the old one, has to show that it refuses a test read, and then takes over; if it does not, the old one stays. The first upgrade from a version without this handover stops and starts instead. The hand-back when a new daemon fails after taking over has been tested only outside a virtual machine. On Linux a stand-in refuses sessions’ file reads by the late rules while the daemon restarts, and bound tools are refused their credentials for that moment.

## Self-protection

On macOS a session, root included, may not change Guard’s files, signal or inspect its processes, stop its jobs, or read the files that hold your phrase and the list of decoys. On Linux the default covers less: a session may not open Guard’s files for writing. Refusing removal, renaming, changes of mode and signals needs `--guard-files` and `--guard-signals`, which are off; there the defence is that a session cannot become root (R-027).

Agents’ hooks, which explain a block to the agent, are installed as managed settings, so a project cannot switch them off. They protect nothing: a refusal stands whether or not a hook runs. An agent may still not run one, for instance where a company’s own Claude Code settings take the place of Guard’s. So the daemon keeps in memory when each account’s hook for Claude Code and for Codex last asked, and `guard coverage` says so and never takes the installed file as a sign that an agent is told. Any program in a session can ask as the hook does, so this informs and is no evidence against a session.

What a session reads of a refusal, from the hook, `guard why` or `guard log`, says what was refused and asks the agent to leave it and tell you. No message about a refusal gives a session a command that allows, pauses or resumes anything, nor the counts the probing tripwire goes by. `guard help` leaves those commands out inside a session too. They are refused there in any case, and these pages are public, so this keeps an agent from being led to them and hides nothing.

The decision log belongs to root.

**The probing tripwire** counts each session’s different refusals and trips at 5 in ten minutes or 20 in a day. By default it tells you. It can be set to pause the session, which only root can resume, or to end it. The developer’s own remote login is never paused.

## Known limits

Limits are grouped by what they touch. Each holds on both systems unless it names one.

### Agents and sessions

**Recognition is by known names and markers.** Both systems recognise Claude Code, Codex, OpenCode, Copilot CLI, Gemini CLI, Cursor’s agent, Aider, Kiro CLI, Cline’s CLI and OpenClaw. On macOS the last three go by their programs’ names or npm packages, not by a signature. An agent that is renamed on Linux, signed differently, or started through some Bun and Deno options is not held. A program laid out like an agent is held as one.

**Some builds carry no marker.** CocoaPods’ prepare commands, Swift package plugins, Composer plugins and Rust procedural macros are not recognised as scripts. Older versions of uv are missed too, and most of the Python markers come from the tools’ source and have not been seen in a real build. A marker counts whoever set it, so a project that sets one in your shell makes your own commands there a script session.

**Editor and desktop launches are tested in part.** On macOS, agents started from Visual Studio Code’s own terminal and from its extensions’ process were held. An editor’s own agent panel, a desktop app, and editors on Linux are untested, and may have a different process tree.

**A Ruby gem is held only while it is built.** What a gem does when your program or `gem` itself loads it is not in a session, and nor is a gem’s `configure` script.

**`guardd.app` can be opened as an app, and then ends.** A session may do so, and is told of it only where it used `open`. The copy started has nothing to do, and Guard goes on as it was.

**Handing work to something outside is narrowed, not closed.** Work that a session has something outside it start belongs to no session. On macOS the open ways are a program that speaks to `launchd` or adds a login item directly, a package’s scripts, which run as root and of which only an agent’s installing is told, Apple Events not sent through `osascript` or `open`, a helper asked over XPC, and a sign-in to this Mac with a key the agent holds. On Linux they are any server of your account that Guard does not name, and a running container’s own controls.

**A container engine on macOS is told, and refused only where `ssh` holds its socket.** A session that may use one can have a container read or change whatever folders the engine shares, often your whole home and the credentials in it. Guard tells you when a session tries to connect to the control socket of Docker Desktop, Colima, OrbStack, Rancher Desktop or a Podman machine: once a week for an agent’s use of each engine, and once a session for a package’s script, inside an agent’s session or not, and for any other kind of session. The decision log has every session’s first, and the first by a script in it. An engine that is not running counts as told, and a restart of Guard may tell a use again.

Colima and Rancher Desktop built on Lima before 2.3.0 pass the engine’s socket through `ssh`. Guard takes such a socket for an SSH connection of yours and refuses it to a session that did not start it (R-016), so an agent cannot use that engine.

Guard does not see what a container does. Nor does it know an engine whose socket was put elsewhere, Docker Desktop’s other sockets, an engine reached over its TCP port or a remote context, or the `podman` command itself, which normally reaches its machine over SSH.

**An agent may write the instructions the next agent reads.** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.clinerules` and the like are refused to install and build scripts, in a project and in your home, but not to agents, which write them in ordinary work: Guard neither refuses nor tells an agent’s change to one, except Copilot’s own file in a project and Cursor’s rules, which it tells. A script may write them in its own project, in `node_modules` and the like, where cargo has a build script write, and in a temporary folder it made. A folder that already holds one can be moved into place, and a CI job’s step may write one.

**Work outside a session’s start folder meets refusals.** Agent settings, git hooks, workflows and similar files are told inside the project and usually refused elsewhere, so a clone or a module download into another folder can fail part way. Start the agent in the folder it is to work in. An agent started in a home folder has no project.

**A remote login, exposed or content switch set to told tells what stays inside the session.** A remote login’s or a listener’s session set to told can read your credentials, and you are only notified. Refused all the same: on macOS R-008, R-013 (but not a change to an installed application; and in a remote login’s session, not one to a program on the PATH, installed code, a shared library or the Dock’s list either), R-016, R-017, R-018 (but not an `open` of another computer’s screen or a file server), R-033, R-038 and R-042, the last not in a remote login; on Linux R-008, R-013 (with the same exceptions in a remote login’s session), R-016, R-017, R-018, R-027, R-028 and R-038.

**A login over loopback leaves every session, while the remote switch is off.** On macOS a session’s `ssh` can sign in to the Mac itself if Remote Login is on and accepts a key the session can use, although Guard’s proxy refuses to sign for the Mac’s own host keys. On Linux R-028 refuses it, except through a relay elsewhere or a forwarder on this machine.

**With the remote switch on, Guard is changed only at the machine.** Every SSH login is then a session, so over SSH you cannot change Guard, and on macOS cannot restart the Mac. On Linux `sudo` is refused in such a login even when the switch is set to told, which is why it is off there.

**A remote login’s TCP forwarding is not judged.** On Linux a login also has a few milliseconds before Guard moves it into its session, and its first forward to a local socket can slip through then. `DisableForwarding yes` in the SSH server’s settings closes both.

**Listeners and content handlers are followed only so far.** On Linux a listener handed its socket by another program is known only at the next listing, a minute apart by default. Code that stays inside the listener’s or the handler’s own process, a helper forked before the listen, a container’s listener, an app started by the desktop’s service manager, and a handler from an account’s own snap or Flatpak start no session. Nor does one content handler starting another. After a macOS restart, sessions of these kinds are only partly restored.

**On Linux, a session is held by a cgroup as well as by lineage.** The cgroup holds processes that detach themselves from the tree. If the kernel cannot provide Guard’s hierarchy, Guard says so and follows the process tree alone, which a process can leave. A server a session starts stays in that session for life, so your own later use of it is judged as the session’s.

**A root that runs before it is moved.** On Linux the first program of a session can run for a moment before it is in its cgroup, longer when Guard is behind. Guard takes in what it started meanwhile, but can miss a child that has already become another program, or one whose start was lost in a flood of events.

**On Linux, what Guard’s BPF programs leave open.** They know tmux, screen, `ssh`, Neovim and Emacs by their usual program files, so another build or a copy elsewhere is not judged. Nor is a service listening at an unusual path. If the kernel cannot load the programs, Guard runs without them, says so, and refuses only what it can by file opens and program runs.

**The session bus depends on Guard’s proxy.** On Linux a session reaches only notifications through it, and no saved password unless root maps one to a tool. Where the proxy is not installed, the bus is told and not refused, and a session can start programs through it. A session chooses the words of its own notifications, which are marked as coming from a session.

**On macOS, R-016 keeps `ssh` masters and editors’ servers by the program’s name.** A server under another name, or one listening over TCP, is not covered. An agent run inside your own Neovim or Emacs is refused that editor, so a commit that opens it fails. A session’s git over SSH may fail when your `ssh` settings share connections.

**A socket’s place is kept only once Guard has seen it.** A session may listen first at a path your program has not used yet, such as tmux’s before your first `tmux`. On macOS a restart forgets the places kept, and a socket made by an unrecognised program before Guard started is not kept. Connecting to an ordinary server of yours is not judged.

**A program that watches the screen is refused only if it is a stock tool.** On macOS another program that reaches the screen, clipboard or an input device is told afterwards. The camera, the microphone and a tap on key presses give no event; a known capture program is told by its name. On Linux connections to the display, sound and accessibility servers are told.

**Another process’s memory is only partly covered.** On macOS a request that Guard cannot place in a session is let through, and a trace attach is reported after it is made. On Linux Guard’s programs for this are off, so the kernel’s own setting decides; at Ubuntu’s default a session may attach to processes it started, and to any that allow it.

### Credentials

**Use is bypassable where Read is not.** A session can ask a bound tool to act with your login, and `git`, `gh` and `kubectl` have commands that print it. Guard stops theft of the file, not misuse through its tool. A key in the SSH agent can be used to sign in anywhere it is accepted while the session runs, but never copied.

**A credential’s own tool may change some credentials.** On macOS a bound tool may replace its own credential by a rename. On Linux Guard’s git helper stores and forgets logins as git asks, and a bound AWS CLI renews its cached ones, so a session can put another identity there or remove yours. An agent may replace or remove its own login.

**Some tools cannot be bound.** Homebrew’s `aws`, npm, and the Google Cloud and Azure CLIs are scripts, so in a session they are refused their own login. Run them from your own terminal. On Linux a bound tool that must write its credential, as `gh auth login` and `kubectl config use-context` do, is refused too.

**A binding trusts what was installed when it was made.** On macOS `kubectl`, the Docker CLI and Homebrew’s `gh` are bound by exact content, from folders a session can write. A binding made after a session has replaced the program would trust the replacement. An upgrade by Homebrew ends the binding until you make it again.

**A bound tool on Linux needs the machine set for it.** On Ubuntu’s defaults another process of your account could read a tool’s memory or its crash dump, so no tool binds, and `gh` is refused its login in a session. `--bind-tools` changes the machine: it turns off crash reports, makes debuggers need `sudo`, and stops programs in sessions from writing core dumps. Git over HTTPS needs none of this, because Guard’s own helper is kept apart by a group; the helper is on by default and turns off crash dumps of programs that change privilege.

**On Linux a tool binds only while its file is the one recorded.** Guard records a tool only if a system package owns it, and records it again after each package run. Until then a changed tool is refused. On a very busy machine a bound tool’s read can be mistaken for a write and refused.

**The Keychain is covered only as files, and only partly.** Signed programs that are not known copiers, interpreters or agents may read the login keychain, and a program that asks through the Keychain’s own interface is not seen. Some requests in an agent’s session for that agent’s own saved password, or for `gh`’s, are neither refused nor told. A script that reads the Keychain on purpose is refused.

**SSH agent forwarding is refused only through Guard’s proxy.** While Guard is down on macOS, a session reaches the keys’ agent directly. On macOS an agent the proxy does not front, such as 1Password’s, Secretive’s or gpg-agent’s, is not kept from forwarding. An account Guard was not set up for is not covered by the proxy’s checks.

**On Linux the SSH agent is Guard’s own, behind a proxy.** Keys in any other agent, the desktop’s included, are open to every program in a session. If Guard does not answer, the proxy refuses everyone, you included. Without the default protection of `ssh` a session could steer its own `ssh`, and with it a session in a sandbox that forbids privilege changes cannot use the agent.

**A session can take the place of an SSH agent Guard does not know.** On macOS that is an agent from MacPorts, Nix or a source build at an unusual path. The paths used for 1Password’s, Secretive’s and Homebrew’s agents come from documentation and have not been tested.

**Keys named by `IdentityFile`** are read every five seconds, up to a fixed number for each account, so a new one is open until the next reading. Values that depend on the host are not followed. The share kept for keys named in included files has a limit, past which later ones are not protected; `guard status` says when a share is full. This has not been shown in a virtual machine.

**A key you copy to a temporary `known_hosts` name is not known as a key** until the next scan. That is about five seconds on Linux, and the next start on macOS.

**Copies are not followed.** On macOS a credential seen through a mounted backup or snapshot is refused as the original is, but not when the answer is late, not when it was a link in your home, and not when the copy holds only part of a home. A writable mounted copy is not fully covered. A disk laid out like a home is refused even if it is a test fixture.

**Environment variables are not covered, but for two cases.** `guard-launch` removes known credential variables from a session it starts. R-029 stops a Linux session reading another process’s starting environment through `/proc`, but not through a debugger or a memory dump. Command lines are readable by all.

**The lists have gaps.** A browser, app, wallet or tool that no rule names is not protected, among them the state of editors and of apps that keep it in a macOS container, and browser stores and wallets in some snap and Flatpak folders. Many places come from vendors’ documentation and have not been checked on a real install. Homes outside the usual folder are mostly not covered.

**Scripts are kept from known names only.** A private key is one only by an ending of `.key`, `.p12`, `.pfx` or `.ppk`, right in your home or in its Downloads, Desktop or Documents. A Keynote presentation there ends in `.key` too, and is refused to a script as if it were one. A `.pem` file is not, since it is as often a certificate that every script is told to read. A secret kept in `.env.example` or a similar template is read by any script. Configuration that a build itself reads, such as pip’s, Maven’s or Gradle’s, can hold a token and is left open. On Linux, if the BPF programs do not load, a script can rename a `.env` file Guard has not learnt of and read it.

**A script agent’s login rests on its process chain, not a signature.** On macOS this holds for Gemini CLI, Aider, OpenClaw, Kiro CLI and Cline, and a debugger attached to their interpreter is not refused by the login’s rule. On Linux no agent has a signature: Claude Code and Codex read their login only from an install no session can change, not from pnpm or Bun, and under Node.js only with an option that Ubuntu’s own Node.js lacks. Copilot CLI, OpenCode, Kiro CLI and Cline read theirs from where npm or their own installer puts them. A session can change some of those places, `~/.local/bin` and `~/.opencode/bin` among them, and you are told, not asked: a program put in place of the agent there gets its login when you next start it. A script agent’s login, such as Aider’s, goes to its session’s own process.

**An install script may start one agent on Linux.** OpenCode’s npm package runs its own program once as it is installed, and fails if it cannot. Guard lets an install script start that program, known by that package’s own path and not by what it is asked to do. It stays in the script’s session, with no login. On macOS that start is refused.

**Permissions can be changed.** A session may make a credential file readable by other accounts, or lock it. Guard refuses and tells nothing of that, though the session still cannot read the file.

**Mail is known by name.** A hard link to or a copy of a mail store, and what a mail program hands over when asked, are not covered. On macOS this rule has not been shown in a virtual machine.

**An exception for one session outlives the session.** It ends after at most eight hours or at a reboot, and on Linux also when Guard restarts. An exception for a built-in or unsigned program covers every program in that session.

**The credential broker’s store is kept from passive readers alone.** The broker is an optional store on macOS for credentials you would rather not keep in files. Root outside every session can stop Guard, or read the store and its key together from a snapshot or backup. A request laundered out of its session is answered as yours. Sessions get no credential from the broker at all, since grants do not exist yet, and a session can keep it too busy to serve you.

**Decoys tell; they do not stop.** A careful program can recognise one by its dates and name without opening it. A backup or search you run is told as well until you name it a known reader.

**An agent’s read of your shell history is told, not refused,** the first time in a session, whichever shell’s it is. Not told are a read by a shell itself, since each reads its history as it starts, the history of an interpreter or a database client, a copy or a clone under another name, and a read answered late. A restart of Guard forgets which sessions it has told you of. On macOS an interactive shell the agent starts from Terminal can be told of, since Terminal’s own scripts copy the history with `cp` as that shell ends.

### Persistence

**An agent cannot install an extension for an editor R-013 names.** Its write to the editor’s extension folder is refused, `code --install-extension` included. Install it yourself, from the editor or your own terminal.

**R-013 is a list, so a start-up file it does not name is not judged.** Known to be left out are plugin managers’ own folders, Sublime Text, a JetBrains editor’s settings, an editor’s extensions on a remote machine, `.husky`, `.envrc`, `.pre-commit-config.yaml` and dev container files, Homebrew’s shell completions, hooks in a folder that `core.hooksPath` names, and on Linux a Chromium profile’s own settings, the loader’s configuration and package scripts. Several places come from documentation and have not been checked.

**R-013 judges paths, so some moves and links escape it.** A plainly named folder that holds project settings can be moved unjudged. On macOS a hard link made to a startup file created after Guard started is not known, nor to a project’s hooks. Deleting a startup file is allowed, and so is a symbolic link made where a credential’s folder does not exist yet.

**An agent’s new shared library is told, not refused.** On macOS R-013 covers `/Library/Frameworks`, `~/Library/Frameworks`, `/usr/local/lib`, and Homebrew’s `lib`, `Frameworks` and `opt`. What counts is a framework, and a file whose name ends in `.dylib`, `.so` or `.tbd`, with a version after it or not. An install script is refused one there, and for an agent you are told once for each place in a session, all of Homebrew’s folders counted as one place. `make install` and `brew install` do this in ordinary work. A library beside a program elsewhere, MacPorts’ `/opt/local/lib`, and the libraries inside Python’s and npm’s own packages are not judged. A program started with `DYLD_INSERT_LIBRARIES` is told (R-103), and not refused, as test tools and sanitisers start theirs. You are told once in a session for each set of libraries named there, whatever programs carry it, with the first program named, and for at most eight sets; the variables that say where to look for a library are not told, since builds set them.

**What the Dock holds is told only by the usual ways.** An agent’s change through `defaults`, or of the Dock’s own file, is told once in a session and refused to a script. A program that asks the preferences service itself is not seen, nor is `defaults` given another name for the Dock’s file, such as a link. The Dock’s other settings are not judged when `defaults` sets them, and a program that writes the Dock’s file itself is judged whatever it changes, since the file holds them all.

**An agent’s change to an installed application is told, not refused.** On macOS an install script is refused any change inside an application, in `/Applications`, `~/Applications` or any other folder you keep one in. `brew upgrade` and a copy over an old version make the same changes as tampering, so for an agent you are told once for each application in a session, and its later changes there are not recorded. The same goes for a program started by a remote login, a listener or a content handler, since an application may update itself through one. An agent’s move of a whole folder of applications in `/Applications` or `~/Applications` is not told, and of one elsewhere it is, unless Guard cannot look inside it. A script’s move of a folder that holds one is refused, and so is its move of a folder Guard cannot look inside in time, as on a slow network disk, or whose look would go into a network disk mounted in it. The look goes one folder down and no further, and a folder with nothing found in its first 4,096 entries is taken to hold none. Outside those two folders an application is known by its `Contents` folder, and is not judged in the session’s own project, in a folder the session made, in a temporary folder, in `~/Library/Developer`, or below a folder named like a build’s or a cache’s, such as `build`, `dist`, `target`, `node_modules`, `site-packages`, `Cellar` or `Caches`, or Bun’s and Flutter’s own caches. An application you keep in such a folder is not covered. R-014 still counts `~/Applications`: a session that replaces more than 50 existing files there within ten seconds is stopped, as anywhere in your home folder.

**What a session installs is its own to change.** That is an application, or a folder of them, that it puts where nothing was. The name stays its own until the session ends, even if you install an application there in the meantime. If Guard is too far behind to tell whose session it is when the application is put there, a script’s later changes to it are refused. A link or a plain file made at an application’s name counts as a change to it.

**Some changes to an application are not judged.** Those are to its attributes or permissions, and through a hard link made outside every session. An application built in a project kept inside either folder counts as installed. When Guard answers late, it refuses only a session it can show to be a script’s, and a move of a whole application kept outside `/Applications` and `~/Applications`, or of a folder that holds one, goes through.

**On Linux, R-013 refuses a write by an open and acts on a move afterwards.** A file a session moves into such a place is there for a moment, then held: nobody may open or run it, you included, until you rename it out of that place. A session that is root can leave a package half installed this way, and so can your own package manager while Guard is late. That happens to a package that puts a file in a kept place, such as a start script, a scheduled job, log rotation, a login rule or a shell’s completion file in `/etc`, or the settings of a mail server, a security monitor, a snapshot tool or a login screen, even where the file is an example or plain data. Debian’s `git`, which ships a completion file, is one. Install such a package from your own terminal. A new kernel is one such package: its files in `/boot` and its modules are refused to every session, so upgrade the kernel from your own terminal. If the record of holds cannot be read, writes to and runs of those places are refused to everyone until root repairs it.

**On Linux, files that installing a package changes too are told, not refused.** A session that runs as root may change the machine’s list of accounts (`/etc/passwd`, `/etc/shadow`, `/etc/group` and `/etc/gshadow`), its PAM modules (`pam_*` in a `security` folder of `/usr/lib` or `/usr/lib64`), the certificates it trusts (`/etc/ssl/certs`, `/etc/pki/ca-trust/extracted` and `/etc/pki/tls`), and the systemd units and udev rules in `/usr/lib` and `/run`. The same goes for the system’s programs (`/usr/bin`, `/usr/sbin`), its libraries (`/usr/lib`, `/usr/libexec` and their like, and the loader’s list of them), applications in `/opt`, in `/usr/share` or from Flatpak, installed desktop entries, what packages ship for the login screen, and the settings that services start with and ordinary packages ship, such as those in `/etc/default`, `/etc/asound.conf` and SpamAssassin’s. Python’s compiled files are left out, and so is an application in `/opt` that is the session’s own project or whose folder the session made, such as a virtual environment. An application’s folder in `/opt` moved away whole is told too, since another can then take its place. To tell a write from a read, Guard looks at how each such file is opened until the session has been told of its kind. For a session that is root that includes every library its programs load, so a build that runs as root pays a little for each.

**What a package manager changes is told as one.** You are told once in a session that system packages were installed or changed, and the accounts, the PAM modules and the certificates have a line each. Any other program’s change of these places is told once for each kind in a session, whether or not a package was installed before; its later changes of that kind go on and are not recorded. In `/opt`, a folder that an install made in the session counts as the session’s own, so its later changes there are not told. The package manager is known by a program or script that root installed and no one else may write, and what it runs counts as its own. A new account can bring a second line, since `/etc/shadow` and `/etc/gshadow` are also among the machine’s secrets (R-101). An account kept elsewhere, by systemd-homed or a directory, is not named, and a change is missed when the program that made it ended before Guard knew whose it was. With `--traces off`, changes in `/run` are missed. So are changes in `/usr`, `/opt` or `/var` where that is a file system of its own.

**On Linux, a browser profile changed by another program is told, not refused.** A Chromium profile’s `Preferences` and `Secure Preferences`, and a Firefox profile’s `prefs.js` and `extensions.json`, can name an extension kept anywhere, and the browser saves them itself all the time. So you are told once in a session when a program other than the browser changes one. The browser is known, as it starts, by its name and by a file that root installed and no one else may write. So a browser kept in your home folder, one from Flatpak, or one started with a loader variable such as `LD_PRELOAD`, is told of when a session runs it on your own profile. A program that changes a profile and at once goes on to run the browser can be taken for it. A profile a test makes for itself, in `/tmp` or `~/.cache`, is not judged.

**On Linux, a change in `~/Mail` or `~/mail` is told, not refused.** Several mail programs keep mail there, but a project can have the same name. A session’s read of a file there is refused (R-100), unless the session works in that folder. You are told once in a session of a change or a removal there, and not at all when the session works there. A script that an agent runs counts as working where the agent does, wherever the script starts. Mail that a session moves or links out of that folder can be read under its new name. A link is not told, and a move is not told once the session has had its one notice. The other places mail is kept are refused to a session’s write (R-044).

**On Linux, the loss of a security tool’s settings or of a backup is told after it happened.** A session’s write of those settings is refused, but the system reports a removal only once it is done. You are told once in a session for each of the two: the settings of the audit system, the firewalls and the security products R-013 names, and the files below `/var/backups`, `/timeshift` and `/.snapshots`. Moving one of those folders away whole is told as well. A file written beside a security tool’s settings and then renamed over them counts as one moved away.

**An agent may write settings in a tree it made.** A clone or worktree beside the project, or in a temporary folder, may bring workflows, hooks and editor settings; you are told once for the tree. In a package manager’s cache nothing is told but a hook. If you later open that tree, what it holds can run. On Linux this has not been shown in a virtual machine.

**A script may write start-up code in a temporary environment it made.** Package builds need this. An environment left at a name you would reuse, such as `/tmp/venv`, runs that code for you, and scripts in the same install share this allowance. It has not been shown in a virtual machine.

**An agent’s own install is told only when its own program writes it.** An agent’s own program may change its settings in any project, and you are told, not asked. Later writes in the same place go to the log without a notification. A plugin that git or another helper writes outside the project is refused.

**Two macOS services write for whoever asks them.** A program that asks the preferences service directly can change a setting that runs code later, such as Terminal’s, and one that asks the directory service directly can change an account. The usual commands for both are judged. Your own `defaults write` of a launch job is refused as well.

**Mounts are judged where the session asks for them.** On macOS a mount through a symbolic link, `open smb://`, automount or a direct request to the disk service is not covered, though the `open` is told (R-018). On Linux a mount over a startup place is not seen, though a session is refused the programs that make one.

**The bulk-change limit can miss a session.** A session running before Guard started is not counted, and one that stays below both rates is never stopped. An agent started in a home folder is only told, and not at all for downloads or for repositories already there. An agent may change all of its own repository. A session can also cause a folder not to be counted for later sessions. On macOS some ordinary work counts double, and a clone with many hard links or a large folder renamed to a build name can trip the limit.

**Encryption is told by the names it leaves.** Ransomware often renames each file it has encrypted to add one ending, such as `report.docx` to `report.docx.locked`. Guard tells you once in a session when 20 different files have been renamed to add the same one within an hour. It counts files from before the session in its project, in a home folder and, on macOS, on other volumes. A session Guard did not see start is not counted, as one already running when Guard starts. This stops nothing by itself; outside the project the bulk-change limit still applies.

**That telling misses more than it sees.** Files encrypted in place are not told of this way, nor are files encrypted into new ones and the old ones deleted. Outside the project those deletions count towards the bulk-change limit, though on Linux not for an agent started in a home folder; inside it nothing counts them. An ending put in place of the old one is not told, since moving a project from `.js` to `.ts` looks the same, nor is one that differs from file to file, is only a number, is longer than 16 characters or has more than letters and digits in it. Guard also leaves out files the session made or wrote anew, files that had no ending, the endings ordinary work adds, such as `.bak`, `.orig` and `.txt`, tool folders such as `node_modules` and `.git`, every folder named `build`, `dist`, `out` or `target`, and, outside the project, `~/Library` and the hidden folders at the top of a home. A rename that changes the rest of the name or the folder is not counted, nor is a second name made for a file whose first is then removed. Once told, a session is not told again, so an early false alarm can hide a later real one, and on macOS a telling can be lost when Guard answers late. On Linux it needs Guard to watch whole file systems, which is the default, and on a busy machine it may come later than the 20th file or not at all.

**An `rm` of a home folder is refused by its targets, before it starts (R-014).** The count stops a delete only after 50 files. So a session’s `rm` or `grm`, by its file’s name or the name it is called by, or as a command of BusyBox, Toybox or coreutils, is also judged by its arguments, which the shell has expanded by then. It is refused whole when a target is a home folder, a folder above one, or a folder kept directly in a home: `Desktop`, `Documents`, `Downloads`, `Movies`, `Music`, `Pictures`, `Public`, `Templates`, `Videos`, `.ssh`, `.config` and, on macOS, `Library`. A home the session made itself may go, and a CI step’s `~/.ssh`. On macOS the homes are the folders in `/Users` and root’s; on Linux those in `/home`, root’s, each person’s account in `/etc/passwd` as Guard starts, and any given with `--home`. macOS refuses the exec. Linux tells Guard of an exec without asking, so there Guard refuses the shared libraries that `rm` cannot start without, and the error names one. So on Linux it is not refused where `rm` opens none, with `--marks inodes`, where the libraries are on a file system mounted after Guard started, or where the kernel dropped the news of its start in a flood; and a library refused that only `LD_PRELOAD` names does not stop it. [What Guard does not protect against](guide/limits.md) says what else can delete a home, what a late answer lets through, and what is refused wrongly.

**On Linux, R-014 counts what the kernel sees, and more than macOS does.** What this costs you: an exchange counts at both ends, and twice where the bpf LSM runs; a hard link of your file outside the project counts as a change, so a local clone or a link-based copy of another of your repositories can pass the limit; a change below a build folder not judged yet counts until the judgement lands; on a file system other than ext4 a build folder a program asks about is judged to have no marker; a project marker past a folder’s first 4,096 entries is not seen, and a judge kept busy leaves a build folder counted until it is judged; past 4,095 sessions running at once the rest share one count and one cool-down; a session whose root’s folder cannot be read counts every change; an open whose access cannot be told counts as a write; a folder moved into a session’s project while it runs counts against that session; a moved folder’s mark stays while the folder is there, on a file system other than ext4 until the machine restarts, and once the moved map is full a session’s rename of a folder is refused; and on a file system with no birth read a session’s own new files count. What it misses is a file with a second name in an uncounted place, a folder moved out whole, which is one change, a project marker the session adds beside a build folder, and opens answered late.

**Records of what happened are only partly kept.** A shell can be told not to write its history, and an event answered late is let through. On Linux a removal is told after it, never undone, and a change of a log’s size, times or mode needs `--trace-programs`, which is off. Package managers’ logs are not covered. The hosts `ssh` knows are told of and not kept, once for each file in a session: a write that only adds or changes a line is not told, nor a new list the system’s own `ssh` puts in place as it learns a server’s other keys, or the old copy it removes first (on Linux, whatever a process that has become `ssh` did just before), nor on macOS what Apple’s own `ssh-keygen -R` does, whoever runs it, nor a list kept under another name. Another `ssh`, such as Homebrew’s, is told of.

**Disguises are told by a few signs.** A name made outside the session, a packer Guard does not know, and disguise inside code are not told. On macOS a renamed copy of about forty system programs is known by Apple’s signature or, signed again, by the identifier its linker gave it, which a session can change. A program signed ad hoc under another maker’s identifier is not told, since builds and package managers sign that way. Nor is one signed under Apple’s identifier with a certificate that names no team, as a copy of Apple’s own can look, nor one changed after it was signed. Apple’s `container` is let be where it installs; another tool of Apple’s given outside its store under a team Guard does not know, or that you build yourself, can be told as a false claim. On Linux files made in a temporary folder held in memory are not seen being made.

**Volumes are classed by how they are mounted.** On macOS neither a real removable disk nor a real synced folder has been tried. A temporary or build folder on an external disk makes ordinary builds noisy. On Linux the rule only tells and covers no synced folders. A USB disk is known there by its bus, but an SD card in a built-in reader and an encrypted disk are not, and no real USB disk has been tried. An NFS share is watched; an SMB share has not been tried, and one mounted through FUSE, as sshfs does, may not be watched, which `guard coverage` says. On an NFS share the kernel opens each file used once more for Guard, and before Linux 6.13 a file that only its owner may read is not told of where the server gives the administrator no rights, as most do. At most 16 such shares are watched at once. A second share mounted in one session in the place of another may go untold, and two SMB shares on one Windows volume may count as one. A stick formatted as NTFS through FUSE, or as Btrfs, is not known. On a machine that runs from a USB disk its other partitions count as removable. A first install leaves out the file system your home folder is on. On macOS a check on a network or stalled volume is not made or not waited for, and the strict answer is given.

### Network

**By default nothing is refused.** macOS only tells: a filter that could refuse a connection exists, but the installer does not install it. On Linux `--network on` refuses a script’s connections beyond its registry, and `--network-agents refused` those of an agent beyond its lists.

**Guard does not read what a connection carries.** Data sent through a permitted site, or to an agent’s own provider in the shape of ordinary prompts, is not told. Tunnels and disguised or encrypted channels look like any other connection.

**A connection to a package host can go untold.** Each such host, GitHub included, is told once a week for each account, and so is a port of this machine that an agent reaches on Linux. Another site at the same address shares that silence.

**Amounts are told late and only past a limit.** The limits are 2 MB for a script, and for an agent 10 MB to an unlisted place, 100 MB to a private network or registry and 1 GB by its own program. On Linux only TCP is counted, and only when the connection ends. On macOS the amounts have not been shown in a virtual machine.

**Some traffic is not judged on Linux.** That includes sockets inherited from outside the session, extra paths of multi-path connections, the kernel’s own traffic, names an agent asks of the system’s resolver directly, and the first moments of a session. Commands run directly by a CI step are outside the BPF programs’ view, so nothing those programs refuse, renames and signing in with your SSH keys among it, is refused to them.

**A session’s first sign-in to each host is told, not stopped,** and only when it goes through Guard’s SSH agent. The told name is what the session typed, not proof of where it went, and a burst of new hosts is summarised. A host your account has used before is told once in each session, up to eight an hour for a session and sixteen for an account, and past that nothing is said. The public code forges are left out once used, by the name `ssh` was given, so a session that gives a known host such a name is not told of. A git server of your own is told once in each session.

### Privilege

**On Linux, sessions are kept from root by their runs and polkit’s rule alone.** Guard refuses the programs that give root, and its polkit rule refuses every request a session makes of the system’s services. This also refuses ordinary uses, such as `mount`, `passwd`, `sshfs` and AppImages. Where polkit is not installed there is no such rule, and while Guard is stopped the rule leaves requests to polkit’s other rules.

**Docker and its like give root.** On Linux a session’s connection to a socket as good as root is told and goes ahead, so an agent that may use Docker can become root through it. `--root-sockets scripts` or `all` refuses it. Some rootless engines’ sockets are refused only to exposed and content sessions and are otherwise not even told.

**On Linux, a session started as root is not contained.** `sudo npm install -g` makes a script session that is root from its first instruction. It is refused credentials and writes to Guard’s files, but it can stop Guard. Run package managers as yourself.

**On macOS, a session already root is not contained by R-042.** Every other rule still holds for it, Guard’s own protection included. Nor does R-042 stop a program that asks the system for root by another route, a grant you approve in a system prompt, or the making of a set-ID file.

**On Linux, an answer R-027 makes late refuses whoever asks,** so your own `sudo` can fail while Guard is behind. On macOS the same can happen to a `sudo` from a shell Guard has not placed yet. Run it again.

**A shared terminal can be typed into.** Where a Linux kernel still allows a program to put input into its terminal, a session can leave a command there for your shell to run. Ubuntu 24.04’s kernel 7.0 does not allow it; its other kernels have not been checked.

**Password prompts are recognised by their words.** On macOS `osascript` is refused in a session when its text names a hidden answer or administrator privileges. The match is on words, so it can be avoided, and a harmless script that mentions them is refused. A prompt drawn by a session’s own program is not seen.

**The Mac’s settings are judged by program and place.** A program that calls the system’s frameworks itself is not covered. A write to a disk’s device is refused whatever the program (R-102), but a program that asks the system’s disk service to erase a disk opens no device itself. The refusal covers a disk image you or a session have attached as well, but for Apple’s own disk programs where they are not root, which macOS then lets write attached images and no real disk. So another program cannot repair or format one; `hdiutil` and `diskutil image` can still make, convert and resize images, though a session running as root can only make them, with `hdiutil`. No exception or pause lifts it. Several of the programs in R-037, and the deletion of a settings file or a log, have been tested only outside a virtual machine.

**On macOS, a signal that ends or pauses a program outside the session is told, not refused.** Developers ask agents to stop programs, such as a server left on a port, so Guard tells you of it (R-033) once the signal is sent: once in a session for each program, or for an application with its helpers, and for at most 50. Two servers run by the same `node` are one program. The signals are TERM, KILL, INT, ABRT and STOP. HUP and QUIT are left out, since servers read their settings again on one and Java prints its threads on the other, though either can end a program.

Guard tells you only where it can show that the program is outside the session. It says nothing of one it has no record of, of one left running with its parent gone when Guard started, or, once it has lost any message from macOS and until it starts again, of any program in no session. Two programs a session started can still be told as outside it: one that `open` or another helper of the system’s started for it, and one left running before Guard started that leads a process group of its own.

Some ways to stop a program are not told. A session can put its own process in the program’s process group first. It can send a great many signals at once, since past 256 waiting Guard lets the rest go, so that the queue is not filled for its other work; macOS may also drop messages in such a flood, as in any other. `launchctl stop` and `launchctl kill` are neither told nor refused, even for an SSH agent, since `launchd` sends the signal, except for Guard’s own jobs, which are refused (R-008), and a well-known security program’s, which are told (R-103); the verbs that remove or disable a job are told by their names (R-103). Nor is an Apple Event told that another program than `osascript` sends, nor a service stopped by a command of its own. A server left running by an earlier session is told, since it is not this session’s. Setting `--other-process off` turns the notice off too. Linux neither tells nor refuses such a signal, but for one that writes a process’s memory to disk with `--signals`, and one to Guard’s programs with `--guard-signals`, both off. It does tell `pkill` or `killall` of a well-known security program, by its name (R-103).

**The removal of a download’s mark is told, not refused.** macOS marks a file that a browser or a mail program downloads (`com.apple.quarantine`), and Gatekeeper checks a marked program before it first runs. Installers and package managers take the mark off what they install, so Guard tells you of it (R-037) and does not stop it: once in a session for each folder, or for an application as a whole, and for at most 50 places. A folder counts with all below it, from the fourth name of its path on, so `~/Downloads/sdk` is one place however much it holds, and so is all of `~/Library/Caches`. A later removal in a place already told is neither told nor recorded. A removal inside the session’s project is not told; `Downloads`, `Desktop` and the like are no project here, even for a session started in one. Nor is a mark that is changed and not removed, a file fetched without one, as `curl` fetches it, or a marked file replaced by a copy that has none.

### Guard itself

**A late answer judges less.** What is let through late is in the table above. A session that can keep Guard busy chooses when that happens.

**A restart leaves a moment unchecked.** Beyond the times given above, macOS rebuilds the tree from processes as they are at that moment. A job that has detached from its agent, or a process not read within the time allowed, is outside every session from then on. A session that never ends its work can so outlive its own record.

**On Linux, R-008 refuses only writes made by an open** unless `--guard-files` or `--guard-signals` is given. A link, a removal, a rename or a signal by a session that is root is otherwise not refused. Even with both, a hard link, a mount over Guard’s folders and the unloading of its programs are not judged.

**Self-protection has gaps on macOS.** A program that speaks to `launchd` directly could ask it to stop a job of Guard’s. Only four programs are known as restarting the Mac. A process too new to be placed in its session can be judged as outside it.

**Some system daemons go unjudged.** macOS keeps a set of its own daemons from Endpoint Security’s clients to avoid deadlocks, and Guard leaves that set in place for the ones it knows. A session is refused running one of them itself.

**Inspecting Guard can restart it.** Your own `sample` or `heap` of the macOS daemon suspends it, and macOS may then end it. Nothing is refused until it is back. A session is refused this.

**Another program can draw a dialog that looks like Guard’s prompt.** Nothing prevents it. The four-word phrase, which only you can read, tells the real one apart if you look for it.

**The control service identifies a caller by process ID, which can be reused.** On macOS, in a rare race, a session could be answered as your account and see its other blocks, the paths of recently touched decoys and which settings only tell. It can change nothing.

**Reports can be delayed or crowded out.** The report socket keeps the newest 1,000 blocks of all accounts together. A session that fills your account’s queue can keep `guard` from an answer. On Linux a process of your account can end the notifier; the system starts it again, and each block stays in `guard log`. Members of Ubuntu’s `adm` group can read Guard’s own lines in the journal, which name no file a session opened.

**A session can learn its limits.** The agent’s explanation leaves out the bulk limit and the tripwire’s count, but both can be read by a session that looks. A session can also keep a later hook from mentioning a background refusal; the refusal still holds and is recorded.

**The probing tripwire counts what is recorded.** Refusals made late are not counted, and a search kept below both thresholds never trips it. Honest work can trip it. A pause works by signals, so a process may run for up to a second in rare cases, and a pause does not survive a reboot.

**The analyser reads the log after the fact.** It finds a pattern that has already happened. Most detectors need a fuller log than the default to see anything. How often it is wrong in real use has not been measured.

**What a command does to a file or a service is told by its form.** R-103 tells each kind once in a session, and never refuses. Where ordinary work has done one first, a later one of the same kind is not told:

- a `chmod`, `install` or `setcap` that gives a file a set-user-ID bit or a capability, one that gives it a set-group-ID bit, and a mode that lets every account write to it. `chmod +x`, `755` and `644` are not told, since a build runs them all day, nor the set-group-ID bit given to folders alone, up to 16 in one command, nor a mode with the sticky bit, as `/tmp` has, whether on a folder or a file;
- a change of a file’s access list, of the mark that locks it (`chflags uchg`, `chattr +i`), or, by a session that is root, of its owner, each a kind of its own;
- a `touch`, `SetFile` or `debugfs` that gives a file a time other than now. A plain `touch` is not told;
- the machine’s clock set by `date`, `timedatectl` or `systemsetup`;
- on macOS, a file marked so that the Finder does not show it, a volume mounted under a dot name or straight in a dot folder, a library or the system’s own folders, and an encrypted disk image made by `hdiutil`. `-nobrowse` alone is not told, since Homebrew mounts an application’s image that way;
- a directory’s own tool, such as `net`, `kadmin` or `ldapmodify`, asked to make or change an account;
- on Linux, what keeps the machine from sleeping or its screen from locking;
- on Linux, a loader variable such as `LD_PRELOAD`, or the `PATH`, given by `systemctl` or `dbus-update-activation-environment` to the programs that start later outside the session;
- a well-known security program stopped through `systemctl`, `service`, `launchctl`, `pkill` or `killall`. Falco, LuLu, OverSight, Santa and Aegis, whose names are everyday words, count only where the name stands alone.

Ordinary work meets some of these: a container’s set-up that runs `chmod 777` or `chown` as root, a package build that sets every file’s time with `touch -d`, a test of a cache’s age, and a developer’s own LDAP or Kerberos server.

**Two of these read a file’s mode as the command starts.** They are `chmod --reference`, for the mode it copies, and `chmod g+s`, to see whether it is given folders alone. A reference file that is itself a link is not read, nor on Linux one reached through a linked folder. On Linux the read has no time limit, so a name on a network share that does not answer can hold the daemon until it does, and a command inside a container is judged by the host’s file of the same path.

**Program names are weak evidence.** R-103 knows a program by its file name, and on macOS by its signature too, so a renamed copy on Linux is missed, and so is the same act done inside another program. The commands that change Linux’s firewall, its audit rules, SELinux’s mode and kernel settings, and those that delete a file system’s snapshots, are known this way alone. Deleting the files a backup program keeps is not told. An application built on Electron or Chromium is told when a flag names a program for it to start, but not when it is run as Node.js or with its debugger open, which developers do. Setting up a container’s network or a virtual machine as root uses them too, and is told once for each kind in a session. A raw device that something else opened and handed to the session is not judged either.

**What has been shown is limited.** Tests in virtual machines ran on macOS 26 and 27 with System Integrity Protection off, and on Ubuntu 24.04 with kernel 7.0 on arm64. On x86_64 all but eight of the release check’s checks have run, on GitHub’s hosted machine, and on kernel 6.8 only part of them. The cost of the BPF programs to other work, and how often Guard stops legitimate work, have not been measured. Nobody outside the project has audited it.

### Installation

**Guard runs on macOS only with System Integrity Protection off,** because it does not have Apple’s Endpoint Security entitlement, which has not been requested. That means a test virtual machine. Do not switch System Integrity Protection off on a Mac you use.

**The installer checks a payload’s integrity, and its origin only when told.** Whoever can write the payload can write matching checksums. Give `--expect-sums` the hash from a build you trust, or on macOS use a signed release. A Developer ID check does not exist yet.

**What a session could write, root should not run.** Guard cannot vouch for a source tree an agent has worked in. Build the installer from a clean clone that no session can write.

**The installer changes the machine.** On macOS it replaces the login’s SSH agent job, and open terminals keep the old one until you log in again. On Linux it does the same for the account it is set up for, replaces git’s plain password store with Guard’s helper, and may set Node.js options for you. Uninstalling puts back each setting that nobody has changed since, and names what it leaves.

## Reporting a vulnerability

`SECURITY.md` says how to report one in private. Please do not describe a suspected vulnerability in a public issue.
