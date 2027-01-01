# es-client: `guardd`

`guardd` is Guard’s daemon: an Endpoint Security client that refuses any read of the developer’s credential files by an AI coding agent’s session, or by a package script, while the developer and each credential’s own tool keep working. It also refuses those sessions any attempt to stop, unload or change Guard itself, a script’s start of a coding agent, changes to files that run code later, changes to the developer’s files in bulk, a connection to a terminal multiplexer’s server they did not start, and a `launchctl` run that loads or starts a job, and it tells the developer when one asks another application to act.

It runs as root under launchd, installed by `packaging/guard-setup.sh` as the job `local.guard.guardd.a`, in slot `a` (`--config PATH --slot a|b`), and reads its whole configuration from one root-owned file. Started by anyone but root, it prints one line and exits. The `guard` command, its notifier, the agent hooks and the menu bar app talk to it over the control socket and the control service, which only ever report.

This crate is the only one that touches Endpoint Security. Everything else it uses (`lineage`, `policy`, `dlog`, `control`, `model`) is plain Rust and tests on any host.

## Requirements

`guardd` needs:

- macOS 11 or later, for the parent and responsible audit tokens lineage depends on. Self-protection needs macOS 13 or later, for inverted target-path muting;
- root;
- the Endpoint Security entitlement, `com.apple.developer.endpoint-security.client` (`guardd.entitlements`);
- Full Disk Access, granted in System Settings, Privacy & Security.

Guard does not have the entitlement: it has not been requested. An ad hoc signature carrying it is accepted only on a machine with System Integrity Protection disabled, so `guardd` runs only in test VMs. Being granted it is not enough on its own: a provisioning profile must authorise it, which goes in the bundle `packaging/make-payload.sh` puts `guardd` in (`guardd-Info.plist`). It holds none yet. Never disable System Integrity Protection on a Mac in daily use.

No host test creates an Endpoint Security client, so `cargo test -p es-client` is safe anywhere. Never run `guardd` itself on a development Mac.

## Agent sessions

A session starts when a process outside any session execs an image that matches a root rule. Everything that process forks or execs inherits the session, whatever user it runs as. A script started inside an agent’s session, such as an install script from the agent’s own `npm install`, gets a script session of its own that remembers the agent’s, so it never borrows the agent’s exceptions or pause.

| Root rule | Matches |
|---|---|
| `KIND:team:TEAMID:ID` | The signing identifier and the team ID together. The form to use: anyone can sign a binary ad hoc with any identifier, but not with another’s team. |
| `KIND:signing:ID` | The signing identifier alone. |
| `KIND:file:NAME`, `KIND:path:/abs` | The executable’s file name or full path. |
| `KIND:script:/PATTERN` | A coding agent that is a script, whose interpreter names no agent: the script the exec runs, as Endpoint Security names one run through its first line, or an interpreter’s first argument that is not an option, ends as the pattern does, folder by folder, `*` standing for any one name. The installer names Gemini CLI, Copilot CLI, Cursor’s agent and Homebrew’s Aider so, whatever their folder and version. |
| `install_script:npm` | Every script a package manager runs while installing packages, by the install-time `npm_lifecycle_event` in its environment, which npm, pnpm, Yarn and Bun all set. The project’s own `npm run` scripts do not match. |
| `build_script:cargo` | Every Cargo build script, by the name Cargo gives it (`build-script-*`). |
| `build_script:python` | Every package build pip runs, by the variables pip sets for it. |
| `build_script:ruby` | Every native build of a gem that `gem` or Bundler runs: Ruby running its `extconf.rb` or Rakefile, `make` or CMake, in the installed gem’s own folder. |
| `self_test:path:/abs` | The self-test’s probe, which meets the boundary as an agent would. |

`KIND` is `claude_code`, `codex`, `gemini_cli`, `copilot_cli`, `opencode`, `cursor_agent`, `aider`, `kiro_cli`, `cline`, `openclaw` or `install_script`. The installer names Claude Code, Codex, OpenCode and Copilot CLI’s native program by team (`claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code`, `codex:team:2DC432GLL2:codex`, `opencode:team:5NZ4Q7NXJ4:opencode`, `copilot_cli:team:VEKTX9H2N7:copilot`), Gemini CLI, Copilot CLI’s loader, Cursor’s agent, Aider, Cline’s launcher and OpenClaw by their scripts, Kiro CLI by its programs’ names, Cline’s native program by its npm package, install scripts, Cargo build scripts, Python package builds and the self-test’s probe. A script agent’s pattern is matched without reading the disk at exec, so one started as `node` with the path of npm’s link to it, rather than through the link itself, is not recognised; at start, the processes already running are matched with their links resolved.

## The two clients

**The main client** subscribes to AUTH_EXEC and NOTIFY_EXEC, NOTIFY_FORK and NOTIFY_EXIT for lineage, and, with the credential boundary on, to AUTH_OPEN, AUTH_LINK, AUTH_RENAME, AUTH_CLONE, AUTH_EXCHANGEDATA, NOTIFY_CLONE, AUTH_UIPC_CONNECT, NOTIFY_UIPC_BIND, AUTH_CREATE, AUTH_TRUNCATE, AUTH_COPYFILE and AUTH_UNLINK. AUTH_EXEC works out the new image’s session, and NOTIFY_EXEC commits it once the exec has happened, so a refused exec leaves its process, and the children it forks later, in their session. An exec outside any session is allowed at once; inside one it is refused when a script starts a coding agent (R-012), when it runs `launchctl` to stop or change Guard, or `shutdown`, `reboot` or `halt` (R-008), or when `launchctl` would load or start a job (R-017), and told when `osascript` runs or `open` asks a terminal application to run something (R-018). Those programs are known by their Apple signing identifiers as well as their paths, so a copy elsewhere is judged too. macOS ends a process whose exec is refused. Every refused or told exec is a block, so the developer and the agent are told. With `"exec_events": "notify"` it takes NOTIFY_EXEC alone, and then refuses no exec; it warns at start that R-008’s refusal of `launchctl` and `shutdown`, R-012, R-017 and R-018 are then off.

Each client’s handler only takes a message: it retains it, arms the watchdog for an AUTH message, and queues it for the client’s worker, so it never waits on a decision (`worker.rs`); for a fork or an exec the queue took it also writes the process’s edge into a table of atomics (`edges.rs`), which the late judgement of R-033 and self-protection’s worker read for a caller lineage has not yet recorded. One worker per client decides every message, AUTH and NOTIFY alike, in the order it came, so lineage sees events in Endpoint Security’s order. The worker looks up, decides and replies, and only then logs, prints and feeds the control socket. A create, truncate, copy or unlink by a process outside any session is answered at once, with nothing looked up but its session. No answer is ever cached. `guardd` mutes its own process, so its own file access raises no events. Before it subscribes, each client reads Endpoint Security’s default mute set, the program paths every new client starts with muted, and unmutes every entry, for exactly the events it was muted for, but those of the system daemons Guard knows in a place System Integrity Protection keeps; the set held commands a session can run, `sample` and `spindump` among them, which write their report wherever their caller says (`mutes.rs`). The start writes a line for each client naming every entry, its kind, its events and what became of it, and another saying anything still muted that should not be; a set not undone shows in `guard status` as self-protection off, with why. Self-protection also unmutes the preferences daemon, which writes a plist wherever whoever asks it says, selects the launchd job folders, the account records and launchd's record of switched-off jobs beside Guard's own paths, and refuses the daemon's change to any of them whoever asked, and a session's own change to launchd's record (`deputy.rs`). It mutes, on both clients, a process outside every session it lets take `guardd`'s task port, so `sample` cannot leave `guardd` waiting on it. A session's run of `defaults` is judged at its exec too (`prefs.rs`), its account tools' changes to an account or a group are refused under R-021 (`accounts.rs`), and its run of a kept daemon's program, and its `sysdiagnose` of Guard, under R-008. The exec that starts a session also gives the session its project: the folder its root process started in, unless that is a home folder or above.

Files are matched by path, folding case and resolving `.` and `..`, and also by inode: at start `guardd` scans each home’s credential folders and the agent socket folders, and it notes the inode of every protected file it meets after that. A link, a rename, a clone or an exchange of a protected file is therefore still recognised under its new name. Folder scans on the worker stop after 5,000 entries or one second, and never later than half a second before the message’s deadline; a scan cut short is reported on standard error.

**The self-protection client** enforces rule R-008 on files and processes. Its target-path muting is inverted on Guard’s own paths, so the kernel sends it only events aimed at Guard: signals, suspends and task-port requests to Guard’s programs, and writes, deletes, creates, renames, links, clones, copies over and changes of mode, owner, flags, extended attributes or ACL of Guard’s files. It shares the main client’s lineage, decision log and blocks. If it cannot start, the main client enforces regardless, and `guard status` says why.

## Rules

R-001 to R-011 and R-015 refuse a process in an agent session, or in a script’s session, from opening the files they protect, from linking, renaming, cloning or exchanging them, from deleting or truncating them, and from making a hard or symbolic link, or renaming or cloning one into place, in a folder that holds one of them; R-007 and R-016 refuse a connect. Outside any session nothing is refused, and every access to a protected file is still logged with its rule. A consumer named in the configuration may read its own credential from an agent session, matched by code identity, never by path, and only while its signature is valid; it may not open it for writing there. Each agent’s login is read only by that agent: Codex, Claude Code, Copilot CLI’s native program and OpenCode by the team and signing identifier their root rules name; Gemini CLI and Aider, which are scripts, by the agent’s own process, the image that started the session and the images it starts directly that still run its script, never anything that has passed through a shell or another tool (`lineage::Tracker::is_own`). An agent may also renew its own login, and remove it, as a logout does.

[The security model](../../docs/security-model.md) lists every rule, what it protects, what may still read it and its default on each system.

Tier 1 is R-001, R-003 to R-005, R-009 to R-011, R-015 and R-100: the developer may grant a scoped, time-limited exception or pause protection, through the root-only guards file that `guard allow` and `guard pause` write. Either covers reading only: a write-open of a protected file from a session stays refused. Neither ever applies to a script’s session. The protected list is `policy::protected`, `policy::agent_socket`, `policy::tamper`, `policy::persist`, `policy::bulk` and `policy::outside`.

## Configuration

`guardd --config PATH` reads everything from one JSON file, which it uses only while the file and every folder above it are owned by root and writable by no one else, and the file is a regular file, not a link. Otherwise, or if any key is unknown or wrong, it says why and exits with 2. The installer writes `/Library/Application Support/Guard/guardd.json`:

```json
{
  "version": 1,
  "mode": "enforce",
  "log": "/Library/Logs/Guard/decisions.jsonl",
  "log_max_bytes": 52428800,
  "log_keep": 5,
  "log_level": "decisions",
  "history": "/Library/Logs/Guard/blocks.jsonl",
  "forward_blocks": false,
  "guards": "/Library/Application Support/Guard/guards.json",
  "control_socket": "/var/run/guard/guardd.sock",
  "control_service": "local.guard.control",
  "quiet": true,
  "roots": ["claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code", "codex:team:2DC432GLL2:codex", "install_script:npm"],
  "consumers": ["ssh:platform:com.apple.ssh", "git:platform:com.apple.git"]
}
```

| Key | Meaning |
|---|---|
| `version` | 1. |
| `mode` | `enforce` refuses; `observe` allows everything and logs what would have been refused. |
| `log` | The decision log, an absolute path. |
| `log_max_bytes`, `log_keep` | The decision log rotates at this size, 50 MiB by default and at least 64 KiB, keeping this many earlier files, 5 by default. |
| `log_level` | `decisions` (the default) keeps every record with a rule, every refusal and every open a guard let through; `sessions` adds the programs agent sessions start; `all` keeps every event. |
| `history` | The block history, an absolute path other than `log`. |
| `forward_blocks` | `true` also writes each block and told change, as one escaped JSON line, to the unified log under subsystem `local.guard` and category `blocks`; `false` by default. Needs `history`, whose writer hands each line to a thread of its own that writes it, with a rate limit, and a start line each run. A collector must match the sender’s path as well as the subsystem, which any process can log under. Every administrator account can read the lines (`docs/privacy.md`, `docs/decision-log.md`). |
| `guards` | The guards file, re-read when it or a folder above it changes, and used only while root alone can have written it. Missing or refused, no guard applies. |
| `control_socket` | Serve the control socket here. |
| `control_service` | Serve the control service as this launchd Mach service, which the daemon’s plist must name under `MachServices`. |
| `quiet` | Print no line per event on standard output. |
| `roots` | Root rules, as above. At least one. |
| `consumers` | `NAME:platform:ID`, `NAME:team:TEAMID:ID` or `NAME:cdhash:HEX`. `NAME` is the credential the consumer may read: `ssh`, `git`, `gh`, `aws`, `npm`, `netrc`, `registry`, `kubectl`, `docker` or `terraform`. |
| `exec_events` | `auth` (the default) or `notify`, as above. |
| `credential_boundary` | True by default. False leaves only lineage and self-protection. |
| `self_protection` | True by default. |
| `run` | The run’s identifier in every record; by default the start time in UTC. |

The same can be given as flags for a test run, except `quiet`, rotation, the log level, history, forwarding to the unified log and the control channels, which only a configuration file sets: `guardd --help` lists them. A run by flags logs every event. Three flags exist only for tests and print a warning when used: `--e9-slow-open PREFIX:MICROS` holds opens under PREFIX before their decision, `--e9-no-fail-closed` switches the fail-closed path off, and `--test-keep-default-mutes` leaves Endpoint Security’s default mute set as a new client has it, so `scripts/vm/mutes-check.sh` can show the difference and time it. A fourth, `--test-control-socket`, makes a run by flags serve the control socket at its installed path, so a check can ask a run by hand what it asks the installed daemon while that one is stopped (`scripts/vm/phrase-check.sh`). A configuration file with `keep_default_mutes` is refused.

## The control socket and the control service

The control socket answers one JSON request per line (`control::protocol`): `status`, what `guardd` enforces and which guards are in force; `blocks`, recent blocks; `begin` and `why`, which tell an agent’s hooks the refusals during each tool call; and `watch`, every new block as it happens, for the notifier. A block is an agent session’s refused or guarded access to a protected file, or a refused attempt on Guard itself.

Nothing sent on it changes what is enforced. Who a caller is comes from the peer’s audit token, read from the connection, and decides what it sees: a process inside an agent session sees only its own session’s blocks; any other process the blocks of processes its user logged in to start or runs as; root every block. The socket is a bulkhead: at most 32 clients at once, each with 3 seconds to send its request of at most 4096 bytes and 2 seconds for each write, and at most 8 watchers, 2 per user and 2 more for that user’s agent sessions. Its folder is made by `guardd`, root’s and readable by all; an existing folder is used only if it is root’s and no one else can write it. Shutdown never waits on a client.

The control service answers the same requests over XPC, but for those only the socket answers, under the same bounds. The one list of those is `control::protocol::socket_only`, which `guardd` refuses by and `guard` asks by: `watch`, `begin`, `why`, `exposure`, `analyser`, `phrase` and `noticed`. XPC gives the peer’s pid and user but not its audit token, so `guardd` reads the token from the pid and keeps it only if its user is the peer’s. A pid can be reused, which is why the service only reports, and leaves to the socket the requests that mark a session’s record and those whose answer no session may have. `guard` asks the service first and falls back to the socket, but asks the socket at once for what only it answers.

## The decision log and the block history

The decision log holds one JSON line per decision (`model::Record`), written on a thread of its own: the worker never waits on it. A record the full queue cannot take is dropped and counted. A write error never stops the writer: it is reported on standard error, at most once a minute, and again with how many records it cost once one is written, and the file is reopened for the next record; a torn last line, as after a crash, is ended before the next record. Records are numbered before they are queued, so `corpus check-log` finds the gap any lost record leaves. In a 24-hour soak, 99.4% of a full log’s bytes were ordinary allowed events with no rule, which is why the daemon keeps only decisions by default.

The block history keeps each block as a JSON line, rotating at 2 MiB and keeping one earlier file. At start `guardd` reads it back, only if root alone can have written it, skipping lines that do not read and reading at most the newest part of an oversized file; it keeps the newest thousand blocks, numbers new ones after them, and tells no agent’s hook of them again. A history it cannot read is neither read nor written that run. Enforcement never depends on either file.

At stop `guardd` prints what each lost: the decision log’s records written, dropped and lost to write errors; the history’s; blocks a full watcher queue missed; failed replies; and its AUTH timing.

## The fail-closed path

`guardd` measures every AUTH message’s queueing delay, until the worker takes it, and the slack left before its deadline. A message that queued for a second or more, or has under a quarter of its deadline window left, is late. A late open, link, rename, clone, exchange, connect, create, truncate or copy is answered at once from its paths and inodes alone, with no lineage lookup: refused whenever the normal path could refuse it, whoever asks, the developer included, and allowed otherwise. A late unlink is refused only for a protected credential, and nothing late is counted towards R-014, which needs the session; a late connect to a terminal multiplexer is refused. A late exec still takes the normal path, unless the watchdog answers it. The first late answer is reported on standard error and the totals at stop; late answers are not in the decision log.

Measured floods showed deadline windows of 3.5 to 15.5 seconds and a worst queueing delay of 0.49 seconds. A decision slower than its deadline would get the client ended, after which nothing is refused, so no handler waits on one, and a watchdog answers in the worker’s place (`watchdog.rs`). It holds every outstanding AUTH message, in one lane per client ordered by due time, each lane on a thread of its own. The handler arms it with each AUTH message, retained, and a ticket; if no one has answered by half the time left before the message’s deadline when the handler took it, at least 1.75 seconds for the shortest windows measured, the watchdog answers it from the fail-closed path. Once the worker has been on one message for 1.5 seconds, every message waiting in that lane, and each new one, is answered at once the same way, the one the worker is on included, until the worker moves on. An exec the watchdog answers is refused if it runs `launchctl` or a shutdown program, or a program an agent root names, whoever runs it, or if it is a form of `crontab`, `sudo`, `security`, `defaults`, `dscl`, `osascript` or a mount that could be refused in a session, and allowed otherwise; self-protection’s messages are refused whenever a session’s would be. Whichever claims the ticket first answers, so a message is never answered twice; a message the watchdog answered still has what it changes applied by the worker, lineage among it, but sends nothing more and writes no record. A worker on one message for 30 seconds makes `guardd` exit with status 1, so launchd starts it again and the seed rebuilds the sessions. At most 50,000 messages wait for a worker; past that, the handler answers an AUTH message itself from the fail-closed path and counts a NOTIFY message as missed. The watchdog’s answers, and the messages the full queue turned away, are counted and reported at stop.

In the macOS 26 VM, with a decoy’s opens held for 10 seconds by `--e9-slow-open`, the agent’s read was refused in 2 seconds, 50 programs and 50 opens from the developer’s shell finished at once, and the same `guardd` ran throughout and went on refusing, and the same check passes on macOS 27. The 30-second exit and the queue’s bound cannot be reached with that flag, and are shown in the host tests only. While a decision is held, the developer’s own reads of protected files are refused too.

If a client is lost anyway, `guardd` does not run on unprotected. macOS ends the process of a client that misses a deadline, which takes `guardd` with it, and launchd starts it again within about a second. A client lost while the process lives shows as a reply Endpoint Security could not take, or as a client that no longer answers for its subscriptions, checked every two seconds; `guardd` then says why on standard error and stops with an error, and launchd starts it again.

## Building and signing

```sh
cargo build --release -p es-client
codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd
```

The binary is `target/release/guardd`. The ad hoc signature serves only a test VM with System Integrity Protection disabled; a release needs a Developer ID signature with a provisioning profile that grants the entitlement. `packaging/make-payload.sh` builds and signs the installer’s payload.

## Exit codes and start-up errors

`guardd` exits with 0 after a clean stop on SIGINT or SIGTERM, 1 when something failed at run time, a lost Endpoint Security client or a worker stuck on one message among them, and 2 on misuse or a refused configuration. If Endpoint Security refuses the client, `guardd` prints the result and a hint:

| Result | Meaning |
|---|---|
| `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` | The binary lacks the entitlement, or it is not honoured on this machine. |
| `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` | No Full Disk Access for the program that launched `guardd`. |
| `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED` | Not running as root. |
| `ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS` | Too many Endpoint Security clients are connected. |
