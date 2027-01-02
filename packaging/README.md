# Packaging and installing Guard

On macOS, `make-payload.sh` builds everything Guard installs into one folder, the payload, and `guard-setup.sh` installs it, upgrades it, removes it or says what is there. Guard has no Endpoint Security entitlement from Apple, so `guardd` runs only where System Integrity Protection is off, which should be only in a test virtual machine. [Installing on macOS](../docs/guide/install-macos.md) is the short way through. Linux has [its own section](#on-linux) below.

## Building the payload

Run from the repository root, on a Mac with Rust and the Command Line Tools:

```
packaging/make-payload.sh OUT
```

OUT must be a new or empty folder, or an earlier payload: it is emptied first, and anything else is refused. The payload holds:

| Path | What it is |
|---|---|
| `guardd.app` | the daemon, `Contents/MacOS/guardd`, in a bundle with its `Info.plist`, so that a provisioning profile has a place to go. The bundle is signed ad hoc with the Endpoint Security entitlement, as `org.example.guard.guardd`, a placeholder. `guardd` stays a launch daemon; opened as an app, or run by anyone but root, it prints one line and ends |
| `bin/guard` | the developer’s command, the notifier and the agents’ hook |
| `bin/guard-probe` | the self-test’s probe |
| `bin/guard-launch` | starts an agent with credential variables removed from its environment |
| `bin/guard-setup` | this installer and uninstaller |
| `bin/guard-ssh-agent` | Guard’s SSH agent proxy, built as `guard-ssh-agent-mac`, since Linux’s proxy has the name in the workspace |
| `bin/guard-analyse` | the analyser, run only when installed with `--analyse`; it blocks nothing |
| `bin/guard-broker`, `bin/guard-cred` | the credential broker and its helper, installed only with `--broker` |
| `Guard.app` | the menu bar app, signed ad hoc (`app/build.sh`) |
| `VERSION` | the workspace version and a short hash of the programs |
| `TOOLCHAIN` | the Rust, Swift, linker and SDK versions used |
| `SHA256SUMS` | the SHA-256 of every other file |

Its last line of output is the SHA-256 of `SHA256SUMS`, which `guard-setup install --expect-sums` takes.

The build is reproducible: anyone building the same source with the same `TOOLCHAIN` gets files that match `SHA256SUMS`. `scripts/repro-check.sh SCRATCH` shows it by building twice from different paths and Cargo homes and comparing.

`make-payload.sh` refuses what would change the programs through the environment, Cargo’s configuration or rustup’s choice: flags, a compiler, a wrapper, a linker or a profile set in the environment, `RUSTUP_TOOLCHAIN`, any Cargo configuration file in the tree, a folder above it or the Cargo home, and a rustup override for the tree. It builds with the toolchain `rust-toolchain.toml` names, the current stable release, and `TOOLCHAIN` records which one that was. It sets `PATH` to `/usr/bin:/bin`, and refuses any program left unstripped.

**Its checks do not see everything a build takes code from:** crate sources in the Cargo home, crates already built in the target folder, the toolchain’s files under `RUSTUP_HOME`, `DEVELOPER_DIR` and `SDKROOT`. The control for those is a second builder: the same commit built by someone else on another machine must give files that match the first payload’s `SHA256SUMS`. `repro-check.sh` on one machine is not that control, since both its builds share a toolchain and a crate cache.

If the build stops with “build into a new target folder”, the target folder holds a program that an earlier build left unstripped.

### Making a release

`scripts/release.sh SCRATCH --sign KEY --sequence N` passes its gates before it tests, builds or signs anything (`scripts/release-gate.sh`): the tree clean, HEAD tagged for the version, the changelog’s section, the evidence that the full release checks passed on HEAD’s tree (`scripts/release-evidence.sh`), and a sequence above every one in the release ledger.

- **From this repository it runs only as a trial.** The evidence and the ledger are the maintainer’s and are not published here, so `--sign` is refused. Without `--sign`, `scripts/release.sh SCRATCH` runs the tests, builds the payload twice, and ends with status 2, a trial.
- `scripts/verify-release.sh DIR PUBKEY.pem` checks a release without Guard: it needs only openssl and a shell.
- `scripts/release-record.sh` writes a signed record of the commit, the lock, every dependency and the toolchain beside the manifest. `guard update` does not read it.

No version has been released. How release keys are kept is not decided, so only test keys are used, and none of this has been run on a real release.

## Installing

```
sudo OUT/bin/guard-setup install --from OUT
```

These are the options most installs need. The head of `guard-setup.sh` lists every one. An install over an installed Guard keeps every setting it is not given and ends by naming those that are not the defaults. To have every default, uninstall and install.

| Option | Effect |
|---|---|
| `--from DIR` | the payload to install (required) |
| `--expect-sums HEX` | the SHA-256 of the payload’s `SHA256SUMS`, obtained some other way than the payload folder; install refuses a payload whose `SHA256SUMS` differs |
| `--handover auto\|off` | `auto`, the default, has the new `guardd` take over from the running one, so that nothing stops enforcing ([below](#upgrading-and-rollback)). Where it cannot, it says why and stops and starts. `off` always stops and starts |
| `--allow-older` | install a payload older than the version `manifest.txt` records, or one that cannot be compared with it. Without it each is refused, naming both versions, before anything is stopped. Versions are `MAJOR.MINOR.PATCH`, compared as numbers; the build after the plus sign has no order. It does not lower a signed release’s sequence |
| `--root SPEC` | another agent or install-script root rule, in `guardd`’s `--root` form; repeatable. Given, it replaces the whole list added before; `--no-root` clears it |
| `--consumer SPEC` | another credential consumer, in `guardd`’s `--consumer` form; repeatable, replaced and cleared the same way, by `--no-consumer`. One that names `kubectl`, `docker` or Homebrew’s `gh` by hash is for the one run, since those are looked for anew |
| `--bind-tools` | also lets Homebrew’s `gh`, which can print it, read its own login (R-004) from a session, by the code directory hash of the build found, so that a program changed since is refused; an upgrade keeps it for the same build, leaves another found in its place unbound and says so, and `--no-bind-tools` ends it. GitHub’s own `gh`, signed by its team, and Homebrew’s `kubectl` and Docker CLI need no option |
| `--log-max-bytes N`, `--log-keep K` | rotate the decision log at N bytes, keeping K files (default 50 MiB and 5) |
| `--log-level decisions\|sessions\|all` | what the decision log keeps (default `decisions`, or `all` with the analyser on). Turning the analyser on or off sets its default again |
| `--run ID` | a name for the run in every log record, for this install alone |
| `--forward-blocks` | also write each block and told change as one JSON line to macOS’s unified log, subsystem `local.guard`, category `blocks`, for a log collector; off by default, and every administrator account can read those lines (`docs/privacy.md`). An upgrade with neither this nor `--no-forward-blocks` keeps what the installed configuration says. A collector must match the sender’s path too, since any process can log under the subsystem (`docs/decision-log.md`, “For a collector”) |
| `--no-forward-blocks` | write no lines to the unified log, whatever the installed configuration says |
| `--grant-full-disk-access-in-vm` | records `guardd`’s Full Disk Access in the TCC database, a stand-in for the developer’s approval; refused unless System Integrity Protection is off |
| `--no-ssh-agent` | leaves Guard’s SSH agent off, and turns off one an earlier install put in place; it is on by default, and `--ssh-agent` turns it on again |
| `--broker` | installs the credential broker; `--no-broker` removes it |
| `--ssh-agent-upstream PATH` | has the proxy front another agent for the developer, one R-007 knows by its path, such as 1Password’s, instead of Apple’s; an upgrade keeps it |
| `--developer USER` | whose agent goes behind the proxy; otherwise the one the installed configuration names, else whoever ran `sudo`. With none, as from a root shell, the agent is left off and install says how to turn it on |

Relative paths are taken from where `guard-setup` was run. Without the stand-in grant, the developer grants Full Disk Access in System Settings to the `guardd.app` whose path the installer prints, expected to be listed as “Guard Daemon”. An upgrade may put `guardd.app` in the other slot. Both have one identifier, so one grant may cover both, but that has not been tried with a grant given by hand.

Before it stops anything, install checks the whole payload (see the integrity check below), that `guardd`’s bundle and `Guard.app` verify and hold exactly the files `SHA256SUMS` lists, and that `guardd` carries the Endpoint Security entitlement and its own identifier. Then it puts each part in place:

| Where | What |
|---|---|
| `/Library/Application Support/Guard/bin/` | every program but `guardd`, root’s |
| `/Library/Application Support/Guard/guardd.json` | `guardd`’s configuration: the built-in rules plus `--root` and `--consumer` |
| `/Library/Application Support/Guard/slots/a/guardd.app` | the bundle whose program `guardd`’s job runs, in slot `a`, so that a second slot can hold another version. It is put beside its place as `guardd.app.new`, checked, and then renamed into place, or exchanged in one step with the bundle that is there, so the slot never holds part of one |
| `/Library/Application Support/Guard/active-slot` | the name of the slot that enforces, `a` or `b` and a newline, root’s, mode 644 |
| `/Library/LaunchDaemons/local.guard.guardd.a.plist` | `guardd`’s launchd job for slot `a`: started at boot, restarted whenever it exits, running `slots/a/guardd.app/Contents/MacOS/guardd --config guardd.json --slot a` and publishing `local.guard.control.a`. Only the active slot’s job is installed |
| `/etc/newsyslog.d/local.guard.guardd.conf` | rotation of `guardd`’s error log |
| `/Library/LaunchAgents/local.guard.notify.plist` | the block notifier, in each login session |
| `/Applications/Guard.app` and `/Library/LaunchAgents/local.guard.menu.plist` | the menu bar app, started at each login |
| `/Library/LaunchAgents/local.guard.ssh-agent.plist` | Guard’s SSH agent proxy, in each login, its socket the login’s `SSH_AUTH_SOCK`; loaded into the developer’s running login |
| `/Library/LaunchAgents/local.guard.ssh-keys.plist` | the keys’ agent behind it: Apple’s own job, every key it sets on this macOS, under Guard’s label, its socket named `GUARD_SSH_KEYS_SOCK`; loaded into the developer’s running login |
| `/Library/Application Support/Guard/ssh-agent/` | the developer’s list of disabled jobs as found, before Apple’s own agent, `com.openssh.ssh-agent`, is turned off in their login domain, for uninstall to put back |
| `/Library/Application Support/ClaudeCode/managed-settings.d/50-guard.json` | Claude Code’s hook, beside any `managed-settings.json`, which is never touched |
| `/etc/codex/requirements.toml` | Codex’s hook, only where no such file exists; Guard’s file is marked on its first line |
| `/usr/local/bin/guard`, `guard-launch` | links to the programs |
| `/Library/Application Support/Guard/manifest.txt` | the version installed and the SHA-256 of each program and of each file in `guardd`’s bundle |
| `/Library/Logs/Guard/` | the decision log, the block history and `guardd`’s error log, root’s |

Root writes only into folders that only root can write. If users other than root can write the Claude Code or Codex settings folder, that hook is left out and the install says so. Links in `/usr/local/bin` are made as that folder’s owner when it is one user’s own, as Homebrew leaves it on an Intel Mac, and left out when several users can write it. The menu bar app is renamed into `/Applications`, which admin users can write, and checked there.

Install is idempotent: run again, it stops what runs, replaces every file and starts it again, ending in the same state.

Terminals and apps already open when the SSH agent is installed keep the `SSH_AUTH_SOCK` they started with, which names Apple’s agent, and from now on a session started from them is refused that agent: log out and in once, then load your keys with `ssh-add`. The install says so, and names any agent in your SSH configuration, or 1Password’s or Secretive’s, that its proxy does not stand in front of. No `sudo` is needed day to day.

## Upgrading and rollback

An install over an earlier one is an upgrade. It keeps every setting it is not given, the guards file, with its exceptions and any pause, the decision logs and the block history.

1. **Check and stage.** The installed version is copied to `/Library/Application Support/Guard/previous`, and every new file is checked and put beside its place.
2. **Place.** The programs and the configuration are renamed into place together, with signals held off for that moment.
3. **Swap `guardd`.** Where the running daemon says it is the primary and the other slot is free, it is a handover: the new `guardd` starts in the other slot as a shadow, has to pass the self-test (`guard self-test --daemon`), is told to take over, and is watched for 15 seconds. The old `guardd` enforces until then. Otherwise the old one is stopped and the new one started, and nothing enforces for a few seconds. The notifier, the app, `guard-broker` and the analyser are stopped and started either way.
4. **Put the rest in place:** the launchd jobs, the hooks and the app.
5. **Show that it enforces.** The new `guardd` must answer within 30 seconds and refuse the probe of `guard self-test`, run as the developer. Answering alone does not count.
6. **Finish.** `previous` is removed, and the install says `nothing stopped enforcing: slot b took over after N s`, or for how long nothing was enforcing.

What a failure leaves:

| What happened | What runs afterwards | Exit code |
|---|---|---|
| A step failed before the new files were placed | The earlier version, untouched | 1 |
| A rename failed while they were being placed | Some files may be new and some old: run the install again, or uninstall | 1 |
| In a handover, the new `guardd` failed or was shown not to enforce before it took over | The earlier `guardd`, never stopped | 4 |
| In a handover, whether the new `guardd` enforces could not be shown before it took over, in three tries of the self-test | The earlier `guardd`, never stopped | 6 |
| The new `guardd` failed after it took over | The earlier one, handed back to | 4 |
| The same, and it could not be handed back | The new one | 5 |
| After a stop and start, the new `guardd` did not answer, did not refuse the probe, or a later step failed | The earlier version, put back and started | 4 |
| The same, and the earlier version does not enforce either | The earlier version, not enforcing | 5 |
| Once the new version runs in the earlier one’s place, whether it enforces could not be shown | The new version, with every other step done and `previous` kept | 6 |
| After a rollback, whether the earlier version enforces could not be shown | The earlier version, with `previous` kept | 6 |

A self-test whose result could not be shown is tried three times in all, 364 seconds at most, both before a handover and in a rollback. A rollback cannot be interrupted.

### When enforcement could not be shown

The self-test gives no answer either way when:

- no developer account is known to run it as: install again with `--developer USER`;
- none of its files in the developer’s home could be tried, since the one file it can always try does not show that the credential rules hold;
- it was killed or stopped, or ran past 120 seconds, when the installer, as root, ends it;
- its exit status and its result disagree.

This is never taken as a pass. Before a handover it keeps the new version from taking over. **A new version that refuses nothing can end this way too,** since the earlier `guardd` refuses the same files. The line before the last holds what the last self-test said: `18 of 20 file opens could not be confirmed denied.` points to a version that does not refuse them, and `the probe … failed: signal: 9 (SIGKILL)` to a self-test that was ended.

### How long the earlier version is kept

- `previous` is removed once the version that runs is shown to enforce. Until then it stays the version that a failed upgrade puts back, and a later upgrade does not replace it with one that was never shown to enforce.
- The exception is a handover given up with the earlier `guardd` never stopped. If every file is still as it was kept, the next upgrade copies the installed version afresh and can hand over. If a file differs, or that `guardd` was started again, the copy stays and the next upgrade stops and starts.
- `previous.new` and `previous.done` are copies on their way out. The next install or an uninstall clears them.

## Uninstalling

```
sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall [--receipt-dir DIR] [--export-history DIR | --no-export] [--owner UID] [--from-app]
```

Uninstall stops and removes every part, whatever an earlier install or a failed one left behind, removes the Full Disk Access entry where it can, then checks that nothing is left. Credential files are never touched.

Guard’s SSH agent goes first: both its jobs are stopped in every login and removed, and Apple’s own agent comes back for the developer. The developer’s list of disabled jobs is put back byte for byte as it was kept. Apps already open keep Guard’s old path until the next login. The keys loaded into Guard’s agent go with it.

In every account on the Mac, logged in or not, it also removes what Guard left in the home folder:

- the notifier’s log, `~/Library/Logs/guard-notify.log`, and the SSH agent proxy’s, `~/Library/Logs/guard-ssh-agent.log`, with their rotated copies;
- `~/Library/Application Support/local.guard/`, which holds the app’s Report as Wrong notes, its first-run mark and the last self-test’s result.

Nothing else in those folders is touched. Root checks each one first: it and every folder between it and the home folder must belong to the account, none may be a link, and each must be the plain file or folder it should be. Anything else at those names is kept and named in the receipt. The removal itself runs as the account, never as root. What is still there afterwards counts as left.

| Option | Effect |
|---|---|
| `--receipt-dir DIR` | where the receipt goes (default `/Library/Logs`) |
| `--export-history DIR` | copy the decision logs, the block history, the guards file and the manifest into DIR, after `guardd` stops and before anything is removed; with a developer known, their Report as Wrong notes too, read as the developer |
| `--no-export` | delete the history without asking |
| `--owner UID` | whose the receipt and the export are, and for whom the receipt is opened in TextEdit; otherwise whoever ran `sudo` |
| `--from-app` | used by the menu bar app, which is one of the parts removed: the app is left running until the receipt is written and opened, then ended |

Run at a terminal with neither `--export-history` nor `--no-export`, it asks whether to export. If the export fails, nothing is removed and Guard is started again.

The receipt, `guard-uninstall-TIME.txt`, says what was installed, each part found and removed, and `left: none` or what is left. The receipt and the export are built in a folder only root can write, readable by no other user, then copied out as the developer, so root never writes into a folder someone else could have prepared. Into a folder only root can write, such as `/Library/Logs`, root copies them and gives the copies to the developer. With no developer known (root ran it directly, with no `--owner`), both folders must be ones only root can write. If the receipt cannot be written where asked, it is kept in `/Library/Logs` and the terminal says so.

## Homebrew’s tools

```
sudo '/Library/Application Support/Guard/bin/guard-setup' bind-tools [--gh] [--yes]
```

binds Homebrew’s `kubectl` and Docker CLI as they are now, and its `gh` if one is bound already or `--gh` asks for it, each by the code directory hash of its content. It shows each path and hash and asks first; `--yes` is for a run with no one to ask. It then starts `guardd` again to read it, with nothing enforced for about a second; if `guardd` cannot be started or does not answer, it says so and puts the configuration back.

- **Run it after an upgrade you made yourself.** When Homebrew upgrades one of them it is unbound, and an agent’s run of it is refused its login: `guard log`, read outside every session, and `guard status` name this command.
- **What is bound is whatever is there when you run it.** Homebrew’s folders are writable from a session.
- A tool built with more than one slice may be bound by the hash of a slice this Mac does not run. It is then refused its login, not let through.

`gh` can print its own login (`gh auth token`), so with it bound a session can have the token itself, not only the use of it, by running `gh`. That is why it is bound only where you ask.

Helm, k9s, `kubectx` and other programs that read `kubectl`’s configuration, `gh`’s login or Docker’s are not those tools and are refused in a session (R-004, R-015). Give one an exception with `guard allow` when a session needs it.

## Status

```
sudo '/Library/Application Support/Guard/bin/guard-setup' status
```

prints the installed version, the state of `guardd`’s job, the state of the notifier and the app in each login session, and the first line of `guard status`. With the SSH agent on, it adds the state of its two jobs, the `SSH_AUTH_SOCK` each login gives, and whether Apple’s own agent is off for the developer.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done; for uninstall, nothing of Guard is left |
| 1 | refused, or failed; for uninstall, something is left (the receipt lists it) |
| 3 | installed, but `guardd` does not enforce: it does not answer (it may need Full Disk Access), or it answers but does not refuse the self-test’s probe |
| 4 | an upgrade failed, and the previous version is back and enforcing |
| 5 | an upgrade failed, and the previous version does not enforce either, or could not be put back |
| 6 | whether a version enforces could not be shown ([above](#when-enforcement-could-not-be-shown)). The last line says which version, and which one is running |

How an upgrade comes to 4, 5 or 6 is in [Upgrading and rollback](#upgrading-and-rollback).

## The integrity check, and its limit

Install first copies the payload into a folder only root can write and checks it there. Every file must be listed in `SHA256SUMS` and match it, every listed file must be there, and the payload must hold nothing but plain files and folders. Install then reads only from that copy, so a file swapped in the payload folder after the check, or a link pointing elsewhere, is never installed.

What is checked is integrity always, and origin only with `--expect-sums`. Without it, the check proves the payload is whole, not who built it: anyone who can write the payload folder can write a matching `SHA256SUMS`. With `--expect-sums`, the payload must be the one whose `SHA256SUMS` hash was published, which `make-payload.sh` prints. Either way, the `guard-setup` you run as root is read from the payload folder itself, so check its hash against `SHA256SUMS`, and that file’s hash against the published one, before running it, or build the payload yourself. There is no Developer ID check.

## On Linux

`linux/guard-setup.sh` installs Guard on a developer’s own Ubuntu 24.04 machine, upgrades it, removes it or says what is there. Its header describes every option. `linux/build-deb.sh` builds a `.deb` that runs the same script. [Installing on Linux](../docs/guide/install-linux.md) is the short way through.

- `guard-setup.sh check` says, with no root and nothing changed, what a machine has of what Guard needs. The start of an install says the same, and refuses another distribution or a first process that is not systemd, but only warns of what the kernel lacks.
- Guard’s own SSH agent is set up for the account that runs the install through `sudo`, unless `--no-ssh-agent` is given. `--ssh-agent` turns it on again.
- `--bind-tools` makes binding possible on Ubuntu’s defaults. It changes the whole machine: [the security model](../docs/security-model.md) says how. `--no-bind-tools` puts the machine’s settings back.
- An install over an installed Guard keeps every setting it is not given, as on macOS.

**Build where nothing else can write, and check what root installs.** Root runs what was built: the daemon, the setup script and, with the package, its maintainer scripts, before the setup script checks anything. Guard keeps sessions from the developer’s credential files, but not from the working tree, which agents must write. So a build made in the checkout an agent works in, or copied through a folder the developer’s account can write, may hold what a session put there. On Linux nothing checks this for you:

1. Build from a clean clone of the tree, in a folder that no agent session or package script can write: as another account, or on another machine or VM.
2. Note the SHA-256 the build gives, from the build’s own output.
3. Copy what was built into a folder of root’s, and check its SHA-256 there against the one noted, before root installs or runs anything from it.

### The package

Build it in Ubuntu 24.04 itself, from the root of a clean clone. The build downloads nothing and needs no root. It prints the package’s SHA-256, and `OUT/guard_VERSION_ARCH.build` records it with the time used, the toolchain and each program’s digest:

```
packaging/linux/build-deb.sh OUT
sudo install -d -o root -g root -m 0755 /var/lib/guard-package
sudo install -o root -g root -m 0644 OUT/guard_VERSION_ARCH.deb /var/lib/guard-package/
sha256sum /var/lib/guard-package/guard_VERSION_ARCH.deb
cd /var/lib/guard-package && sudo apt install ./guard_VERSION_ARCH.deb
```

The digest `sha256sum` prints must be the one the build printed.

**How it is built.**

- `build-deb.sh` sets `PATH` to `/usr/bin:/bin`, and `build-env.sh` gives Cargo the toolchain’s own folder and then those two. A compiler driver or linker that lives elsewhere is not found, and the build fails.
- The target folder must be new or empty, and any other is refused: a library or a crate left there could be loaded into the compiler or built into a program. Without `--target-dir`, the build makes one in `TMPDIR`, which must be an absolute path, and removes it at the end.
- A build stopped by `SIGKILL` leaves that folder, and the one the package is laid out in, in `TMPDIR`, to be removed by hand.
- The package is reproducible: a second build of the same commit elsewhere gives the same SHA-256. That second build is also the control for what the checks do not see: edited crate sources in the Cargo home, `RUSTUP_HOME`, `LD_PRELOAD` and an inherited `LD_LIBRARY_PATH`.
- The Linux release check builds with `build-env.sh` too, so the programs it checks are the ones the package ships.

**What it holds.** In `/usr/lib/guard`:

| File | What it is |
|---|---|
| `guardd-linux` | the daemon |
| `guard` | the developer’s command and the notifier |
| `guard-ssh-agent` | the proxy in front of Guard’s SSH agent |
| `guard-bus-proxy` | the filtering proxy for the session bus |
| `guard-dns` | the forwarder of names for the network layer |
| `git-credential-guard` | Guard’s credential helper for git |
| `guard-analyse`, `guard-analyse.service` | the analyser and its unit, which a first install turns on |
| `guard-session` | confines a CI job’s step; nothing in the package runs it |
| `guard-setup.sh` | the setup script |

`/usr/share/doc/guard` holds `README.Debian`, the security model, the changelog and the copyright file, and `dpkg --verify` checks the package’s files. It depends on the libraries’ packages, `systemd`, `procps` and `apt`, and needs systemd to be the running init.

**What its maintainer scripts do.** They are in `linux/deb/`, and run the setup script’s own steps with `/usr/lib/guard` as its programs folder.

- **Installing** runs `install` without `--bind-tools`, or `upgrade` where Guard is installed already, which keeps the recorded choices. An install by hand found there is taken over. The setup script writes the package’s record, `/var/lib/guard/package-install`, once its checks have passed and before it changes anything, so a refusal leaves none.
- **`apt remove`** runs `uninstall` where that record is. The package is removed even if the uninstall leaves something, which is named again last.
- **`apt purge`** acts only where the record is still there and no install of Guard is, so it leaves an install made by hand since as it is. It removes `consumers` and `restore` in `/etc/guard-linux` and the pins of Guard’s BPF programs, and no other file. It says first what its record held, and writes it to the journal.

dpkg owns only `/usr/lib/guard` and the docs. `/opt/guard/bin`, the service and the apt hook are the setup script’s, as after an install by hand. To bind tools:

```
sudo sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --bind-tools
```

Later upgrades of the package keep that choice, and apply it again.

**The package is not ready to be given to anyone:** the maintainer in its control file is a placeholder. There is no apt repository.

### By hand

The setup script’s programs come from a folder of root’s alone. It holds the script itself and:

| Program | Built with | Needed |
|---|---|---|
| `guardd-linux` | `cargo build --release -p linux-client` | always |
| `guard` | `cargo build --release -p guard` | always |
| `guard-ssh-agent` | with `guardd-linux` | unless `--no-ssh-agent` is given |
| `guard-dns` | with `guardd-linux` | unless `--network off` is given |
| `git-credential-guard` | `cargo build --release -p git-credential-guard` | unless `--no-git-helper` is given |
| `guard-bus-proxy` | with `guardd-linux` | no: installed whenever it is there |
| `guard-analyse`, with `packaging/linux/guard-analyse.service` | `cargo build --release -p analyse` | with `--analyse on`; an install that finds both turns it on by itself |

Take the same care as with the package: build in a clean clone no session can write, note the SHA-256 of each program in `target/release` and of `packaging/linux/guard-setup.sh` there, and check each again once copied. The commands below copy what a default install needs. An install that lacks a program is refused, and names it:

```
sudo install -d -m 0755 /opt/guard-programs
for p in guardd-linux guard guard-ssh-agent guard-dns git-credential-guard; do sudo install -m 0755 "target/release/$p" /opt/guard-programs/; done
sudo install -m 0755 packaging/linux/guard-setup.sh /opt/guard-programs/
sha256sum /opt/guard-programs/*
sudo sh /opt/guard-programs/guard-setup.sh install --programs /opt/guard-programs [--bind-tools] [--no-ssh-agent]
```

`linux/selfhosted/install.sh` is for a self-hosted GitHub Actions runner ([docs/design/ci.md](../docs/design/ci.md)); its commands are at its head. The two are not for one machine together. `guard-setup.sh` refuses a `guardd-linux.service` or an `/opt/guard` that is not its own, but `install.sh` does not check for `guard-setup.sh`’s.

## Tests

| Command | What it checks |
|---|---|
| `packaging/test-setup.sh` | the macOS installer: each step of a handover, a rollback and an interrupted upgrade, over stand-ins for launchd and the two daemons; altered payloads, `--expect-sums` and relative paths; and that an uninstall removes only Guard’s files from each account and follows no link |
| `packaging/test-make-payload.sh` | the payload build’s refusals |
| `packaging/linux/test-guard-setup.sh` | the Linux setup script |

They run without root and install nothing. Installing for real is tested in virtual machines: [scripts/vm/README.md](../scripts/vm/README.md) for macOS, and `scripts/linux/deb-check.sh`, through the Linux release check, for the package ([docs/testing.md](../docs/testing.md)).
