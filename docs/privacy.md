# Privacy

What Guard records, who can read it, how long it is kept and what leaves the machine. [What Guard sees](guide/what-guard-sees.md) is the shorter account for users.

## In short

- Guard sends nothing it records to anyone. It has no account, no telemetry and no update check.
- It never opens a protected credential file to read it. It decides from paths, file identities and the identity of the program that asks.
- Its records name files in your home folder and the programs that opened them, so only an administrator can read the logs.

## What is recorded

| Record | On macOS | On Linux | Kept |
|---|---|---|---|
| Decision log | `/Library/Logs/Guard/decisions.jsonl` | `/var/lib/guard-linux/decisions.jsonl` | 50 MiB, and five older files |
| Blocks and told acts, for `guard log` | `/Library/Logs/Guard/blocks.jsonl` | `/run/guard/blocks.jsonl`, gone at a reboot | 2 MiB, and one older file |
| The analyser’s findings, where it is on | `/Library/Logs/Guard/findings.jsonl` | `/var/lib/guard-linux/analyse/findings.jsonl` | 2 MiB, and two older files |
| The service’s own messages | `/Library/Logs/Guard/guardd.err` | The system journal | macOS: 1 MiB, and three older files. Linux: as the journal is set |
| Exceptions and the pause | `guards.json` in Guard’s folder | `/etc/guard-linux/guards.json` | Until they expire and the file is next changed |
| Your Guard phrase | `phrases` in Guard’s folder | `/etc/guard-linux/phrases` | Until you ask for a new one, or remove Guard |
| Decoys, where you turned them on | `canaries.json` in Guard’s folder | `/etc/guard-linux/canaries` | Until Guard is removed |
| The SSH keys’ sockets, for Guard’s SSH agent | `/Library/Logs/Guard/ssh-keys-sockets.jsonl` | None | Until the agent that listened there ends |
| Paused sessions, where the tripwire is set to pause | `/Library/Logs/Guard/tripwire.jsonl` | `/var/lib/guard-linux/tripwire.jsonl` | Until each is resumed or ends |
| The notifier’s messages | `~/Library/Logs/guard-notify.log` | Your account’s journal | macOS: 1 MiB, and one older file |
| The last self-test, and Report as Wrong notes | `~/Library/Application Support/local.guard/` | None | Notes are never trimmed |

Guard’s folder on macOS is `/Library/Application Support/Guard`. Except for the last two rows, and the journal on Linux, only root can read these files.

### In the decision log

Each line holds the time, the program that acted, its session if it is in one, the file or address, the rule and the answer. [The decision log](decision-log.md) describes the format. The level decides which lines are kept:

- **`decisions`** keeps each act that a rule had a part in. That includes your own programs opening a file Guard protects, or putting something in place that starts by itself, although nothing is refused. It also keeps the start of each session: when, which program, and the folder of its project.
- **`sessions`** adds each program that a session starts, and when the session ended. A new Linux install with no options uses it.
- **`all`** adds the files a session opens, and more. **On macOS it also records every program started on the Mac, your own among them, and installing with `--analyse` sets it unless you choose a level.** On Linux, what you run outside every session is recorded only where a rule decides it.

**A record can hold a secret.** For some refusals Guard keeps the arguments a program was given: at most 32, and 4 KiB in all. It leaves out what can be nothing but a secret: a password in a URL, a token in a known format, or the value of a setting named as a credential. A secret in another form stays, as does one with a character that a command or a path could hold. The record of blocks keeps the same arguments. Treat both as private.

At the start of a session on macOS, an agent’s or a package’s script’s, Guard also records the names of the credential variables in its environment, never their values.

At the start of a package’s install or build script, Guard records the name and version the script’s environment gives for the package. `sudo guard ran` finds a script by them. It reads the log on this machine alone, and sends nothing.

At every level Guard records each pause and exception: when it was given, ended, ran out or stopped applying, and when it ends. For an exception it also records the account that gave it, the file or server, and whom it covers.

### In the other records

- **Findings** can be about your own programs. Where one opens several kinds of saved login within a minute, the analyser notes which program, what started it on macOS, and which files, never what they hold. It also notes a script, a shell command or a program just fetched that sets something to start by itself, with the paths of up to eight files. `--analyse-detector credential_sweep=off` turns both off.
- **An exception** holds the file’s path and identity, whom it covers, when it was given and when it ends.
- **The connections** of a session are recorded where a rule tells of or refuses them, by address and, where known, name. Guard counts how much a session sends and never reads what. Your own programs’ connections are not recorded.
- **The credential broker**, installed only with `--broker`, keeps each secret you give it sealed, in a file that only root can read. The key is in another such file. A secret handed back is written to a `guard-broker-credentials-…` folder in your home, which sessions may not read, and stays there until you move it.

## Who can read it

- **You** see your own account’s alerts, through `guard log`, the notifier and the menu. The service decides whose they are from the caller’s identity in the kernel, not from what it says.
- **A session** is shown its own refusals alone. It is never shown the analyser’s alerts, nor that a file was a decoy. `guard log` does not show it the records of pauses and exceptions, though it can learn of a pause from `guard status` and from what its own acts met. On Linux without `--decision-log`, records go to the journal, which a session can read where its account can.
- **Another account** sees none of yours.
- **Root** can read everything, and so can anyone who can become root.

`--forward-blocks`, on macOS alone and off by default, widens this. It copies each alert to the system’s own log, which every administrator account can read without `sudo`, with every program they run, an agent’s session included. The paths in it name accounts. Turn it on only where that is wanted.

## What leaves the machine

No record does. These are the ways Guard’s words, or a name it looked up, can go further:

- **An agent’s conversation.** When Claude Code or Codex is refused something, it is told the program, the file’s path and the rule. That becomes part of its conversation, which goes to its provider.
- **A log collector.** With `--forward-blocks`, a collector that your organisation runs can take the alerts from the system’s log.
- **Look-ups of names.** On macOS Guard asks the system’s resolver for the addresses of the hosts on its own lists, such as package registries and model providers, when a session connects somewhere it does not know. `--network off` ends that. On Linux a session’s own look-ups pass through a helper of Guard’s to the machine’s resolver.
- **What you pass on yourself,** such as the folder that `guard diagnose` writes. It can name accounts and paths, so read it first.

The analyser can put its questions to a language model only if you name one, and only at a loopback address on the same machine.

On macOS, packet captures of whole check runs in test machines showed no packet to or from any of Guard’s processes. The look-ups above would show there as the system resolver’s, not as Guard’s.

## What Guard does not read

- **What is in your credential files.** The self-test uses harmless files of its own, and skips a place where a real one is.
- **Your keystrokes, screen or clipboard.**
- **What a connection carries.**
- **What is in agents’ instruction files.** `guard exposure` does read agents’ settings files. It takes from them the names of servers and hooks, the program each runs and a web address’s host, never a token or a value.

macOS and Linux give Guard the environment and arguments of programs that start. It looks at them to recognise install scripts and agents, and keeps only what is described above.

## Removing it

Uninstalling removes the logs, the settings and the per-user files. On macOS it first offers to copy the history to a folder you name. Lines already in the system’s log or journal stay until the system drops them. [Removing Guard](guide/remove.md) has the rest.
