# The decision log

Guard writes one JSON object on a line for each decision it records. This page describes the format, the levels, rotation, and the lines Guard can copy to macOS’s system log. The record is `Record` in `crates/model/src/lib.rs`; the writer is `crates/dlog`.

## Where it is

| | macOS | Linux |
|---|---|---|
| Path | `/Library/Logs/Guard/decisions.jsonl` | `/var/lib/guard-linux/decisions.jsonl` |
| Who can read it | Root | Root |
| Size limit | 50 MiB, set with `--log-max-bytes` | 50 MiB, fixed |
| Older files kept | 5, set with `--log-keep` | 5, fixed |

Older files are `decisions.jsonl.1`, the newest of them, up to `.5`. On Linux without `--decision-log`, as in the CI action, each record goes to standard output, and so to the journal.

`guard log --session ID`, run as root, reads the log for you. The history of blocks that `guard log` shows is a file of its own, `blocks.jsonl`. Run as root outside every session, it adds from this log each pause and exception since the oldest block it shows, and `--json` leaves them out.

## The record

These nineteen keys are in every record, `null` where there is nothing:

| Key | Value |
|---|---|
| `schema` | 1. It changes when a key changes meaning |
| `ts` | When the record was made: UTC, RFC 3339, to the microsecond |
| `run` | This run of the service: its start time, or a name from the configuration |
| `seq` | The record’s number in its run, from 0. A gap is a lost record |
| `mode` | `enforce`, or `observe`, where everything is allowed and `would` says what policy decided |
| `event` | What happened (below) |
| `msg_version` | The version of the Endpoint Security message |
| `actor` | The process that acted. For an exec, the image that called it |
| `target` | What it acted on (below) |
| `parent_token`, `responsible_token` | The audit tokens of the parent and of the responsible process |
| `agent` | The session, or `null` outside any |
| `marker` | A test tool’s nonce, otherwise `null` |
| `would` | `allow`, `deny` or `log`. `log` lets the act through and records it, and with a rule it is told |
| `sent` | `allow` or `deny`: what was answered |
| `cache` | Always `false`: answers are not cached |
| `rule` | The rule, such as `R-001`, or `null` |
| `latency_us` | Microseconds from receiving the event to answering it |
| `case` | Always `null` |

These are left out when they have nothing to say:

| Key | Value |
|---|---|
| `guard` | `exception` or `pause`, where one let an open through |
| `credential_env` | At the start of a session on macOS, the names of the credential variables in its environment, never the values |
| `npm_lifecycle_event`, `build_env` | The markers of a package’s script in the environment |
| `args` | For some rules, the program’s first arguments, or a word that explains the record. At most 32, and 4,096 bytes in all, less what can only be a secret |
| `canary` | For a touch of a decoy credential, the decoy’s identifier. `late` is with it where the answer was given from the path alone |
| `tripwire` | For a refusal that tripped the tripwire: each session it tripped, and what was done |
| `project` | At the start of a session, its project folder |
| `claimed_package` | At the start of a package’s script, the `name` and, where set, the `version` that its environment gives for the package: what npm, pnpm and Yarn set for an install script, and Cargo for a build script. **The script can set them to anything**, so no rule uses them. They are cut to 214 and 64 bytes, and a space or a character that is not plain ASCII is a `?` |
| `wrote`, `trunc` | On macOS, whether an open could change the file, or emptied it |
| `mach_time` | On macOS at level `all`, the kernel’s time for the event |

### The parts

**A process** has `pid`, `token`, `path`, `signing_id` and `team_id`, and `code` with its hash and signing flags where known.

**An audit token** is eight numbers joined by colons: audit user, effective user, effective group, real user, real group, process ID, audit session and pidversion. On Linux the users are 0, which means unknown and not root, and the last number is a count of Guard’s own.

**A session** (`agent`) has:

- `kind`, such as `claude_code`, `codex` or `install_script`;
- `session`, its name, such as `812.3`: the process ID and pidversion of its first process;
- `root_token`, that process’s token;
- `outer`, for a script started inside an agent’s session: that session’s kind and name.

**A target** has a `type`. The common ones:

| `type` | Its keys |
|---|---|
| `process` | A process’s keys |
| `file`, `socket` | `path`, and `alias_of` where the file was known by its identity under another name |
| `move` | `source` and `destination`, for a rename, link or clone |
| `signal` | `process` and `signal`. 0 stands for a suspend, a resume or a request for its task port |
| `service` | `name` and `domain`, for a connection to a system service |
| `login` | `success`, `result`, `source`, `source_kind`, `user`, and on Linux `service` and `session` |
| `guard_change` | `act`, `guard`, `path` or `host`, `to`, `uid` and `until`, for a pause or an exception (below) |

### Events

An `event` that starts with `auth_` was decided before it happened, and one that starts with `notify_` was only reported. They are named for Endpoint Security’s events, such as `auth_exec`, `auth_open`, `auth_rename`, `auth_unlink`, `auth_signal`, `auth_uipc_connect`, `notify_signal`, `notify_fork` and `notify_openssh_login`, and Linux uses the same names. Guard adds a few of its own:

- `notify_guard_change`: a pause or an exception was given, ended, ran out or stopped applying;
- `notify_session_end`: the last process of a session ended. On Linux that process’s `path` is empty;
- `notify_sent`: a session sent more than a limit;
- `notify_bulk_change`: on Linux, a session changed many files within an hour;
- `notify_remote_login` and `notify_remote_logout`: on Linux, a login over the network and its end;
- those that start with `notify_win_`, and `auth_win_access`: for the Windows observer. Nothing writes them on a real system.

`EventKind` in the model lists them all.

### Pauses and exceptions

The service looks at what is in force each second and writes a record of each change, with the time it found it. In the target:

- `act` is `given`, `ended` where it stopped applying before its time, `ran_out`, `unread` where that was because the service could not read the guards file, or `in_force` for what the service found as it started or could read the file again;
- `guard` is `pause` or `exception`;
- `path` is the file an exception opens, or `host` the server, and `to` says in words who may use it. A path is cut to 1,024 bytes and the words to 256;
- `uid` is the account that gave an exception. A pause has none, since the guards file does not name one;
- `until` is when it ends, or was to end.

```json
"event":"notify_guard_change","target":{"type":"guard_change","act":"given","guard":"pause","until":"2026-11-18T21:47:05.000000Z"}
```

The log does not say who ended one early. One that ends while the service is not running has no record of its end. An exception that Guard does not apply, such as one for an SSH key, has no record. A pause given again with a later end is a new `given`.

## Levels

`--log-level` sets what is kept:

| Level | Keeps |
|---|---|
| `decisions` | Each record with a rule, each refusal, each act that an exception or a pause let through, each pause and exception itself, and each session’s start |
| `sessions` | Those, each program that a session runs, and each session’s end |
| `all` | Those, and the files a session opens, makes, moves and removes, in home folders and some system places. On macOS also every program started on the Mac and every connection of a session’s |

The default is `decisions`. A new install with no options uses `sessions` on Linux. Turning the analyser on with `--analyse` sets `all`, on either system. A record with a rule is made whoever acts, so your own reading of a credential file is in the log at every level.

On Linux:

- each session’s end is recorded at every level, as its start is;
- a session’s programs and new files are recorded at most 100 a second each, with the starts and ends of sessions counted among the programs. The journal says how many were left out;
- renames and removals that no rule decides are not recorded;
- files on a temporary or network file system are not seen, unless a home or `/` is on it.

## Following the log

- **Follow the file by its identity, not its name.** At the size limit the log is renamed to `.1`, the older ones move up by one, and a new file is made. For a moment no file is at the path.
- **The last line may not be whole yet.** After a crash, the next run starts on a new line.
- **`seq` counts up within a run.** Lines can be a little out of order, so sort before looking for gaps. The number starts from 0 again at each start of the service, even where the configuration gives every run the same name.
- **A session’s end can be missing,** such as where the service was not running when it ended, lost events from the system, or left the record out by its limit. So a session without one may still have ended. A session has not ended while a program it left behind still runs, and a script’s session inside an agent’s ends by itself.
- **On Linux an end carries the time it was written,** a moment after the process ended, and a record of something the session did before then can follow it.
- **A session’s name can come back:** after a reboot on macOS, and after each restart of the service on Linux. Take it together with `run`. One session’s records can be in several runs, since a restart finds running sessions again.
- **Pass over a key you do not know.** New keys may be added within schema 1, and an old record reads as before. Guard’s own readers count a line with an unknown `event` as a bad one.

`guard status` says when records were lost, and `guard status --json` has the counts under `decision_log`:

| Count | What it is |
|---|---|
| `written` | Written |
| `dropped` | Came faster than they could be written |
| `lost` | The file could not be written |
| `late` | Decided from the path alone, too late to be recorded |
| `kernel` | On Linux, lost between the kernel and the service |
| `held_back` | On Linux, left out on purpose because many came close together |

These counts are not proof that nothing else is missing: some late answers cannot be counted.

## Blocks in macOS’s system log

`guard-setup install --forward-blocks` also writes each block and each told act to the unified log, for a collector. It is off by default. Every administrator account can read those lines without `sudo`; see [Privacy](privacy.md#who-can-read-it).

Each line is one JSON object with its keys in this order:

| Key | Value |
|---|---|
| `schema` | 1 |
| `seq` | The block’s number, as `guard log` counts it |
| `ts`, `rule`, `event` | As in the decision log, with a shorter word for the event |
| `outcome` | `denied`, `would_deny`, `allowed_by_exception`, `observed_while_paused` or `told` |
| `kind`, `session` | The session’s kind and name |
| `program`, `file` | The program and the file, by path |
| `alias_of` | The protected path, where the file was reached under another name |

```json
{"schema":1,"seq":7,"ts":"2026-11-18T21:32:05.000000Z","rule":"R-001","outcome":"denied","event":"open","kind":"claude_code","session":"800.1","program":"/bin/cat","file":"/Users/e2/.aws/credentials"}
```

Other lines have fewer keys:

- `"note":"forwarding_started"`, with `run` and `version`, once at each start;
- `"note":"suppressed"`, with `count`, `first_seq` and `last_seq`, where a rate limit held lines back. After a burst of 100, ten a second go through;
- `"withheld":true`, with the number and time alone, for a touch of a decoy credential. It still shows that a session touched one, so leave forwarding off where sessions run in an administrator’s account and decoys are on.

A path is cut to 160 bytes, keeping its start and end, so do not match on one end alone. Control and hidden characters are written as JSON escapes, so no value can break or forge a line. A program’s arguments are never included.

### For a collector

**Any program can write under the same subsystem, so match the sender’s path too.** macOS fills that in, not the program. `guardd` runs from one of three places:

```sh
log show --predicate 'subsystem == "local.guard" && category == "blocks" && (processImagePath == "/Library/Application Support/Guard/bin/guardd" || processImagePath == "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd" || processImagePath == "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd") && (senderImagePath == "/Library/Application Support/Guard/bin/guardd" || senderImagePath == "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd" || senderImagePath == "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd")'
```

Virtual machine runs have shown the first of the three paths as the sender. The other two are unverified.

Within a run, a gap in `seq` that no `suppressed` line explains is a block that was dropped, or a line macOS did not keep. How long macOS keeps them is not Guard’s to set.
