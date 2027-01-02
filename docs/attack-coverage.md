# ATT&CK coverage

How far Guard covers each MITRE ATT&CK Enterprise technique on macOS, Linux and Windows, and what is missing.

- [attack-coverage.tsv](attack-coverage.tsv) is the map: one row for each technique, with its status on each system, the rules behind it and the gap. Its `approach` column says what could come next, and is empty where nothing is planned.
- [attack-coverage-rules.tsv](attack-coverage-rules.tsv) lists each rule on each system: its default on a fresh install, the file that sets it, a host test, and the system it was shown on in a virtual machine, or `none`.
- `scripts/attack-count.py` checks both and prints every table below.

**The counts are not a share of attacks stopped.** They take in every technique with anything built against it, however little.

## How to read a row

The map follows ATT&CK Enterprise content v20.1. It has 529 rows: 180 techniques and 349 sub-techniques, each on at least one of the [macOS](https://attack.mitre.org/matrices/enterprise/macos/), [Linux](https://attack.mitre.org/matrices/enterprise/linux/) and [Windows](https://attack.mitre.org/matrices/enterprise/windows/) matrices.

**Whose code it judges.** Every status is for code in a session: a coding agent, an install or build script, a CI step and, behind switches, a remote login and what an exposed listener or a content handler starts. What the person runs themselves is outside the boundary, whatever the row says.

**Status.**

| Word | Meaning |
|---|---|
| `refused` | A rule refuses it to a session by default, in the forms the row names |
| `told` | It is recorded, and the person is told by default |
| `partial` | Some forms are covered, or the mechanism is off by default or in shadow |
| `none` | Nothing refuses it or tells of it |
| `not built` | Windows, where Guard has decision tables alone |
| `n/a` | The technique is not on that system’s matrix |

Four rules settle the hard cases:

- A mechanism that is off by default makes a row `partial` at most, and the row says it is off. The macOS content filter is not installed, so it counts nowhere.
- A detector of the analyser’s counts as `partial`. Its language model counts nowhere. The detectors’ false-alarm rates have not been measured.
- On Linux a technique that needs root, and that no rule names, is `partial` through R-027, which refuses a session the usual ways to root.
- A technique with sub-techniques stands no higher than the weakest of them that applies to the system and that Guard could see.

**Tier.** A row’s tier is the best among the mechanisms it names for that system.

| In tier | Meaning |
|---|---|
| A | Enforces or tells by a setting that is on in a fresh install |
| B | Built and host-tested, but off by default or in shadow |
| C | Nothing a person can turn on |

**Reach.** `in model` means a boundary by origin can cover it. `needs behaviour` means only a judgement of behaviour can tell it from ordinary work. `pre-compromise` means it happens before code runs on the machine. `out of reach` means the kernel, firmware, hardware, or a flaw in code outside the session.

**Priority** follows a fixed rule. P1 is credential theft, persistence, lateral movement, exfiltration, wallet theft and what impairs Guard itself. P2 is the rest, and whatever needs a judgement of behaviour. P3 is Windows alone, pre-compromise, out of reach, or already refused or told on macOS and Linux.

## The counts

A row counts once under each tactic it carries, so the tactics add up to more than 529.

**macOS**

| Tactic | refused | told | partial | none | not built | n/a |
|---|---|---|---|---|---|---|
| Initial Access | 0 | 0 | 14 | 6 | 0 | 1 |
| Execution | 5 | 5 | 14 | 5 | 0 | 25 |
| Persistence | 18 | 10 | 17 | 3 | 0 | 51 |
| Privilege Escalation | 17 | 11 | 6 | 1 | 0 | 54 |
| Stealth | 4 | 11 | 51 | 13 | 0 | 64 |
| Defense Impairment | 4 | 2 | 9 | 3 | 0 | 19 |
| Credential Access | 2 | 1 | 31 | 2 | 0 | 23 |
| Discovery | 0 | 0 | 37 | 1 | 0 | 4 |
| Lateral Movement | 2 | 2 | 6 | 0 | 0 | 9 |
| Collection | 0 | 4 | 22 | 1 | 0 | 5 |
| Command and Control | 0 | 2 | 23 | 20 | 0 | 0 |
| Exfiltration | 0 | 2 | 13 | 2 | 0 | 1 |
| Impact | 5 | 2 | 17 | 6 | 0 | 0 |
| Every row, once | 37 | 40 | 223 | 57 | 0 | 172 |

**Linux**

| Tactic | refused | told | partial | none | not built | n/a |
|---|---|---|---|---|---|---|
| Initial Access | 0 | 0 | 14 | 6 | 0 | 1 |
| Execution | 6 | 1 | 16 | 4 | 0 | 27 |
| Persistence | 12 | 15 | 20 | 0 | 0 | 52 |
| Privilege Escalation | 11 | 10 | 12 | 0 | 0 | 56 |
| Stealth | 2 | 11 | 61 | 9 | 0 | 60 |
| Defense Impairment | 0 | 6 | 7 | 2 | 0 | 22 |
| Credential Access | 0 | 5 | 32 | 1 | 0 | 21 |
| Discovery | 0 | 1 | 37 | 0 | 0 | 4 |
| Lateral Movement | 2 | 2 | 7 | 0 | 0 | 8 |
| Collection | 0 | 4 | 23 | 0 | 0 | 5 |
| Command and Control | 0 | 4 | 28 | 13 | 0 | 0 |
| Exfiltration | 0 | 2 | 15 | 0 | 0 | 1 |
| Impact | 4 | 1 | 20 | 5 | 0 | 0 |
| Every row, once | 22 | 47 | 248 | 39 | 0 | 173 |

**Windows**

| Tactic | refused | told | partial | none | not built | n/a |
|---|---|---|---|---|---|---|
| Every row, once | 0 | 0 | 0 | 0 | 479 | 50 |

| Count | macOS | Linux | Windows |
|---|---|---|---|
| Applicable techniques | 357 | 356 | 479 |
| Host-reachable (applicable, not pre-compromise or out of reach) | 315 | 313 | 431 |
| Tier A: a default-on setting enforces or tells, of the applicable | 247 | 284 | 0 |
| Tier B: built and host-tested, off by default or in shadow, of the applicable | 53 | 33 | 0 |
| Tier C: nothing built that a person can turn on, of the applicable | 57 | 39 | 479 |
| Tier A, of the host-reachable | 238 | 274 | 0 |
| Tier B, of the host-reachable | 48 | 23 | 0 |
| Tier C, of the host-reachable | 29 | 16 | 431 |
| Tier A as a share of the host-reachable | 75.6% | 87.5% | 0.0% |
| Tiers A and B as a share of the host-reachable | 90.8% | 94.9% | 0.0% |
| Tiers A and B as a share of the applicable | 84.0% | 89.0% | 0.0% |
| Windows, tables only: rows with a decision table that is built and host-tested, wired to nothing and never run on Windows, in no tier | | | 50 |

By priority the 529 rows are 71 P1, 188 P2 and 270 P3. By reach, 328 are in model, 153 need behaviour, 33 are pre-compromise and 15 are out of reach.

## Where the coverage is thin

Many `partial` rows rest on one narrow mechanism:

- **A new address told (R-023)** is all that 34 rows on macOS and 44 on Linux have. It says where a session connected, what kind of service a well-known port or, on Linux, a well-known name makes plain and, past a limit, how much was sent, not what was done there.
- **A command told by its name or form (R-103)** is all that 47 rows on macOS and 48 on Linux have. The same act by another tool, or inside a program, is not told; nor, on Linux, is a renamed copy.
- **The analyser’s detectors** are all that 47 rows on macOS and 42 on Linux have. On macOS the analyser is off by default. On Linux one detector, a burst of commands that look round the machine, is told on a new install; the others write only to a file that root reads.

## What is strong

- **Start-up places.** R-013 refuses a session the usual places that run code later, and R-017 the tools that schedule it: scheduled jobs, launch agents and daemons, systemd units, shell profiles and SSH authorised keys, among others.
- **Credential files.** A session is refused the named files by any name, hard link or inode. The rows stay `partial` because each rule is a finite list.
- **Guard itself and the step to root.** R-008 refuses changes to Guard. R-027 on Linux, and R-042 and R-043 on macOS, refuse the usual ways to root.
- **Records.** R-044 refuses a session the writing of shell histories, system logs and login records.

A verdict depends on where a process came from and what it touches, not on what its code looks like. So a technique nobody has named yet meets the same refusal where it reaches for a protected place.

## The gaps that matter most

**Credential theft.** A store no rule names is not judged: a browser Guard does not know, or a private key kept outside `~/.ssh` and `~/.gnupg`, which scripts alone are refused, and only by a few names. Agents read `.env` files and shell history by design. On macOS, what a program asks the Keychain for itself is not seen. A credential’s own tool can still be made to act.

**Persistence.** On Linux an extension that a Chromium profile’s settings point to is not named, though a change to those settings by another program is told. A system package’s scripts run as root outside every session; on macOS the run that has them installed is refused to a script and told of an agent. Also on macOS, a login item that a program adds by asking the system itself is not told.

**Guard’s boundary.** On macOS, work that a system daemon does for a session runs outside it; the usual ways of asking are refused or told. On Linux, attaching to another process is refused only with `--attach`, which is off by default, and otherwise left to the kernel’s own setting. Another program can draw a window that looks like Guard’s prompt.

**Lateral movement.** A session’s `ssh` may sign in to other hosts through the SSH agent. Each session’s first sign-in to each host key is told, never refused (R-039), but for a code forge the account has used before.

**Command and control, and exfiltration.** By default a connection is told, not refused, on both systems. Guard reads no traffic, so how a channel is disguised, encoded or encrypted is `none` on both, and so are network floods. A large amount sent is told past a limit; on Linux that covers TCP alone.

## What is out of reach

**Fifteen rows** need the kernel, firmware, hardware or a flaw in code outside the session. Guard can only keep some of the steps that lead there refused, such as a write to a disk’s device or to the boot loader’s settings and files on Linux.

**Thirty-three rows** happen before code runs on the machine, such as phishing or a compromised supplier. A compromised dependency’s install and build scripts are sessions by default. Its code that the person’s own program loads later is not.

**By design,** a harmful file, link or command that the person runs themselves is outside the boundary.

## Two rules in detail

### What counts as a device (R-102)

On Linux:

- **capture**, told by default: an input device (character major 13, `event*`, `mice` and `js*`), a framebuffer (29), a video4linux device (81), a sound device (116), and the miscellaneous major 10’s `uinput` (minor 223) and `uhid` (239), which inject input. Ordinary programs open these too, which is why they are told and not refused.
- **raw**, refused for an open for writing and told for a read by default: any block device, the memory major 1’s `/dev/mem`, `/dev/kmem` and `/dev/port` (minors 1, 2 and 4), every SCSI generic node, `/dev/sg*` (SCSI generic’s major 21), and NVMe’s controller and generic namespace nodes, `/dev/nvme0` and `/dev/ng0n1`. NVMe’s majors are not fixed, so the daemon reads them once, under the names `nvme` and `nvme-generic`, from `/proc/devices` when it starts; if the file cannot be read, or the driver is loaded later, those nodes are not judged until the daemon starts again.

On macOS:

- **packet**, told for an agent and refused to a script: `/dev/bpf*`, or a character device of major 23.
- **raw**, refused for an open for writing: any block device, a character device of major 1, and `/dev/disk*` and `/dev/rdisk*` by name. So that `hdiutil` and `diskutil image` work, Apple’s own programs that write a disk image are let through where they are not root, when macOS keeps every real disk from them, and as root only the format `hdiutil create` starts. A read is not judged.

### What the limit on bulk changes leaves out (R-014)

`guard coverage` says the same of a running Guard:

- a file of yours that already had a second name where changes are not counted, as in the project, a hidden top-level folder, a dependency or build folder or outside every home, changed through that name, is not counted;
- a folder renamed out of your files is one change, its files counted only as each is changed after, where macOS counts them all at the rename;
- an rm of a home folder is not refused before it starts where rm opens no shared library, as musl’s BusyBox;
- a project marker a session makes beside a build folder of yours stops the counting below it, as on macOS;
- a script’s root not yet moved into its session, as one linked statically, is counted with the session its cgroup is in, and a CI step’s own commands, which no cgroup holds, are not counted by the programs;
- a process a window holds whose session’s cgroup is not made yet is not counted;
- a session whose root changes folder before guardd-linux reads it has that folder for its project;
- an agent or a CI step started in a home folder has no project, so its opens for writing alone are counted, and are told and never refused; a script inside its session is refused past the limit at those opens, and its removals, renames, truncations and hard links by path are not counted;
- an open for writing in a home outside /home and /root, through a mount in a session’s own namespace, or answered by the late path is not counted by guardd-linux;
- a file on a file system mounted inside a home is counted at an open for writing but not by the programs;
- a descriptor open for writing that a session did not open itself, as one inherited from the shell that started it, is not counted;
- while guardd-linux is stopped, a session made then is not counted;
- a project folder removed and its number given to another folder while the session lives is taken for the project.

## Keeping the map up to date

A row moves only where the rule, and a host test that fails without it, are in the tree. To change a rule’s reach or default:

1. Edit its rows in `attack-coverage-rules.tsv` and the rows it affects in `attack-coverage.tsv`.
2. Run `python3 -I scripts/attack-count.py`. It refuses a status that its mechanisms contradict, a rule the rules file lacks, and a priority the rule above does not give.
3. Put its tables here, in [Where each system stands](where-each-os-stands.md) and in the README, then run `sh scripts/test-attack-count.sh`.

`cargo test -p analyse` and `cargo test -p policy` also read the map. A technique new to Windows needs its ID in a group of `scripts/windows-rows.py`.

The technique names and identifiers are MITRE’s, used with its permission; [NOTICE](../NOTICE) has the terms.
