# Where each system stands

The limits of each rule are in the [security model](security-model.md).

| | macOS | Linux | Windows | Kubernetes node |
|---|---|---|---|---|
| State | Runs in test machines alone, on macOS 26 and 27 | A preview for Ubuntu 24.04 | Decision tables and an observer’s core, never run on Windows | A design |
| What stands in the way | Apple’s Endpoint Security entitlement, which has not been requested. Without it Guard needs System Integrity Protection off | It has run in virtual machines, and on nobody’s everyday machine | No program, service or installer | Nothing is built |

No outside person or firm has audited Guard.

## What is built, by area

“VM” is shown in a virtual machine, “host” tested on the development machine alone.

| Area | macOS | Linux | Windows |
|---|---|---|---|
| Credential files, by place, name and identity; SSH keys; agents’ own logins | VM | VM | Tables, host |
| The SSH agent: only `ssh` may use it, to sign in. A session’s first sign-in to each host is told, code forges apart | VM for a new host key, host for a known one | VM for a new host key, host for a known one. Keys in another agent, such as the desktop’s, are not covered | A table, host |
| Startup items, shell profiles and programs on the PATH | VM | VM | Tables, host |
| A file named like one of Guard’s own commands | Host | Host | No |
| Guard itself, and becoming root | VM | VM. Sockets as good as root, such as Docker’s, are told by default | A table, host |
| Bulk changes outside the project | VM | VM, in part | Designed |
| Records, such as shell history and logs; disguised names | VM, but for login records, the audit log’s files and Mail’s own folder | VM for shell histories; host for logs, login records and mail | No |
| Capture of the screen, clipboard and devices | VM, by known programs. A tap on key presses is not seen | VM, with stand-in servers and devices | No |
| Removable and shared volumes | VM | VM | No |
| Other processes’ terminals and memory | VM | VM. The programs for attaching and signals are off by default | Designed |
| Decoy credentials and the tripwire | VM | VM | In the observer’s core, host |
| Code from outside: remote logins and exposed listeners | VM, told on a new install | VM. Exposed listeners are told; remote logins are off by default | Designed |
| CI steps kept from each other’s secrets | No | VM, with a stand-in for GitHub’s runner | No |
| Connections | VM, told by default. The filter that could refuse them is not installed: host | VM, told by default, refused only when set so | Sign-in ports in a table, host |
| Short-lived credentials from a broker | VM, with a stand-in provider, off by default | No | No |
| The analyser, which only tells | Its detectors: host. Off by default | VM. One detector is told on a new install, the rest write to a file that root reads | No |
| An upgrade with nothing unenforced | VM. An upgrade from a build too old to hand over leaves a gap of a few seconds | VM. A stand-in refuses sessions’ file opens while the daemon restarts | No |

On a Kubernetes node, the design covers credentials, startup places, code from outside and build pods. Guard on Linux already names a node’s own secret files, for sessions on the machine itself.

## What the runs covered

- **macOS:** versions 26.6.2 and 27.2, with System Integrity Protection off, on Apple silicon alone.
- **Linux:** Ubuntu 24.04 on arm64 with kernel 7.0. An earlier release check also ran on kernel 6.8, and most newer checks have not. On x86_64 the crates’ tests, the BPF programs, two of the daemon’s checks and the package have run on GitHub’s hosted machine; the full release check has not.
- **Agents:** stand-ins and, for some checks, real agents without a live model. The long runs use no live model. Kiro CLI, Cline’s CLI and OpenClaw on both systems, and Cursor’s agent, Copilot CLI, OpenCode and Aider on Linux, are shown on the host alone.
- **Not measured:** how often Guard stops real work or raises a false alarm, and what it costs on real hardware. In the macOS test machines, half of all decisions took 43 microseconds or less on version 26, and 39 on version 27.

The system each rule was shown on in a virtual machine, or `none`, is in [attack-coverage-rules.tsv](attack-coverage-rules.tsv). [Testing](testing.md) says how to repeat the runs.

## Built, and shown on the host alone

- **macOS:** changes to installed applications, to shared libraries and to what the Dock holds (R-013); a package a session has installed (R-018); a system program’s copy signed again under another name, and a signature that is not valid (R-045); a library set to be loaded into a program (R-103); packet devices (R-102); how much a session sends (R-023); one saved password asked for with `security` (R-020); another application’s helper that runs as root, and a container engine’s socket (R-018); the analyser’s detectors, alerts and request to pause a session; mail and text messages (R-100); Time Machine’s tool and snapshots (R-006).
- **Linux:** an agent started in a home folder (R-014); most of the administrator’s settings among R-013’s places; the machine’s own secrets at their real paths (R-101); the analyser’s request to pause a session.

## ATT&CK counts

These come from `scripts/attack-count.py`. [ATT&CK coverage](attack-coverage.md) says what the words and tiers mean, and where the coverage is thin. **They are not a share of attacks stopped:** a technique counts here with anything built against it, however little.

| Count | macOS | Linux | Windows |
|---|---|---|---|
| Applicable techniques | 357 | 356 | 479 |
| Host-reachable (applicable, not pre-compromise or out of reach) | 315 | 313 | 431 |
| Tier A: a default-on setting enforces or tells, of the applicable | 247 | 283 | 0 |
| Tier B: built and host-tested, off by default or in shadow, of the applicable | 53 | 34 | 0 |
| Tier C: nothing built that a person can turn on, of the applicable | 57 | 39 | 479 |
| Tier A, of the host-reachable | 238 | 273 | 0 |
| Tier B, of the host-reachable | 48 | 24 | 0 |
| Tier C, of the host-reachable | 29 | 16 | 431 |
| Tier A as a share of the host-reachable | 75.6% | 87.2% | 0.0% |
| Tiers A and B as a share of the host-reachable | 90.8% | 94.9% | 0.0% |
| Tiers A and B as a share of the applicable | 84.0% | 89.0% | 0.0% |

**macOS**

| Tactic | refused | told | partial | none | not built | n/a |
|---|---|---|---|---|---|---|
| Every row, once | 37 | 35 | 228 | 57 | 0 | 172 |

**Linux**

| Tactic | refused | told | partial | none | not built | n/a |
|---|---|---|---|---|---|---|
| Every row, once | 22 | 34 | 261 | 39 | 0 | 173 |

Only 72 of the 300 techniques with something built on macOS, and 56 of the 317 on Linux, are refused or told in their usual forms. The rest are partial. Three of those on macOS (T1037.004, T1037.005 and T1546.014) are start-up mechanisms macOS 26 no longer runs.
