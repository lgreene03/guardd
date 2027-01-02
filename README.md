# Guard

**Guard stops AI coding agents and package install scripts from reading your credentials.** It is a working prototype for macOS and Ubuntu, written in Rust.

<img src="docs/images/blocked-read.png" width="260" alt="Guard’s notice on a Mac: Claude Code was stopped reading your AWS credentials. Nothing was read. It tried to read ~/.aws/credentials, using cat.">

It puts a boundary round code that runs with your access but that you did not start. An AI coding agent, or the install script of a package, runs as you and can open every file you can. Guard follows which program started which, and refuses such code the things it has no reason to touch, your credentials first among them. What you type in your own terminal is not judged, except that the install and build scripts packages bring are held there too.

**Guard is in development and not ready for general use.** There is no release and no download. There is no signed build for macOS: it needs an entitlement from Apple that has not been requested, so it runs only with System Integrity Protection off, in a throwaway virtual machine. Never switch that off on a Mac you use. On Linux it is a preview for Ubuntu 24.04. It has run in virtual machines, and on nobody’s everyday machine. How often it stops real work or raises a false alarm has not been measured.

## How the boundary works

A background program that runs as root hears from the operating system when a program starts and when it opens a file. An agent it recognises, or an install script, opens a **session**, and every program started from there belongs to it, whatever it is renamed to. Fixed rules decide what a session may do. Each act is refused, allowed and told to you, or let pass without a word. No AI model takes part in a decision. An optional analyser, off to one side, can ask a model that runs on your own machine about unusual activity; it can only tell you, never refuse or allow. Guard does not judge what code looks like, so a new technique is met as a known one is, where it reaches for something Guard protects. [How Guard works](docs/guide/how-it-works.md) says more.

Real attacks have used install scripts and agents to take keys and tokens from developers’ files, among them [the s1ngularity attack on npm](https://wiz.io/blog/s1ngularity-supply-chain-attack).

## What it does today

By default, inside a session, Guard:

- **refuses:**
  - reading credential files, SSH keys and other agents’ logins;
  - writing to startup items and shell profiles;
  - `sudo` and the other usual ways of becoming root (on Linux an agent that may use Docker can still become root through it, and you are only told);
  - stopping or changing Guard (on Linux a session that is already root still can, in some ways);
  - deleting or rewriting many files outside the project at once, and an `rm` of a whole home folder;
- **tells** you of a change to an editor’s settings or a git hook in the project, a session’s first connection to a server, and, on Linux, a burst of commands that look round the machine;
- **lets a credential’s own tool work** where it can tell that tool from an impostor, such as `git`, `ssh` through your agent, and on macOS GitHub’s own `gh` and Amazon’s own `aws`.

You see each refusal as a notification and in `guard log`, and you can allow one file for a while. Guard gives Claude Code and Codex a hook that tells them why; `guard coverage` says when it last ran, since an agent’s other settings [can leave it out](docs/guide/limits.md#things-it-does-only-in-part).

| | macOS | Linux |
|---|---|---|
| Where it runs | Test machines on macOS 26.6.2 and 27.2, System Integrity Protection off | Ubuntu 24.04 alone, as a preview |
| Agents held | Claude Code, Codex, Gemini CLI, Cursor’s command-line agent, GitHub Copilot CLI, OpenCode, Aider, Kiro CLI, Cline’s CLI, OpenClaw | The same |
| Connections | Told. The filter that could refuse them has never been activated | Told; refused only if you set it so |
| Programs that other machines reach | Told: what a remote login starts, or a program that other machines can connect to | Told for a program that other machines can connect to; a remote login only if you ask |

Nothing runs on Windows yet. Kubernetes nodes have a design. CI runners have a [design with much of it built](docs/design/ci.md), never run on GitHub’s own runners.

Measured against the MITRE ATT&CK techniques that apply to each system, **most of the coverage is partial**:

| Techniques | Refused | Told | Partial | Nothing |
|---|---|---|---|---|
| macOS, of 357 | 37 | 40 | 223 | 57 |
| Linux, of 356 | 22 | 47 | 248 | 39 |

Refused and told mean that the usual ways to do it are, and each row names what is left. Partial means that only some of them are. The counts take in a technique with anything built against it, however little, and with settings that are off by default. They are not a share of attacks stopped. [Where each system stands](docs/where-each-os-stands.md) says what the counts hold, what is built in each area, and what has run in a virtual machine or on the host alone.

## What it does not do

- **It is not an antivirus.** It recognises no malicious code, and a harmful program you start yourself is outside it.
- **It does not close misuse through a tool.** An agent can still ask `git`, `gh` or `aws` to act with your login, and some will print it.
- **It does not keep your source code in.** On a new install a session may connect anywhere, and you are told.
- **It does not hold an agent it does not recognise.**
- **It cannot stop** a flaw in the kernel, root outside every session, or an exploit that stays inside the program it took.
- **It does not follow work handed to something else.** On a Mac an agent can ask another app, or `launchd`, the system’s own starter of programs, to run something, and what they start is outside the session. The usual ways are refused or told; a program written to speak to `launchd` directly is neither.
- **It does not hold what Docker does for an agent.** On a Mac a container can read the folders Docker shares, often your whole home. On both systems you are told that an agent went to Docker, and not what the container did.
- **It has gaps after a crash:** about a tenth of a second on Linux. On a Mac it answers again within about a second, but sessions already running are judged as your own programs until it has found them again: about one and a half seconds in all when measured, and at most a few seconds more.

[What Guard does not protect against](docs/guide/limits.md) is the plain list; the [security model](docs/security-model.md) has every known limit.

## Trying it

Use a virtual machine, or for Linux a machine you can spare. On Ubuntu 24.04, follow [Installing on Linux](docs/guide/install-linux.md); this says what your machine lacks and changes nothing:

```sh
sh packaging/linux/guard-setup.sh check
```

On macOS, follow [Installing on macOS](docs/guide/install-macos.md), with [scripts/vm/README.md](scripts/vm/README.md) for a contained virtual machine. [Removing Guard](docs/guide/remove.md) is worth reading first.

To test the code without installing anything:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

`cargo test --workspace` never creates an Endpoint Security client, so it is safe to run on any Mac.

## How this was built

Guard is one developer’s project, built with AI coding tools, mostly Claude Code. The developer chose the problem, the boundary, what it may refuse and what to build next. AI agents wrote most of the code, tests and pages under that direction.

“Independent review” in these pages means a separate AI agent that was given the change and not its author’s conclusions, unless a page says otherwise. No outside person or firm has audited Guard. What stands behind a claim is a test or a virtual machine check that you can run again, and [Testing](docs/testing.md) says how to repeat them.

## Where to read more

- **To use it:** the [guide](docs/guide/index.md), with its list of [commands](docs/guide/commands.md) and settings.
- **To judge it:** the [threat model in two pages](docs/threat-model.md), the full [security model](docs/security-model.md), [what Guard records](docs/privacy.md), and [coverage technique by technique](docs/attack-coverage.md).
- **To work on it:** [CONTRIBUTING.md](CONTRIBUTING.md), the [architecture](docs/architecture.md), [testing](docs/testing.md) and [packaging](packaging/README.md).
- **Where it is going:** the [roadmap](docs/roadmap.md).

## Security and licence

[SECURITY.md](SECURITY.md) says how to report a suspected vulnerability in private. Please do not describe one in a public issue.

Guard is licensed under either the [MIT licence](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), whichever you choose. The ATT&CK names in the coverage tables are MITRE’s, used with its permission; [NOTICE](NOTICE) has the terms.
