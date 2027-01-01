# Threat model, in two pages

What Guard protects, from whom, what happens when it fails, and the worst gaps known today. The [security model](security-model.md) is the long form: every rule and every known limit.

## What is protected

- **Credentials in files:** cloud keys, package registry tokens, SSH private keys, browser logins and cookies, and coding agents’ own logins.
- **Places that run code later:** startup items, shell profiles, git hooks, scheduled jobs.
- **The step up to root:** `sudo` and the other usual ways.
- **Files outside the project,** against being deleted or rewritten in bulk.
- **Guard itself:** its programs, settings, logs and processes.

## From whom

Code that runs with the developer’s access but on behalf of something else:

- commands an AI coding agent runs, after a web page, an issue or a tool’s output has misled it;
- a package’s install or build script, whoever started the install.

Guard assumes such code is hostile, knows Guard is there, and will rename things, use the SSH agent or try to switch Guard off.

**Out of scope:** the developer and what they start themselves, malware they run by hand included; root outside every session; a flaw in the kernel; physical access. A tool that also refused the developer would be switched off.

## Where the boundary lies

The operating system tells Guard, which runs as root, when a program starts and when a file is opened. A recognised agent or an install script opens a **session**, and each program started from it belongs to that session. Who is asking is taken from the kernel, never from what a program says of itself. Rules then decide by session, path and code signature. No AI model takes part.

On macOS the events come from Apple’s Endpoint Security. On Linux they come from fanotify, with BPF programs in the kernel for what fanotify cannot refuse.

## When it fails

| What happens | What Guard does |
|---|---|
| A decision is late | **Closed** for credentials, files that run code later, Guard’s own files and becoming root: refused from the path alone. **Open** for the rest, with no record |
| Someone floods it | The same: a flood cannot turn a refusal of a credential into an allow while Guard runs, but it can for lesser rules |
| Guard crashes | **Open** until the system starts it again: about a tenth of a second on Linux; about a second on macOS, and sessions already running are not known again until about half a second after that when measured, at most a few seconds |
| Guard is upgraded | The old one hands over to the new, on macOS after the first upgrade to this scheme; on Linux a stand-in refuses agents’ file reads meanwhile |

## The worst gaps known

1. **macOS needs Apple’s permission.** Without the Endpoint Security entitlement it runs only in a virtual machine with System Integrity Protection off.
2. **Work handed to something outside.** On macOS a program that speaks to `launchd` directly, or sends Apple Events without `osascript`, starts work that belongs to no session. The usual ways are refused or told.
3. **Misuse through a permitted tool.** An agent can ask `git`, `gh` or `aws` to act with the developer’s login, and some will print it.
4. **What leaves over the network is told, not refused,** by default on Linux and always on macOS.
5. **An agent Guard does not recognise is not held.** Recognition is by signature, known names and markers.
6. **Startup files and credentials are lists.** One that no rule names is not judged.
7. **Docker is a way round.** An agent that may use it can become root through it on Linux, and on macOS can have a container read your home, credentials included. Both are told and not refused, except on macOS an engine whose socket `ssh` holds, which is refused as an SSH connection of yours.
8. **An agent may change the instructions the next agent reads,** such as `CLAUDE.md` or `AGENTS.md`. Guard neither refuses nor tells it. An install or build script is refused it outside its own project.
9. **Code inside a permitted program** that is taken over acts as that program.
10. **Nobody outside the project has audited it,** and how often it stops real work or raises a false alarm has not been measured.
