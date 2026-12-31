# Guard on Windows

**Built, and host-tested only:** the tables that decide (`crates/policy/src/win/`), who a process belongs to (`crates/lineage/src/win.rs`), the words Guard would use (`crates/guard/src/windows.rs`), and the core of an observer over a made-up Windows (`crates/windows-client`).

**Run on Windows:** nothing. There is no program to run, no service, no installer option and no `guard` command for Windows. The code that would call Windows is described in `crates/windows-client/src/real.rs` and not written. None of the probes has run.

**Only designed:** the driver, the sessions Guard starts in a restricted token, and everything about signing and shipping. What Windows reports, and every fact about it here, is unverified until the probes have run.

## Two versions

**The first version runs in user mode only.** It records what each session does, tells the developer after the act, and stops a whole session that touches a decoy credential. It refuses only inside a session that Guard started itself, where Windows’ own access check holds the token Guard gave it. It cannot refuse anything in a session it did not start, and must never say that it did.

**The second needs a kernel driver,** which Microsoft must sign. A driver can see each process start, hold it, and refuse a file, a registry key, a pipe, a handle or a connection, for every session. It would decide from tables the service fills, never wait for the service, and refuse when the service is down. It is not built.

Both could work together: a service that acts for a session Guard started may carry that session’s mark in its token (unverified).

## What the observer’s core does

**It finds a session** in four ways: a program Guard started; an install script, by npm’s chain alone; a coding agent, which is Claude Code alone today; and, where the setting `remote_logons` is on, a sign-in from another machine. That setting is off by default. A process may name a parent that did not create it: it is then held by the stricter of the two sessions.

**It claims no more than it read back.** It says “refused” only where all of these hold: Guard started the session; the job, the restricted token and the access list read back from Windows; no process is outside the job; none is elevated; the audit policy is on; and no events were lost. Windows must also report the act denied, at a place the access list names. The same act done there is a hole, and is told as one. In an elevated session, or once events are lost, Guard says it cannot vouch for the session.

**It stops a session that touches a decoy:** every process of it is suspended, by its number and its start time. Nothing in the core resumes one, so a suspended session stays so until it is ended or resumed by other means.

**It is bounded:** 65,536 live processes, 4,096 sessions, 64 decoys. Past the first it counts itself blind.

A process outside every session is never told, recorded or acted on.

## What the tables decide

For a process in a session, a table says what a run of each system tool comes to, by its verb and by how far the session is trusted:

| What the line does | An agent’s session | An install or build script, a CI step | Code from outside |
|---|---|---|---|
| Sets up what runs later: services, tasks, WMI (R-017) | Refused | Refused | Refused |
| Turns off a protection: logs, the firewall, Defender, backups (R-037) | Refused | Refused | Refused |
| Reads or copies credentials, such as the SAM and SECURITY hives (R-020) | Refused | Refused | Refused |
| Makes an account or runs as another user (R-027) | Refused | Refused | Refused |
| Has a system tool built for something else run what it is given (R-050) | Told | Told for a file on this machine; refused for a URL, a share or code on the line | Refused |
| Downloads with a command line tool (R-023) | Told | Told | Refused |
| Cannot be read | Told | Refused | Refused |

“Refused” is the table’s answer. What becomes of it is the claim above: outside a session Guard started, the first version can only tell.

A handle to another process loses the rights that change it, for the rights Windows lets a driver take away (R-033). The rights that read a process stay on the handle and are told. Places, registry keys, SSH agents’ pipes and this machine’s sign-in ports have tables of their own.

**PowerShell** is the shell an agent works in on Windows, so its lines are read in two stages, as PowerShell reads them. First comes the host’s own command line, with every short form of a parameter read each way it could be meant. Then comes the text, with its pipes, blocks, calls, aliases and strings. A quoted string is data unless it is run. Cmdlets are judged as verbs and nouns, so that a sibling of a refused cmdlet is refused with it. `Stop-Process` is not refused: an agent ends its own processes as ordinary work.

A line is unread when its command is encoded, comes from standard input, is in a script file, is built and run by `Invoke-Expression`, or is over the bounds. **That refuses an install script’s own `powershell -File build.ps1`, which some packages use.** It is the strict reading until a measured version decides, and it is a cost.

## Limits

**Of Windows itself**

1. **Services that act for a caller are the largest gap.** A session can ask Task Scheduler, WMI, the service manager or a COM server, over local RPC, to start a program. No documented filter reaches that (unverified), and what starts is outside the session unless the session is named as its parent. No table names an RPC endpoint.
2. An elevated session is beyond the claim. Microsoft holds administrators to be trusted, and Guard cannot protect itself from one. A protected service needs an early-launch driver of the kind made for antimalware, which Guard is not.
3. Windows’ credential store and its data protection answer any process of the account. Git Credential Manager and Docker keep credentials there by default, so a session can read those.
4. A driver would not see messages between windows, such as Pageant’s older way of being asked, nor judge a file handle that was opened outside the session and passed in.
5. The inside of WSL 2 is not seen. What it reads of Windows’ files is WSL’s server’s, not the session’s (unverified).
6. A Dev Drive is outside a driver’s sight until it is named there. What it sees on this machine’s own shares and shadow copies waits for a probe.
7. Where another filter puts an operation on a worker thread, the stricter answer would be used; this is not proven.
8. A restricted token holds only what Guard launched, never an install script the developer’s own `npm` runs.
9. An exploit inside a process, and anything before Guard’s driver loads, is not stopped, as on every system.

**Of what is built**

10. Install scripts of pnpm, Yarn, corepack and Bun, and every agent but Claude Code, are in no session. npm’s `script-shell` setting is not read; whether it reaches install scripts is unverified.
11. No program is let through to its own credential yet, so `aws.exe` reading its own file is told or refused like any other.
12. A service whose name holds a backslash is counted and not judged.
13. A process whose creator’s start never arrives is counted as outside every session.

**Of the reading of command lines**

14. Not seen: a name built by a variable, `-f` or `-join`; a call through .NET or COM; `Get-Command -Verb -Noun`; a function the line defines; an alias from a profile.
15. `dotnet msbuild` and the `curl` that comes with Git for Windows are not in the table.
16. A look-alike letter or a zero-width character splits a name, and a `javascript:` string behind a space that is not plain ASCII is not read as code.
17. MSBuild reads `Directory.Build.rsp` and `MSBuild.rsp` though no line names them (unverified).
18. A script run through `cmd` is judged by each program it starts, not by `cmd`. The prompt that `netsh interface` and its like open is not judged.
19. The host tests show that the functions do what they say with the text they are given. They do not show that Windows gives that text. The facts about each tool are from Microsoft’s pages and from knowledge; none was tried on Windows.

## What is needed next

Windows comes after macOS and Linux. It begins with probes that need no driver: whether a restricted token and its refusals pass to child processes, and what Task Scheduler, WMI, the credential store and the rest do for such a caller. The code names the probes P-W-1 to P-W-12.

They need a contained Windows 11 virtual machine, and an x64 machine for x64 drivers and memory integrity. To ship a driver takes an extended validation certificate, Microsoft’s developer account, and an altitude, the driver’s place among file system filters, which Microsoft gives only to a product that ships publicly. Windows Server has a route of its own, through Microsoft’s hardware lab kit.
