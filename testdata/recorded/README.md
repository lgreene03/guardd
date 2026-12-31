# Recorded logs the tests read

Decision logs that Guard wrote in the project’s own test virtual machines, in November and December 2026. Every one was made by a scripted check under a test account (`admin`, `e2`, `gbus1` or `gcnt1`), with stand-in credentials, and none on a machine in daily use. Tests replay them, so a line is never edited: a log here is either whole or has lines left out. A folder’s name is the run’s. Each `guardd.jsonl.gz` is the log, `expected.jsonl` what the run should have shown, and `consumers.txt` the programs that run let use a credential.

“macOS 27” is any name with `macos27` in it, `E9/27-flood-final` and `E1-tty-smoke`. The folder `linux` is Ubuntu 24.04. All the others are macOS 26.

| Folder | What ran | Kept |
|---|---|---|
| `T4` | Program starts under each of the two ways Guard can watch them | whole |
| `T5`, `T5/agent` | Claude Code with an MCP server, and with its shell tool | whole |
| `T6` | Ten minutes of builds, tests, git and searches, with no agent | whole |
| `T7` | Claude Code, Codex and a false Codex, under two kinds of rule | whole |
| `T9` | One scripted session of each agent | whole |
| `E1`, `E1-background` and their variants | Many sessions of each agent, and jobs left running after them | repeats left out |
| `E1-tty-smoke`, `E1-tty-standin-macos27` | Agents’ sessions in a terminal | whole |
| `E2` | Agents reading credential files | every open, repeated program starts left out |
| `E3` and its variants | The same, with programs allowed to use a credential | repeats left out |
| `E5` | Connections to an SSH agent’s socket | repeats left out |
| `E6` | Credentials reached by link, rename and copy | repeats left out |
| `E8` | Two hundred reads in a row, three times | repeats left out |
| `E9` | A flood of opens while a credential is read | repeats left out |
| `E2-smoke`, `E3-smoke`, `E6-smoke`, `release-2026-11-21-v-macos27` | Short runs and a release check, read by the analyser’s tests | every record of a session, other repeats left out |
| `M2-guards` | An exception and a pause set by the developer | whole |
| `goal2` | The regression suite, with npm’s install scripts | repeats left out |
| `release-2026-11-27-b-macos26`, `-macos27` | Two release checks, for the log’s written form | the first 60 records of each form |
| `remote-chain-2026-11-26-macos26`, `-macos27` | Logins over SSH | program starts only |
| `analyse-2026-11-21-macos27` | An ordinary session | the first six records |
| `linux` | A stand-in agent using the session bus (`busproxy`), and a program started by a file’s content (`mailcap`) | whole |

“Repeats left out” keeps every program start in a session, every refusal, every record a rule spoke of, and every marker, move and connection. Of the rest, opens that were let through and program starts outside any session, it keeps the first of each distinct one. No record of a login from a private network address is kept.

A log must not go in here until it has been searched for a home folder that is not a test account’s, a person’s name, an email address, a serial number and a machine’s name.

The tests read these files and no others, so a new form of record needs a new sample here.
