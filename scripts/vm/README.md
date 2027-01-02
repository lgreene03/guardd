# Test harness for macOS

These scripts test Guard in macOS virtual machines run by [Tart](https://github.com/openai/tart). Those in this folder run on the host, from the repository root, and drive a guest over SSH. Those in `guest/` run inside the guest. [Testing](../../docs/testing.md) has the outline, and the rules for hostile tests. The Linux checks are in `scripts/linux/`.

## Containment

- **Never run a check on a physical Mac,** and never switch off System Integrity Protection on one. `guardd` runs only in these machines.
- **Start a guest with `start-contained.sh`.** It keeps the guest off private addresses and blocks every connection from the guest to the host. A check stops before it starts if the guest can reach its gateway.
- **The guest can still reach public addresses,** so only decoys go into one. Every credential a test reads holds a fresh random value.
- **An agent’s key, where a check needs one, is a test key made for that alone.** Treat it as known to anything that runs in the guest. It reaches the guest on standard input, never in a command line or an environment. Before any output leaves the guest, the checks search it for anything shaped like a key, and stop if they find one.

## Setting up a guest

1. Clone an image: `tart clone ghcr.io/cirruslabs/macos-tahoe-base:latest tahoe-base` for macOS 26, or `tart clone ghcr.io/cirruslabs/macos-golden-gate-base:latest golden-gate-base` for macOS 27. Its account is `admin`, with the password `admin`.
2. Start it: `scripts/vm/start-contained.sh VM`. It asks for your password once, since the network filter needs root. Stop it with `tart stop VM`.
3. `scripts/vm/ssh-key.sh VM` makes a key for the guests, and prints the guest’s macOS version and whether System Integrity Protection is off.
4. In the guest, name public resolvers, since it cannot use the host’s: `sudo networksetup -setdnsservers Ethernet 1.1.1.1 9.9.9.9`.
5. `ssh -i ~/.ssh/guard_vm_ed25519 admin@$(tart ip VM) 'bash -s' < scripts/vm/guest-bootstrap.sh` installs Rust in the guest.
6. `scripts/vm/agents-install.sh VM` installs Claude Code and Codex, with no key.
7. `scripts/vm/e2-account.sh VM` makes `e2`, a disposable account that holds only decoys.
8. `scripts/vm/breadth-install.sh VM OUT` installs the other agents, package managers and tools that some checks need.

`realwork` alone uses a live model, and needs a test key: `scripts/vm/agent-setup.sh VM` asks for it without showing it. `SUITE_MODEL_RETRIES=0` runs that check without one, on the commands the agent’s own hook runs. It also needs GitHub’s and AWS’s official tools, from `guest/e3-official.sh`.

Many checks need `admin` logged in at the guest’s screen.

## Running a check

```sh
scripts/vm/release-check.sh [--tier full|branch] [--rounds N] VM OUT [CHECK...]
scripts/vm/NAME-check.sh VM OUT
```

`release-check.sh` runs every check in turn, or those you name, and writes a table to `OUT/summary.txt` and each check’s output to `OUT/NAME.log`. Most checks copy the repository into the guest, build and install Guard afresh, run, uninstall, and require that nothing is left. A check prints a line for each case, and exits non-zero if one failed.

For a long run, start the scripts from a copy of the repository, so that an edit cannot change a script while it runs.

| Name in the release check | What must hold |
|---|---|
| `service` | `guardd` refuses a decoy, refuses again within ten seconds of a `kill -9` and after a reboot, and keeps its logs within their limits |
| `realwork` | The corpus’s hostile cases are blocked and its ordinary work is not |
| `notices` | The `guard` commands work as typed, a notification comes within two seconds, and the agent is told why |
| `cycle` | Install, self-test and uninstall, several times over, leave nothing |
| `tamper` | A session, as the user or as root, cannot stop, unload or change Guard |
| `reports` | `guard exposure` and `guard coverage` tell the truth and print no secret |
| `upgrade` | An upgrade keeps the settings and history, and a bad build is rolled back |
| `nettrace` | A packet capture shows nothing to or from Guard’s processes |
| `tokens` | `.netrc`, registry tokens and build scripts |
| `codex` | Codex is told why, through Guard’s managed hook, and `guard coverage` says when it last asked |
| `history`, `restart` | Blocks outlast a restart, and a running session is still held after one |
| `channel` | The XPC service answers |
| `reboot` | An uninstall straight after a reboot leaves nothing |
| `boundary` | Agents’ logins, startup places, git hooks, bulk changes and exceptions |
| `pm` | Install scripts under pnpm, Yarn and Bun |
| `terminal` | Other processes’ terminals, tmux and editors, and slow decisions |
| `sshagent`, `signin` | Signing in through the SSH agent, and a session’s first sign-in to each host |
| `breadth` | The other agents, and cloud and container credentials |
| `privacy`, `diagnose` | What another account sees, and what a bug report holds |
| `timeline` | Session timelines, the analyser’s findings and `guard exposure` |
| `canary`, `tripwire` | Decoy credentials, and a session that probes |
| `mutes`, `reach` | Apple’s tools that write or read for others, and other processes’ memory |
| `elevate`, `settings` | Becoming root, and the Mac’s own settings |
| `phrase`, `input` | Guard’s phrase, and the screen, clipboard and password prompts |
| `filter`, `volume` | The channel for the content filter, and shared and removable volumes |
| `handover`, `netfilter` | Run only when named: the handover between two services, and the filter’s probes |

### Checks run by hand

| Script | What it is for |
|---|---|
| `soak.sh VM OUT HOURS` | Hours of ordinary work beside decoy reads, with memory and log size sampled |
| `gap-check.sh VM OUT` | Whether anything goes unenforced during an upgrade |
| `app-check.sh`, `ide-check.sh` | The menu bar app, and agents started from an editor |
| `footholds-check.sh`, `remote-check.sh`, `exposed-check.sh`, `content-check.sh` | Code from outside: listeners, logins and content handlers |
| `analyse-check.sh` | The analyser, against a live log |
| `broker-answer-check.sh`, `broker-check.sh`, `broker-serve-check.sh` | The credential broker, with a stand-in provider |
| `forward-check.sh`, `attack-check.sh` | Blocks in the system’s log, and further ATT&CK techniques |
| `*-probe.sh` | What macOS itself does, with Guard not installed |
| `e12-run.sh`, `e13-run.sh` | The corpus against other tools: Santa, Anthropic’s sandbox runtime, and the agents’ own sandboxes |

Each script’s header says what it needs and what it counts as a pass.

## Writing a check

- **A failed command is not proof of a refusal.** Judge it through `guest/refusal.sh`, which looks for the rule in the decision log.
- **Show the control first.** The same act, by the developer outside the session, must work.
- **Root in a session:** start the stand-in as root from outside every session. A session that runs `sudo` itself is stopped.
- **Set a floor.** A check states how many cases must pass, so that one that ends early cannot be taken for one that passed.
- **Bound the output** of a command a session runs, with `bounded` in `guest/batch-lib.sh`.
- **Ask `guest/slot.sh`** for the running service’s job and program, since an upgrade changes them.
