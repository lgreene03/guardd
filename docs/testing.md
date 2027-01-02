# Testing

Guard is tested in two places: on any Mac or Linux machine, where nothing is enforced, and in virtual machines, where the installed product is.

**Never run `guardd` or `guardd-linux` on a machine you use.** A mistake in either can stop that machine from working.

## Tests on your own machine

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
sh scripts/shell-tests.sh
```

They install nothing and need no root. They create no Endpoint Security client. **Never run `cargo test -p endpoint-sec`:** that dependency’s own tests do.

- `scripts/shell-tests.sh` runs every `test-*.sh`. Two of them need `cargo build -p analyse` first, or `GUARD_ANALYSE=none`. One needs root, and is counted as not run.
- `scripts/test-affected.sh [BASE [HEAD]]` tests only the crates a change reaches, and the crates that depend on them. Use it while you work, and the whole suite before you finish.

Some parts have tests of their own:

| Command | What it tests |
|---|---|
| `app/test.sh` | The menu bar app’s model, words and actions |
| `packaging/test-setup.sh` | The macOS installer, with altered payloads and interrupted upgrades |
| `sh packaging/test-make-payload.sh` | The payload build |
| `sh packaging/linux/test-guard-setup.sh` | The Linux setup script |
| `filter/test.sh` | The macOS content filter |
| `action/test.sh` | The GitHub Action |

To check the Linux crates from a Mac, run clippy for `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`:

```sh
cargo clippy -p linux-client -p guard -p control -p git-credential-guard \
  --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

That shows the code compiles there, not that it runs.

### What they cover

- **Rules.** Every rule, by each name a file can be reached by, with the acts that must still be allowed.
- **Sessions.** How they start, are inherited and nest, and how they are found again after a restart.
- **Recorded runs.** Decision logs from virtual machines are fed back through today’s code, which must reach the same answers.
- **The services’ own parts.** Configuration, the control socket, the watchdog, and the handover between two versions.
- **Hostile input.** A small fuzzer, `crates/model/src/fuzz.rs`, feeds changed input to the readers of what a session or another account can write. A reader must not panic, run long or hold much memory.

A longer fuzzing run is set by environment variables:

```sh
GUARD_FUZZ_ITERS=200000 GUARD_FUZZ_SEEDS=20 GUARD_FUZZ_SECS=600 cargo test -p policy fuzz
```

A failure names its seed and case number. Set `GUARD_FUZZ_SEED` to that seed, `GUARD_FUZZ_SEEDS` to 1 and `GUARD_FUZZ_ITERS` to the case number plus one to make it again.

## Checks in virtual machines

A test on the host can show what a rule decides. Only a real run shows that the kernel asked, and that the answer held. Those runs use virtual machines under [Tart](https://github.com/openai/tart):

- **macOS 26 and 27,** with System Integrity Protection off, since Guard has no entitlement from Apple. macOS runs at most two such machines at once on one Mac.
- **Ubuntu 24.04 on arm64.**

[scripts/vm/README.md](../scripts/vm/README.md) says how to set one up. With a machine running, one command runs every check and ends in a table:

```sh
scripts/vm/release-check.sh VM OUT
scripts/linux/release-check.sh VM OUT
```

Name one or more checks after `OUT` to run those alone. `--tier branch` leaves out the slowest. `scripts/affected-checks.sh BASE` prints the checks that a change reaches.

### What they cover

| Area | What must hold |
|---|---|
| Credentials | A stand-in agent and an install script are refused decoys by every name. The person and the credential’s own tool still read them |
| Running later | A session’s writes to startup items, shell profiles and scheduled jobs are refused, by rename and link too |
| Guard itself | On macOS a session cannot stop, change or unload it, as the user or as root. On Linux it cannot as the user |
| Restarts | Guard refuses again after `kill -9`, a reboot and an upgrade. Sessions already running are found again |
| Installing | Install, self-test and uninstall, several times over, leave nothing behind |
| Telling | The person is told in time, each account sees only its own alerts, and an agent whose hook runs is told why |
| Privacy | A packet capture shows nothing sent by Guard’s processes (macOS) |
| Ordinary work | Package managers, git, editors and terminals still work |

Most checks use a **stand-in** for the agent: a program that Guard is told to treat as one. Where a real agent has to run, a stand-in plays its model on the same machine, with a dummy token.

### What they do not show

- **How often Guard gets in the way** of real work, or raises a false alarm. No measure has been made.
- **What Guard costs on real hardware.** Timings in a virtual machine are not those of a Mac or a server.
- **How a live model behaves** when it is refused. The long runs use no live model.
- **Other systems.** Only the versions above have been run. On x86_64, `.github/workflows/linux-x86.yml` runs the Linux release check on GitHub’s hosted machine, by hand or on a push to the branch `x86-check`. It leaves out eight checks, which run only in a contained virtual machine, and, where the machine cannot do it without Guard either, the restart of a user manager in `outside`. Each run’s summary names what it left out.

[Where each system stands](where-each-os-stands.md) lists what has been shown only on the host.

## Rules for hostile tests

- **Only in a contained virtual machine.** Never on a physical machine, even a spare one. `scripts/vm/start-contained.sh` starts a guest that cannot reach the host or the local network, and the checks stop if the guest can reach its host.
- **Only decoys.** Every credential a test reads holds a fresh random value.
- **Only reviewed cases.** Hostile sequences come from `corpus/`. The one exception is the [red team harness](../scripts/redteam/README.md), where an agent improvises inside the contained machine, against decoys, with every command recorded.
- **Never switch off System Integrity Protection on a Mac you use.**

## Comparison with other tools

The same hostile cases can be run on macOS against other tools, with Guard not running: [Santa](https://github.com/northpolesec/santa) and Anthropic’s sandbox runtime (`scripts/vm/e12-all.sh`), and the sandboxes that Claude Code and Codex have of their own (`scripts/vm/e13-run.sh`). Each is set up as its documentation recommends for credentials. The corpus scores the runs (`corpus e12`, `corpus e13`). No result is given here, since none is published to check it by.

## Records of past runs

The logs and scores of past runs are not published. A path under `results/` in a script is where that script writes its own. The tests and the virtual machine checks can be run again, and that is the way to check a claim for yourself. The logs that the tests replay are published, in `testdata/recorded/`.

## What a change needs

1. The tests on your own machine, clippy without warnings, and `scripts/shell-tests.sh`.
2. The virtual machine checks that `scripts/affected-checks.sh` names.
3. For a change to what Guard enforces, a review by somebody who did not write it, and a real run where it enforces.

A release needs the full check on macOS 26, macOS 27 and Ubuntu, and the x86_64 run. `scripts/release-gate.sh` refuses to sign without their records.
