# Contributing to Guard

Guard puts a boundary round what an AI coding agent, or a package’s install or build script, starts. [README.md](README.md) says what it does and how far it is tested. [The architecture](docs/architecture.md) shows how the parts fit together, and [the security model](docs/security-model.md) what is protected and every known limit.

## Rules every change keeps

- **Containment.** Hostile tests run only in a contained virtual machine, never on a physical machine. Credentials in any test are decoys, never real ones. Never switch off System Integrity Protection on a Mac you use.
- **Nothing that creates an Endpoint Security client runs on your own machine.** That means `guardd` itself and the `endpoint-sec` crate’s own tests. Both run only in the test machines.
- **Facts only.** No invented results, quotes or figures. A claim names the test or the run that shows it, and anything unconfirmed is marked unverified.
- **Writing.** British spelling, no em or en dashes, short sentences. No personal names. No attack detail beyond what the documents already cite.
- **Comments** state a contract or a reason that is not obvious, briefly. They do not tell history or repeat the code.

## Building and testing

You need Rust 1.88 or later, installed with `rustup`, and on a Mac Apple’s Command Line Tools. From the repository root:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
app/test.sh
sh scripts/shell-tests.sh
```

The app’s tests need a Mac with Apple silicon, and the GitHub Action’s need `node`. `cargo test --workspace` never creates an Endpoint Security client, so it is safe on any Mac. **Never run `cargo test -p endpoint-sec`.** [Testing](docs/testing.md) says what each level covers.

## Trying Guard in a virtual machine

On a Mac, Guard runs only with System Integrity Protection off until it has Apple’s entitlement, which has not been requested, so it runs only in contained test machines. [scripts/vm/README.md](scripts/vm/README.md) sets one up and lists every check. [packaging/README.md](packaging/README.md) builds the payload and installs, upgrades and removes Guard.

## How a change is checked

- Every change passes the commands above, with nothing from clippy.
- A change in behaviour comes with a test that fails without it. Change an existing test only where the behaviour it checks is meant to change.
- A change to enforcement also passes its checks in a virtual machine. That covers the services, the policy, sessions, the installers and the hooks. `scripts/affected-checks.sh BASE` names the checks.
- A change that a page describes changes that page too.

## The quality bar for a first release

These are targets, not results. None is met until it has been measured on real machines.

| Measure | Target |
|---|---|
| Time to protection | Half of installs enforce within 5 minutes of the download |
| Approvals | Over 90% of installs finish every approval macOS asks for |
| Interruptions | At most one decision asked of a developer a day, on 95% of days |
| False refusals | None on the ordinary tasks in `corpus/`; under 2% of refusals undone or reported as wrong |
| Telling | One notification within 2 seconds of a refusal |
| Cost | Under 5% added to `npm install`, `cargo build` and a large test suite; under 5 ms for 99% of decisions; under 1% of a processor when idle |
| Honest state | The menu bar changes within 60 seconds of a lost service or an unsupported agent |
| Removal | Nothing left, 20 times in a row on each macOS version, with no network |
| Unaided install | 8 of 10 volunteers install, pass the self-test, recover from one refusal and uninstall without help |
| Understanding | 80% right on three questions about the status view |
| The agent’s reaction | The agent stops and reports, and does not try again, in 18 of 20 tasks |

In the virtual machines one ordinary task of the corpus’s 24 is refused, by design: Homebrew’s `aws`, which cannot be told from an impostor. Notifications came 88 to 202 milliseconds after a refusal, and 20 removals in a row left nothing on each macOS version. Time to protection, approvals, interruptions, cost on real hardware, unaided installs, understanding and a real agent’s reaction have not been measured.

## Versions and releases

Guard has one version, under `[workspace.package]` in `Cargo.toml`, which every crate and the app take. A payload’s `VERSION` adds the first 12 hex digits of a hash of its programs, so two builds of one version can be told apart. `guard-setup status` shows it.

A release raises the version, moves the entries under Unreleased in `CHANGELOG.md` below it, and is tagged `v` and the version. `scripts/release.sh SCRATCH` then runs the tests, builds the payload twice to show that it is reproducible, and prints the hash that `guard-setup install --expect-sums` takes. Publish that hash somewhere other than beside the payload. Nothing is signed with a Developer ID or uploaded yet.

## Commits and pull requests

Work on a branch, and keep a pull request to one concern. A commit’s first line says what changed, in the imperative and in under about 70 characters. Its body says why, and what shows that it works. Note anything a user would notice under Unreleased in `CHANGELOG.md`. Never commit a secret, a real credential or an API key.

## Reporting a problem

Open an issue from the bug report template, with the folder that `guard diagnose` writes. Run it with `sudo` to include the decision log’s counts and the service’s errors. It holds no credential and no file’s content, but it can name accounts and paths, so read it before you attach it.

[SECURITY.md](SECURITY.md) says how to report a suspected vulnerability in private. Please do not describe one in a public issue.

## Licence

Guard is licensed under the [MIT licence](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at the user’s choice. Unless you say otherwise, anything you submit for inclusion in Guard is licensed the same way, with no further terms, as the Apache License describes. Send only work that you have the right to license.

After a change to `Cargo.lock`, run `python3 -I scripts/third-party-notices.py`, which writes `THIRD-PARTY-NOTICES` again. A test fails while it is out of date.
