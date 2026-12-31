# Guard’s GitHub Action

A JavaScript action with a `pre`, a `main` and a `post` that puts a CI job’s `run` steps in Guard’s sessions, using only Node’s built-in modules. [Guard in CI pipelines](../docs/design/ci.md) says what it is for, what a session is refused and what its limits are. This page says how the action works.

**It is not ready to use.** It has never run on GitHub’s runners, and it carries no Guard programs, so as it stands every run refuses to start. [A first trial on a runner](#a-first-trial-on-a-runner) says how to change that. Its code is tested on the host, and parts of it have run in an Ubuntu virtual machine with a stand-in for the runner ([How it is tested](#how-it-is-tested)).

## How a workflow would use it

```yaml
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    defaults:
      run:
        shell: /opt/guard/bin/guard-shell {0}
    steps:
      - uses: <owner>/<repository>/action@<full commit hash>
        with:
          mode: enforce
          on-block: fail
          secret-variables: DEPLOY_TOKEN SERVICE_CONN DATABASE_URL
      - uses: actions/checkout@<full commit hash>
        with:
          persist-credentials: false
      - run: npm ci
      - run: npm test
```

- The action must be the job’s first step.
- `defaults.run.shell` is the line that makes every `run` step a session. It is [the workflow’s or the job’s setting](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax), and no way for an action to set it was found.
- The workflow names the action by repository, folder and commit, never as `./action`, since [GitHub does not support a `pre` for a local action](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax).
- GitHub Marketplace takes an action only with its metadata file at the root of [a public repository](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace), so publishing it there would need a repository of its own.

## Inputs

| Input | Values | Default | What it does |
|---|---|---|---|
| `mode` | `enforce`, `observe` | `enforce` | Observe refuses nothing and tells each refusal that would have been made, as a warning |
| `on-block` | `fail`, `tell` | `fail` | In enforce mode, `fail` fails the job when anything was refused; `tell` only tells |
| `secret-variables` | names, separated by spaces | none | Every session loses these, as well as every name `guard-launch`’s patterns match. Names only, never values: they are written in the shell the action installs, which every step can read, and are only counted elsewhere |
| `credential-files` | absolute paths, one a line | none | Not built: `guardd-linux` cannot yet refuse the files a workflow names. Naming any is a missing measure, so enforce mode fails the job |
| `allow-agents` | `true`, `false` | `false` | With `true`, a run step may start a coding agent `guardd-linux`’s roots name. With `false`, its start of one is refused under R-012, and the step’s log says how to allow it. For one step alone, name its shell as `/opt/guard/bin/guard-shell --allow-agents {0}`. A package’s install or build script inside a step is refused one either way |
| `lock-runner` | `true`, `false` | `false` | Not built. `true` is a missing measure, so enforce mode fails the job |

## What each step does

### `pre`, at the start of the job

`pre.js` works in this order:

1. **Reads the inputs.** A wrong one is named by its place, never by what it holds, which may be a secret, and Guard does not start. A `mode` that cannot be read counts as `enforce`.
2. **Checks the platform:** Linux, x64 or arm64, no container, systemd, `sudo` without a password, and a kernel built with fanotify’s permission events, the process events connector, Landlock and PID namespaces, with Landlock active.
3. **Checks its programs** against `bin/SHA256SUMS`, and does not start, in either mode, if any is missing or does not match.
4. **Looks for a Guard that is there already.** Where systemd knows a `guardd-linux.service`, running or not, Guard is installed for the whole machine, and the action does not start and touches nothing.
5. **Claims the machine** in `/run/guard-ci-job.json`, root’s alone, under a lock, since one job at a time can have the action’s Guard. The claim names the job and the runner’s process for it. Beside a job that still runs, the action does not start and touches nothing. It stops the Guard of a job that has ended, and says so. Where it cannot tell, it does not start, and gives the commands that clear the way.
6. **Installs** the programs, the shell and the job’s settings into `/opt/guard`, root’s alone, through `sudo`, and reads every file back. The settings hold no value or name of a secret.
7. **Starts `guardd-linux`** as a runtime systemd unit, `/run/systemd/system/guardd-linux-ci.service`, with the settings of `packaging/linux/guardd-linux.service`. It waits up to 60 seconds for its start line in the journal, or until it has ended at once ten times, and tells each warning it gave. What it started is kept in `/opt/guard/var/state.json`, root’s alone.
8. **Runs one session of `true`** as the job’s account, as each step’s is, to see that the kernel gives a session every measure.

In enforce mode a missing measure stops `guardd-linux` if it was started and fails the job. In observe mode it is a warning, and Guard is installed unless it cannot run without the missing one. Every program the `pre` runs has a limit in time, and an error nobody foresaw is told as Guard’s own, stops `guardd-linux`, and fails the job in enforce mode.

**`/opt` and `/opt/guard`.** GitHub’s image leaves `/opt` writable by everyone, so on a GitHub-hosted runner the `pre` first takes that from `/opt` itself, though not from what is in it, and says so. A step that makes a new entry straight in `/opt` then needs `sudo`. On any other machine a `/opt` others can write is refused, with the command that mends it. A `/opt/guard` that someone other than root could have written is always refused.

**Observe mode can still fail.**

- If Guard does not start, the job goes on, but each step that takes Guard’s shell fails, since there is no shell, or none that works.
- A step is not run while a measure its session needs is missing.
- If another Guard is on the machine, a step that takes Guard’s shell runs by that Guard’s settings, whatever `mode` this job asked for. That Guard also judges the scripts and agents it recognises in every other step.
- Files of Guard’s that are not safe for root to run fail the job in observe mode too.

### What is closed to a step

| What | In enforce mode | In observe mode |
|---|---|---|
| The runner’s temporary folder, `RUNNER_TEMP` | Hidden from the step, and refused to every session (R-026) | Not hidden. An open there is told and let through |
| The folder of each command file the `pre`’s environment names: `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, `GITHUB_STATE` and `GITHUB_ARTIFACTS` | The same | The same |
| The action’s own folder, unless it is root’s alone | The same | The same |
| The step’s own script, and the list of artifacts `GITHUB_ARTIFACTS_LIST` names | Readable, and cannot be changed | As without Guard, and not told |
| `_actions` in the work folder, where every action of the job is, and what a link there leads to | Read-only to the step | As without Guard |
| The runner’s own folder of programs, unless it is root’s alone; a work folder inside it stays writable | Read-only to the step | As without Guard |
| Each folder above a closed one that the job’s account could rename | Held in its place | As without Guard |

The runner puts links in `_actions` when `ACTIONS_RUNNER_SYMLINK_CACHED_ACTIONS` is set ([the runner’s source](https://raw.githubusercontent.com/actions/runner/main/src/Runner.Worker/ActionManager.cs)). If the runner’s folder holds the home folder, `/tmp` or a workspace outside its work folder, only its `externals` and `bin` are made read-only.

These are missing measures, so they fail the job in enforce mode:

- no `RUNNER_TEMP`, or a closed path that is not one safe word, is not a folder, is reached through a symbolic link, or holds `/tmp`, the home folder or the workspace;
- an artifacts list that is not one safe word, or is a symbolic link or reached through one;
- a runner’s folder that cannot be found, this action where it is neither in `_actions` nor behind a link there, and a link that leads nowhere or to a place that cannot be made read-only.

### What `guard-shell` asks for each step

| Setting | What the step gets |
|---|---|
| `on-block: fail` | A step in which anything was refused in enforce mode fails itself. With either value each refusal is told on the step’s own log |
| `allow-agents: true` | The step may start a coding agent. Otherwise its start of one is refused |
| A `GITHUB_ARTIFACTS` declaration of a file in a closed folder | In enforce mode it is not passed on, its line is named, and the step fails. In observe mode it is told |

### `main`, where the workflow lists the action

`main.js` checks that `guardd-linux` is still the process the `pre` started, and says what the job’s sessions get and what Guard does not refuse.

### `post`, at the end of the job, even after a failed step

`post.js` works in this order:

1. **Reads `guardd-linux`’s record** from the journal, which no session can reach.
2. **Checks that Guard stayed up:** the unit active and never restarted, one process with one start line, and a record with no gap that goes on to the end of the job. `guardd-linux` writes a line every 5 seconds.
3. **Tells what it found:** first what fails the job, then each fault, then one annotation for each rule and program refused, an error in enforce mode and a warning in observe mode. GitHub keeps ten of each for a step, so the rest are plain lines of the log.
4. **Writes the job summary:** refusals by rule, program and path, the scripts and agents recognised, and whether Guard stayed up. A long name is cut, saying by how much.
5. **Stops `guardd-linux`,** if this job started it, and gives up the claim.

In enforce mode it fails the job if Guard was not running throughout, and, with `on-block: fail`, if anything was refused. In observe mode it never fails the job.

- **A record it cannot trust is never taken as none.** Lines it cannot read are counted and told. Where `guardd-linux` counted more refusals than its record tells, its count decides. A record that cannot be read, or is over 256 MiB, is told as refusals lost.
- **It ends inside the five minutes [GitHub gives a cancelled job](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-cancellation):** three minutes to read in, and four in all. A program that has to be killed may add 20 seconds.
- **Every value from the record is escaped,** in a workflow command and in the summary, so that none is read as a command or as markup.

### When the `post` can be trusted

In enforce mode a step in Guard’s shell cannot change any action. **Even so, Guard’s `post` can be trusted only if nothing a session could write is run outside Guard’s shell before it.** That includes:

- a program or script in the workspace, and an action the workflow names as `./`;
- a program in a folder a session put on `PATH`;
- anything else a session left in the home folder;
- a program in a folder that everyone may write in. GitHub’s Ubuntu image makes `/opt` and `/usr/share` such folders ([the image’s script](https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/scripts/build/configure-system.sh)). The `pre` mends `/opt` itself and not what is in it, so the tool cache, `/opt/hostedtoolcache`, stays writable, as do the other folders in `/opt`, and `/usr/share` but for the files there that Guard refuses because the system runs them. The tool cache is not made read-only, since installing a package into one of its tools would fail.

GitHub’s runner runs the `post` parts in reverse order (unverified), so with Guard listed first every other action’s runs before Guard’s, as the runner’s account and with its `sudo`. In observe mode nothing is hidden or held, so any step may replace the `post`.

## A first trial on a runner

Nothing below has been run on GitHub. It uses an ARM runner; for x86_64, build on an x86_64 Ubuntu 24.04 machine, put `x86_64` for `aarch64` and `ubuntu-24.04` for `ubuntu-24.04-arm`. A program built on a newer Ubuntu than the runner’s may not start there.

1. In an Ubuntu 24.04 virtual machine of the runner’s processor, at the commit to try, build both programs:

   ```
   cargo build --locked --release -p linux-client --bin guardd-linux --bin guard-session
   ```

   Both are then in `target/release/`.

2. In a checkout of the same commit, on a branch of its own that is never merged:

   ```
   git switch -c action-trial
   mkdir -p action/bin/aarch64
   ```

   Copy the two programs into `action/bin/aarch64/`. Then, in `action/bin`:

   ```
   sha256sum aarch64/guardd-linux aarch64/guard-session > SHA256SUMS
   ```

   `SHA256SUMS` then has two lines, each a digest and one of those paths. On macOS, `shasum -a 256` writes the same form.

3. Commit `action/bin` and note the commit’s full hash, `git rev-parse HEAD`.

4. Add `.github/workflows/action-trial.yml`, with that hash and the repository’s own name, commit it, and push the branch:

   ```yaml
   name: action-trial
   on:
     push:
       branches: [action-trial]
   permissions:
     contents: read
   jobs:
     trial:
       runs-on: ubuntu-24.04-arm
       timeout-minutes: 10
       defaults:
         run:
           shell: /opt/guard/bin/guard-shell {0}
       steps:
         - uses: <owner>/<repository>/action@<the full hash of step 3>
           with:
             mode: observe
         - name: Nothing to refuse
           run: id -un
         - name: Put a decoy in place
           shell: bash
           run: |
             mkdir -p "$HOME/.aws"
             echo 'decoy, not a credential' > "$HOME/.aws/credentials"
         - name: Read the decoy
           run: cat "$HOME/.aws/credentials" > /dev/null || true
   ```

5. When that job passes, change `observe` to `enforce`, commit and push again. The hash stays that of step 3.

What each part of the job should show:

| Part | In observe mode | In enforce mode |
|---|---|---|
| “Pre” of Guard’s action | `mode observe`, one line for each check, each `ok`, or `unknown` where it could not be read; `took others’ write from /opt`; `installed guardd-linux, guard-session and guard-shell`; `guardd-linux is running as guardd-linux-ci.service`; `a session, with every measure applied: ok` | The same, with `mode enforce` |
| Guard’s action | `guardd-linux is running, process N, in observe mode`, then what Guard refuses and does not, and what its `post` can be trusted on | The same, in enforce mode |
| Nothing to refuse | The account’s name, `runner` | The same |
| Put a decoy in place | Nothing | Nothing |
| Read the decoy | A warning, `Guard would have refused this step under R-001`, and the step passes | An error, `Guard refused this step under R-001`, and the step fails with 125 |
| “Post” of Guard’s action | A warning for R-001 and `/usr/bin/cat`, `1 refusal recorded in observe mode`, and a job summary headed “Would have been refused (1)” | `the job fails: Guard refused 1 time in this job, and on-block is fail`, and a summary headed “Refused (1)” |
| The job | Passes | Fails, as it should |

If the job fails before “Nothing to refuse”, or at it, the first error or warning of the “Pre” says why, and nothing of Guard’s is left running.

- In observe mode a Guard that did not start is only a warning, and the steps that take its shell then fail, unless another Guard on the machine has put a shell there.
- If a `main` or `post` says `state.json` is from another job, though the “Pre” started Guard, the runner runs an action’s parts from different processes.
- If GitHub cannot find the action, the repository’s Actions settings may not allow it to be used from a workflow (unverified).
- A warning titled `guardd-linux warned as it started` names a part of Guard that is not working on that runner, though the job goes on.

What only this trial can show:

- that a hosted runner takes the unit and leaves it running until the `post`, and how long `guardd-linux` takes to start there;
- that `guard-session` starts itself through the runner’s `sudo`;
- that the kernel of an ARM runner takes Guard’s BPF programs, as that of an x86_64 one does;
- that the `pre`, the `main` and the `post` share one parent process, by which the job is known;
- that the shell template, the annotations and the summary look as meant.

## Where Guard’s programs go

```
action/bin/SHA256SUMS
action/bin/x86_64/guardd-linux
action/bin/x86_64/guard-session
action/bin/aarch64/guardd-linux
action/bin/aarch64/guard-session
```

`SHA256SUMS` is in `sha256sum`’s form, with paths relative to `action/bin`. The `pre` refuses to run if `SHA256SUMS` is missing, if it has no line for a program for this processor, if a program is missing or is not a plain file, or if its SHA-256 does not match. It writes into `/opt/guard` the very bytes it checked. This repository carries no programs, so this copy refuses.

## How a release would add them

This is a proposal, and is not built.

1. From the commit to release, build both programs for each processor in a clean Linux build environment: `cargo build --release -p linux-client --bin guardd-linux --bin guard-session`, for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.
2. Copy them into `action/bin/x86_64/` and `action/bin/aarch64/`, then, in `action/bin`, run `sha256sum x86_64/guardd-linux x86_64/guard-session aarch64/guardd-linux aarch64/guard-session > SHA256SUMS`.
3. Commit them on a release branch of their own, so the main branch carries no binaries, and tag that commit.
4. Workflows pin that commit by its full hash, as [GitHub advises](https://docs.github.com/en/actions/reference/security/secure-use).

Not decided: which C library the programs may need, since a build on a newer Ubuntu may not run on an older image (unverified); reproducible builds, so that anyone can check the programs against the source; and how a release is signed.

## How it is tested

`action/test.sh` runs the action’s tests and those of the harness in `scripts/ci-harness/` with Node’s own test runner. They need no root, no runner and no GitHub: `test/machine.js` is a stand-in runner, with a file system in memory, `sudo` and the programs run through it, systemd’s answers and a journal. Every value in the tests is made up.

`test/tree.test.js` reads the rest of this repository. It fails when a program’s name, an option, a path or a line of a log that the action depends on is no longer in the sources of `guardd-linux`, `guard-session`, the record or the self-hosted installer.

**What has not been shown:**

- The action declares `node24`. Its tests run on whatever Node is installed, and none has been run on that version.
- These have run only against the stand-in runner: the time limits round `sudo`, `journalctl` with `--sync`, `--since` and `--output-fields`, the claim and its lock, the look for an installed Guard and for another job’s, `--read-only`, `--writable` and the links to cached actions, and the change to `/opt`.

## What it leaves open

[Guard in CI pipelines](../docs/design/ci.md) lists the limits of Guard in any job, under “Limits”. These are the action’s own:

- A step outside Guard’s shell has `sudo`, so it can stop or change Guard. The `post` sees a stop or a restart; it cannot see a change made by root that hides itself.
- An action started by `uses`, and a composite action’s step that names another shell, are in no session, so they can change any action, Guard’s among them. A composite action’s step that names Guard’s shell is in one, and fails with “Read-only file system” if it writes in an action’s folder.
- A link the runner puts in `_actions` after the `pre`, for an action that a local action uses, is not looked for. Whether the runner does that is not known (unverified).
- A folder held in its place is a mount point in the step, so a rename or a hard link between the home folder and the work folder fails with “Invalid cross-device link”. `mv` copies instead. Which package managers do not, with a store in the home folder, is not known (unverified).
- A Guard installed for the whole machine while a job is running the action is not noticed, and a step with `sudo` can remove the claim.
- A step can change how the annotations made after it look, and can use up those GitHub keeps. The job’s status and `guardd-linux`’s record are not changed.
- A step in Guard’s shell cannot set for later steps a variable that has other code loaded, such as `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV` ([docs/design/ci.md](../docs/design/ci.md), “What a session is refused”). In enforce mode the step that tries fails; in observe mode the variable is kept back and told. A job that needs one sets it in the workflow’s `env`. A step that names its own shell is not held to this.
- The names given in `secret-variables` are written in `/opt/guard/bin/guard-shell`, which every step can read. **Give names there, never values:** a value of letters, digits and underscores alone that does not start with a digit passes for a name and is then in that file. The log, the summary and the settings give the number of names alone.
