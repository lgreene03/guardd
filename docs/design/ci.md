# Guard in CI pipelines

**Built:** the action (`action/README.md` describes it), `guard-session`, which wraps one step’s command, the sessions it opens in `guardd-linux`, an installer for a self-hosted runner, and a harness that plays six jobs with a stand-in for the runner.

**Run:** in an Ubuntu VM only, on Linux 7.0 on arm64. There the six jobs, `guard-session`’s own check, the closed folders’ and the installer’s have passed. The newest cases of those checks have not been run in the VM. On GitHub’s hosted x86_64 runner the crates, the BPF programs, two of the daemon’s checks and the package have run; the harness and `guard-session`’s check are not shown on x86_64.

**Not run:** the action has never run on GitHub’s runners, nor with GitHub’s runner application. It carries no Guard programs yet, so as it stands every run refuses to start.

**Only designed:** the inputs `credential-files` and `lock-runner`, a release, Kubernetes runners, and any CI other than GitHub Actions. GitLab and the rest are not studied.

## What it is for

A job holds secrets, and it installs and runs packages. An install script that reads the job’s credentials has them before anyone looks. Guard makes each step that takes its shell a session, refuses that session the job’s credential files, takes the job’s secrets out of its environment, and fails the job if anything was refused. It is for Linux jobs that run straight on the machine.

## The three parts

**The action** has three parts. The `pre` starts `guardd-linux` before the other steps, `main` checks it is still running, and the `post` reads its record, writes the job summary and sets the job’s status. The workflow’s one line, `defaults.run.shell: /opt/guard/bin/guard-shell {0}`, makes every `run` step a session. An action started by `uses` is in none.

**`guard-session`** runs one command:

- without the variables whose names match Guard’s patterns or are given with `--secret`, and without passwords in URLs; `--keep` keeps one;
- in PID and mount namespaces of its own, with no groups and no capabilities, `no_new_privs` and Landlock;
- with the folders given as `--closed` hidden, and with no open file of the caller’s but its input and outputs;
- with private copies of the job’s command files, of which only what it can read strictly is passed on;
- as a session that `guardd-linux` knows, so that it is judged from its first instruction, across a restart of `guardd-linux` too.

If a measure is missing, the command is not run and the step ends with 125, unless `--allow-missing` is given. If Guard refused anything in enforce mode, a command that succeeded ends with 125 as well, unless `--on-block tell`.

**`guardd-linux`** judges the session. A step’s session has a class of its own, `pipeline`: no exception or pause covers it, and it may not start a coding agent unless the workflow allows it. An install script inside a step is a session of its own, held more tightly: it is refused saved tokens and `.env` files (R-022) and agents always.

## What a session is refused

| What | How |
|---|---|
| Credential files at their usual places, such as `~/.ssh`, `~/.aws` and `~/.npmrc` | By path and identity, for every session: no tool is let through to its own |
| The runner’s temporary folder, the command files’ folders and, on a self-hosted runner, its token files, programs and logs | Hidden from the step, and refused to every session by `guardd-linux` (R-026). The step’s own script can still be read, and so can the list of artifacts (on a hosted runner) |
| A file that `AWS_SHARED_CREDENTIALS_FILE`, `GOOGLE_APPLICATION_CREDENTIALS`, `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`, `GOOGLE_GHA_CREDS_PATH`, `DOCKER_CONFIG`, `NPM_CONFIG_USERCONFIG` or `PIP_CONFIG_FILE` names | By the file’s identity, for the whole job (R-032). Its check in the VM, `scripts/linux/located-check.sh`, has no kept result |
| Writes of files that run code later, such as a shell profile or a git hook | R-013. What it costs ordinary jobs is not measured |
| Setting for later steps a variable that loads code or moves a credential, such as `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV` | Kept back; in enforce mode the step ends with 125. `NODE_PATH` and `PYTHONPATH` are let through |
| Writing in another action, or in the runner’s own programs | Read-only in the step (host-tested only) |

`mode: observe` refuses nothing and tells each refusal that would have been made. It is for finding out what a job needs. Two things still differ from a job without Guard: a step with a measure missing is not run, and variables that load code are still kept back. Beside a Guard already on the machine in enforce mode, a step that takes Guard’s shell runs by that Guard’s settings: what they refuse is refused, and the step fails, whatever this job asked for.

## What is told

Each refusal is a line on the step’s own log and an annotation. The job summary gives refusals by rule, program and path, the scripts and agents recognised, and whether Guard stayed up. It does not list each step’s session, which steps took Guard’s shell, or the names of the secret variables: it gives only their number.

Where `guardd-linux` counted more refusals than its record tells, its count decides. A record that cannot be read is told as refusals lost, never as none. On a hosted runner the records are in the journal alone; the self-hosted installer keeps a decision log.

## On a self-hosted runner

`packaging/linux/selfhosted/install.sh` installs Guard for one runner on the machine, with no action. It closes the runner’s token files, programs and logs, and uses the runner’s two job hooks to mark where each job starts and ends. A runner account needs no `sudo`: `guard-session` asks `guardd-linux` over a socket only named accounts may use. The commands are at the head of that script.

The harness has run this with a stand-in for the runner, never with GitHub’s own. A runner made for one job and then thrown away is the better choice: on one that stays, what a session leaves behind meets the next job.

## Limits

**What Guard does not see or stop**

1. What a session leaves behind, in the workspace, build output, packages or a cache, can be run by a later step outside Guard’s shell, with that step’s secrets.
2. A compromised action runs outside every session. With `sudo` it can stop Guard. The `post` sees that Guard stopped; it cannot see a change made by root that hides itself.
3. Code that runs before Guard, such as an earlier action or a container, is not covered.
4. A step that names its own shell is in no session. A script or agent recognised in one is held by `guardd-linux` alone: it has the step’s environment, may use `sudo`, and may list the closed folders. Renaming, linking, removing or truncating a file opens nothing, so there it is refused only at the places other rules judge: the closed folders themselves and those above them, startup files and `.env` files.
5. Sessions read the workspace, and may connect anywhere: the action does not turn the network layer on.
6. A secret written into the step’s own script, or kept with `--keep`, is the session’s. Whether one can be read from another process’s arguments was not tested.
7. A Docker build’s steps are out of Guard’s view, and a session has no Docker and no `sudo`. A job in a container fails in enforce mode, and `ubuntu-slim` cannot run Guard.
8. Scripts and agents are recognised by names and markers, which code can avoid. Where the workflow allows agents, any code the step itself loads or runs may start one; so may a process that Guard can place in the step but not in the script that started it.
9. While `guardd-linux` is down, fanotify lets every open through. The VM measured gaps of 28 and 52 ms at a restart. What `guard-session` set at its start still holds, no new step starts, and the `post` reports the gap.
10. An open below a closed folder is held for up to 10 seconds when Guard is slow. A refusal made because a decision was late is logged, but not counted in the step’s record.
11. If `guard-session` is killed outright, it passes on nothing the step wrote for later steps and leaves a folder in `/tmp`. It never passes on a command file over 16 MiB or 1,000,000 lines, or a list of artifacts over 1 MiB.
12. Guard’s own code is trusted at the commit a workflow names. **The `post` can be trusted only if nothing a session could write runs outside Guard’s shell before it**: a program in the workspace, a local action (`uses: ./`), a folder on `PATH`, the home folder, `/opt/hostedtoolcache` or `/usr/share`.

**Closed folders and located files**

13. Hiding `RUNNER_TEMP` also hides the `.npmrc` that `setup-node` writes, the event’s file, and whatever a tool keeps there because `TMPDIR` points to it.
14. Another mount of the same file system is not covered by a closed folder. A step is not run while a closed file has more names than one, nor where `/tmp` is not a folder.
15. A folder held in its place is a mount point: a rename or hard link across it fails with “Invalid cross-device link”.
16. These are not in R-032’s table: `AWS_CONFIG_FILE`, `CLOUDSDK_CONFIG`, `KUBECONFIG`, `NPM_CONFIG_GLOBALCONFIG`, `REGISTRY_AUTH_FILE`, `GH_CONFIG_DIR`, `AZURE_CONFIG_DIR`, `NETRC` and `CARGO_HOME`. An earlier step can also steer such a variable through its own output, which Guard cannot tell from any other value.
17. A located value that is a relative path is a missing measure. A device, folder, pipe or socket is left unprotected, and so in effect is a chain of more than 40 links. At most 64 later identities of one path are kept and 4,096 files in all; past either limit no new one is learnt. Under `--marks inodes`, a hard link in a folder nothing else marks may not be judged.
18. An artifact that a step declared may be replaced after it is passed on. Passing on `GITHUB_ARTIFACTS` is host-tested only, as are `--read-only`, `--writable` and the links to a runner’s cached actions.

**What is reported**

19. GitHub keeps 10 annotations of each kind for a step and 50 for a job. A step can use these up, or register words for the runner to mask, `Guard` among them. The job’s status and Guard’s record do not change. A step’s own log names at most 16 refusals. At most 1,024 steps are open at once; past that a step is not run.

**On a self-hosted runner**

20. A step that names its own shell, or any step in observe mode, can rename the runner’s folder and so move it out of the closed places. Keep the runner in a folder that only root may change; the installer warns.
21. After the runner updates itself, its new `bin` and `externals` are not closed until the installer runs again.
22. One Guard serves one runner under one account. Four named accounts at their limit of 16 steps could fill the 64 places.
23. A process of the account’s outside every session can end or reopen the job’s record between jobs unseen. A refusal outside a step’s own session goes to every record of that account.
24. Over the socket, Guard refuses a caller in another namespace, under seccomp or with another security label, but does not see a Landlock or seccomp rule root put on without `no_new_privs`. The caller’s I/O priority, scheduling, timer slack, personality, audit login and keyrings are not copied to the step.
25. A step opened over the socket ends if `guardd-linux` restarts.
26. The caller’s limits are copied to root’s `guard-session`, so a caller can end it, and its own step, where it chooses; one that manages its own cgroup can freeze it. Where the kernel writes core files as plain files, one of root’s could be left in the step’s folder; this was not shown.
27. The socket finds its caller by `SO_PEERPIDFD`, which the manual does not document. What the runner does when its end-of-job hook fails is unverified.

**Not shown on a hosted runner**

28. That it takes the unit and leaves it running, the route through its `sudo`, cancelling a step within 10 seconds, whether private command files break workflows, the order of the `pre` parts, arm64, and what Guard costs in time.
29. GitHub changes its images. Name a versioned label; `ubuntu-26.04` is untried. Where a hosted image keeps its own Docker Hub token is unverified.

## Tests

`action/test.sh` runs the action’s tests and the harness’s on the host. The harness, `scripts/ci-harness/`, runs in the VM: an ordinary job, reach under enforce, under observe and from a step’s own shell, a step that is observed, and a self-hosted job. A stand-in is not GitHub’s runner: where the two differ, only a real run will show it.

## What is needed next

A first run on GitHub’s hosted runners, and a release that adds Guard’s programs to the action. Then a self-hosted run with GitHub’s own runner application. Whether to add `lock-runner`, which would take `sudo` from the job’s account and has not been tried, is not decided yet.
