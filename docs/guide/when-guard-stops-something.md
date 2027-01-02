# When Guard stops something

## A command failed with “Permission denied” or “Operation not permitted”

```sh
guard why
```

Run it in your own terminal. When Guard stops a program, the program prints only its own error, such as `Permission denied`, `EACCES`, `Operation not permitted` or `EPERM`, and nothing there names Guard. Over SSH you see no notification either. `guard why` shows what Guard refused in the last ten minutes, the newest three, each with how to go on or why there is no way:

> Stopped “python3” from reading “~/.aws/credentials” (AWS credentials, rule R-001). Started by Claude Code, session 800.2. Why: only the AWS CLI may open it.
>
> To let it through for 8 hours: guard allow ~/.aws/credentials --tool python3

It covers every session of your account, and does not show which terminal or folder a session began in. So check that what it shows is what failed.

Each line begins with the day and time. The same refusal made again is shown once, with how many times it came.

A long build can be refused something early and fail only at its end. So where there is nothing from the last ten minutes, `guard why` shows the last refusal before that, and how long ago it was.

Your own account cannot see everything, so for you alone it never rules Guard out. Some refusals are only in a log that an administrator reads. To check that log and every account, run:

```sh
sudo guard why
```

If Guard refused nothing, that says so:

> Guard refused nothing in the last 10 minutes. If what you ran failed in that time, no refusal of Guard’s caused it.

It says that only where it knows of nothing that could hide a refusal. Otherwise it lists what it may have missed, for instance because Guard started a moment ago or some of its records are missing. Guard counts missing records from when it started and not by the time, so on a busy machine it may stay unsure until Guard starts again.

On Linux, `--bind-tools` makes debuggers such as `gdb` and `strace` need `sudo`. They then fail with the same words, and Guard has no record of it, so `guard why` says that this is so on your machine.

Guard can also leave a program without something it needs, which is no refusal and which `guard why` does not show:

- On macOS, `guard-launch` takes the variables that hold credentials out of a program’s environment, so `npm publish` or `gh` in it may say that you are not logged in. `guard-launch --print` lists them, and `guard-launch --keep TEST_PASS claude` passes one on.
- On Linux, a CI step run with `guard-session` goes without those variables too. It cannot use `sudo`, finds a folder closed to it empty, and cannot write in a folder it was given to read only.

Inside an agent’s session it shows that session’s own refusals, as `guard log` does, and never rules Guard out. There neither gives a command that allows anything. They ask the agent to leave that step if it failed, and to tell you what it needed.

## Read the alert

A notification’s title says who did what:

> **Claude Code was stopped reading your AWS credentials**
>
> Nothing was read. It tried to read “~/.aws/credentials”, using “cat”. If you did not ask for this, stop the agent. To allow it once you know why, see guard log.

On Linux the last words are “see /usr/local/bin/guard log”, the same command by its full path.

“Was stopped” means it did not happen. A title without it, such as “Claude Code changed agent or editor settings”, means it happened and Guard is letting you know.

The question to ask is whether you would expect it. An agent you asked to check your AWS setup may well try that file. An agent you asked to fix a test should not, and nor should a package you are installing. If it surprises you, stop the agent, or do not use the package, before anything else.

## Find out why

```sh
guard log
```

This shows the last 20 entries, in plain words:

> Stopped “cat” from reading “~/.aws/credentials” (AWS credentials, rule R-001). Started by Claude Code, session 800.2. Why: only the AWS CLI may open it.

On Linux there is no “Why” after an entry like this one, since no tool there is trusted with that file. Only refusals and tells that Guard knows a reason for have one.

The number after “session” lets you see everything recorded about that session:

```sh
guard log --session 800.2
```

On a Mac, the shield in the menu bar has the same under **History**.

## Do it yourself instead

Often the simplest answer is to run that one step in your own terminal, where Guard does not judge it. This does not help with a package’s install or build script, which is judged there too.

## Allow one thing

Where an exception is possible, `guard log` ends with the command for it:

```sh
guard allow ~/.aws/credentials --tool cat
```

It lasts eight hours unless you say less, with `--for 1h` for instance, and eight hours is the most. It covers reading and never writing.

Who it covers depends on the program, and the command says which before it asks for your password:

- For a general tool such as `cat`, and for every tool on Linux, it covers only the session that asked. Any program in that session can then read the file.
- On a Mac, for a program known by its developer’s signature, it covers that program alone, but in every agent’s session.

To end it sooner:

```sh
guard revoke ~/.aws/credentials
```

No exception is offered for what a package’s install or build script tried, or a login over SSH, or other code from outside. Nor is one offered for SSH private keys, wallets, password managers, the Keychain on a Mac or the keyring on Linux. If a package needs one, it is better not to install it on this machine. A store of mail or messages is many files, so there is no exception for that either; a pause, below, opens it to agents. And no exception or pause lets a session change a file that Guard keeps from being written, such as `~/.zshrc`: make that change yourself.

On Linux every exception also ends when Guard restarts.

## Pause

```sh
guard pause 15m
```

For that long, at most four hours, agents may read most of your credentials, and each read is recorded. It holds for every account on the machine, not yours alone. Your SSH keys, Guard itself and the other secrets above stay protected, and install scripts are still stopped. End it sooner with:

```sh
guard resume
```

`guard status` shows what is allowed or paused at the moment. `sudo guard log` shows each pause and exception given before and when it ended, and who gave an exception.

## The password prompt

These commands ask for your password, or on a Mac perhaps your fingerprint, unless `sudo` is set to ask for none. First they show your **Guard phrase**, the four words that `guard phrase` prints. If a prompt that claims to be Guard’s own does not show them, do not type your password. A command you start with `sudo` yourself, `guard-setup` among them, shows `sudo`’s own prompt, with no phrase. None of these commands works from inside an agent’s session, so an agent cannot allow itself anything.

## Turn one part off

If one kind of alert is no use to you, change that part and leave the rest on. `guard get` shows how the main parts are set, and `guard get records`, for one of them, which option of the installer changes it. [Commands](commands.md#options-of-install) lists the other options. You run the installer again. For example, to be told of changes to shell history and logs instead of having them refused, on Linux:

```sh
sudo sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --traces told
```

On macOS you add the option to the same install command you used before. The protection of credentials has no such switch, only exceptions and the pause.

Your other settings stay as they are. [Commands](commands.md#settings) lists the settings and their options. Installing again also restarts Guard, which on Linux ends every exception.

## If Guard itself is the trouble

First see what it says about itself, with `guard status`. A pause does not lift everything, so if you need Guard out of the way:

- **On Linux**, stop the service. Your files are then open to agents, but the small programs Guard put in the kernel stay, and go on refusing a few things.

  ```sh
  sudo systemctl stop guardd-linux
  ```

  It starts again by itself when the machine does, or when Guard is upgraded. To start it sooner:

  ```sh
  sudo /opt/guard/bin/guard-setup restart
  ```

  If the machine is slow, or you cannot log in, see [When Guard is in the way on Linux](recovery-linux.md).

- **On macOS** there is no command to stop it for a while. If a pause is not enough, remove Guard.

Removing it is always possible, and takes one command: see [Removing Guard](remove.md).

To gather what is needed for a report of a fault, run `sudo guard diagnose`. It writes a folder and sends nothing. The folder can name accounts and folders on your machine, so read it before you pass it on.
