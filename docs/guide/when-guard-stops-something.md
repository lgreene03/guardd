# When Guard stops something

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

`guard status` shows what is allowed or paused at the moment.

## The password prompt

These commands ask for your password, or on a Mac perhaps your fingerprint, unless `sudo` is set to ask for none. First they show your **Guard phrase**, the four words that `guard phrase` prints. If a prompt that claims to be Guard’s own does not show them, do not type your password. A command you start with `sudo` yourself, `guard-setup` among them, shows `sudo`’s own prompt, with no phrase. None of these commands works from inside an agent’s session, so an agent cannot allow itself anything.

## Turn one part off

If one kind of alert is no use to you, change that part and leave the rest on. Parts that can be set to `off` or `told` are options of the installer, which you run again. For example, to be told of changes to shell history and logs instead of having them refused, on Linux:

```sh
sudo sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --traces told
```

On macOS you add the option to the same install command you used before. The protection of credentials has no such switch, only exceptions and the pause.

**Give your other choices again.** Installing again turns some of them back to the usual setting, among them `--no-ssh-agent` and, on Linux, `--no-git-helper`, `--bind-tools` and `--tripwire`. [Commands](commands.md#options-of-install) has the rest. It also restarts Guard, which on Linux ends every exception.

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
