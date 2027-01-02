# Commands

There are two programs. `guard` is the one you use from day to day. `guard-setup` installs, changes and removes Guard, and needs `sudo`. Type either from your own terminal: inside an agent’s session, anything that would loosen Guard is refused.

## Seeing what is going on

| Command | What it does |
|---|---|
| `guard status` | Says whether Guard is on, and what is allowed or paused now. It also says how many records Guard knows are missing from its log since it started, if any, and how many it left out on purpose because many came close together. It says neither of these inside an agent’s session, or on Linux where Guard was started without a log of its own. |
| `guard get` | Shows the [settings](#settings) you may want to change, and what each is now. |
| `guard why` | After a command failed, shows what Guard refused you in the last ten minutes, the newest three, and how to go on. Where there is none, shows the last one before that, if Guard still holds it. On a Mac it leaves out what Guard refused its own self-test. With `sudo`, it covers every account and reads the decision log too, and only then can it say that Guard refused nothing in that time. With `--json`, `nothing_refused` is `true` for that, and speaks of the last ten minutes alone. Inside an agent’s session it gives no command that allows anything, and nor does `guard log`. |
| `guard log` | Shows the last 20 things refused or told. `-n 50` shows more, up to 1,000. With `sudo`, it also shows the pauses and exceptions in that time, at most as many as `-n` says. |
| `guard log --sessions` | Lists the recent sessions, each with a count of what was refused. |
| `guard log --session 800.2` | Shows one session in order of time. With `sudo`, it includes what only an administrator may read, such as the package that an install script says it belongs to. |
| `sudo guard ran left-pad@1.3.1` | Says what Guard recorded of that package’s install or build script: when it ran, what Guard refused it or let through, what was open to it, what Guard cannot say, and what to do next. With no version, it lists the versions seen. It is never an all-clear. See [Was I hit?](was-i-hit.md). |
| `sudo guard log --findings` | Shows what the analyser noted, about programs outside every session too. |
| `guard coverage` | Lists which credentials are protected, which agents are recognised, when the hook that tells Claude Code or Codex of a refusal last ran, and the known gaps. |
| `guard self-test` | Shows Guard refusing, with harmless files. |
| `guard exposure` | On macOS, lists what an agent could read here without Guard, and what the Mac offers the network. On Linux, the second alone. |
| `guard tripwire` | Lists sessions that were refused so many different things that they look like a search for a gap. |
| `sudo guard network` | On Linux only, lists what each session connected to. |
| `guard diagnose` | Writes a folder for a fault report. `--out DIR` says where. With `sudo`, it includes Guard’s logs. |
| `guard help` | Lists every command. Inside an agent’s session it leaves out those that change what Guard enforces, which are refused there. |
| `guard --version` | Says which version of the command this is. |

Add `--json` to `status`, `get`, `why`, `log`, `ran`, `coverage`, `self-test`, `exposure` or `network` for output a program can read.

## Settings

`guard get` lists the settings you may want to change: what each is now, what that means, and the usual value where yours differs. `guard get records` shows one, and how to change it. It asks for no password, and shows nothing inside an agent’s session.

Where the running Guard says what it is set to, that is what you see, and a line says so if the installer recorded something else. For the others you see what was last installed, which does not say that the part is working.

| Name | Values, the usual one first | Option of `install` | What it is about |
|---|---|---|---|
| `ssh-agent` | `guard`, `own` | `--ssh-agent`, `--no-ssh-agent` | Who holds your SSH keys. With `own`, Guard cannot limit how a session uses them. |
| `git-login` | on Linux `guard`, `own` | `--git-helper`, `--no-git-helper` | Linux only. With `guard`, git in a session can use a login stored in a file. With `own`, your git settings are left alone and it cannot, unless `--bind-tools` is on. |
| `connections` | `told`, `off`; on Linux also `scripts`; on macOS also `on` | `--network` | Connections to new servers. `scripts`, which is `--network on`, refuses install scripts all but their registry. On macOS `on` does the same as `told` and refuses nothing. |
| `docker` | on Linux `told`, `scripts`, `all` | `--root-sockets` | Linux only. Docker and similar. `scripts` refuses them to install scripts, and `all` to agents too. |
| `drives` | `told`, `off`; on macOS also `refused` | `--volumes` | USB drives and shared folders, and on macOS folders that sync to a cloud, where only writing counts. `refused` stops only writing there, and only by install scripts and by what a program that other machines can reach starts, not by an agent. |
| `records` | `refused`, `told`, `off` | `--traces` | Changing shell history, logs and other records. |
| `searching` | `told`, `paused`, `stopped`, `off` | `--tripwire` | What happens to a session that seems to be searching for a gap. |
| `analyser` | on Linux `on`, `off`; on macOS `off`, `on` | on Linux `--analyse`; on macOS `--analyse`, `--no-analyse` | The second program that looks through Guard’s log. Turning it on also sets `log-detail` to `all`, and turning it off to `decisions`, unless you give `--log-level` too. |
| `log-detail` | on Linux `sessions`, `decisions`, `all`; on macOS `decisions`, `sessions`, `all` | `--log-level` | How much the log keeps. At every level that includes your own use of a credential file, and when each session started. On macOS `all` records every program started on the Mac, yours too. |

On Linux, `sudo guard set` changes one and keeps every other:

```sh
sudo guard set records told
```

It first says what will change, and says so plainly if the change lowers your protection. Afterwards it says how to undo it. Without `sudo` it changes nothing and says what to type, and it is refused inside every session, as the administrator too. If the setting has that value already, nothing changes.

Your files stay protected while the change takes effect, as they do during an upgrade. If Guard does not start with the new value, or cannot be covered while it starts again, the old value is put back and you are told. You are also told if there was a moment when an agent’s reads may have been let through. Putting the old value back can take more than two minutes, and until it is done sessions are refused more than usual. A change may start Guard again, which ends every exception.

`ssh-agent guard` makes an SSH agent for the account that runs `sudo`. `git-login guard` is for the account Guard was installed for, and says what to type for another.

Turning `analyser` on with `guard set` leaves `log-detail` as it is, or sets it to `sessions` if it was `decisions`. Turning it off leaves `log-detail` alone, but forgets a model, or a detector’s state, that you gave the installer.

On macOS, install Guard again with the option, as [below](#options-of-install). `guard set` there only says which option that is.

## Changing what is allowed

Unless it says otherwise, each of these shows your Guard phrase and asks for your password. One that you start with `sudo` yourself shows `sudo`’s own prompt, with no phrase.

| Command | What it does |
|---|---|
| `guard allow ~/.aws/credentials --tool cat` | Lets a program read a file it was just refused, for eight hours. |
| `guard allow ~/.aws/credentials --tool cat --for 1h` | The same for less time. Times look like `15m`, `1h` or `1h30m`. |
| `guard revoke ~/.aws/credentials` | Ends every exception for that file. |
| `guard allow --host example.com` | On macOS only, stops telling you when that session connects to a server. |
| `guard revoke --host example.com` | On macOS only, ends that. |
| `guard pause 15m` | Lets agents read most credentials for a while, four hours at most. It holds for every account. |
| `guard resume` | Ends a pause. |
| `guard tripwire resume 800.2` | Lets a session go on that Guard has paused. On Linux, put `sudo` first, and no phrase is shown. |
| `guard phrase` | Shows your Guard phrase, with no password asked. |
| `guard phrase --rotate` | Gives you a new one. |
| `guard canaries on` | Puts decoy credentials in place, and tells you if anything touches one. `guard canaries off` removes them, and `guard canaries list` says where they are. |

## Starting a program without your keys

On macOS, `guard-launch claude` starts a program with the variables that hold credentials taken out of its environment. `guard-launch --print` lists the ones it would take out.

It goes by the name, and by a password in a URL whatever the name. A name goes when it ends as a secret’s does, such as `_TOKEN`, `_SECRET`, `_API_KEY`, `_PASSWORD`, `_PASS` or `_PAT`, holds a word such as `PASSWORD`, or is one a widely used tool is known to use, such as `MYSQL_PWD`. A name that only says where a secret is stays, as `SSH_KEY_PATH` does, and so do a few ordinary ones, such as `EXCLUDE_PAT` and `LLVM_PASS`. `SSH_KEY` stays too, since it more often names a file than holds a key. A secret under a name Guard does not know is passed on.

If it takes one that your program needs, name it: `guard-launch --keep TEST_PASS claude`. The option may be given more than once. That variable is then passed on, whatever it holds.

## guard-setup

It is not on your PATH, so type its whole path. You start it with `sudo` yourself, so it shows no phrase.

| On macOS | What it does |
|---|---|
| `sudo ~/guard-payload/bin/guard-setup install --from ~/guard-payload` | Installs, upgrades or changes a setting. |
| `sudo '/Library/Application Support/Guard/bin/guard-setup' status` | Says what is installed, and how the service last ended. |
| `sudo '/Library/Application Support/Guard/bin/guard-setup' bind-tools` | Lets Homebrew’s `kubectl` and `docker` use their logins again after Homebrew upgraded them, and `gh` where it could before. `--gh` adds `gh`. Guard is off for about a second. |
| `sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall` | Removes Guard. |

| On Linux | What it does |
|---|---|
| `sh packaging/linux/guard-setup.sh check` | Says whether this machine will do, and which coding agents here Guard would hold. Changes nothing. |
| `sudo sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard` | Changes what `sudo guard set` does not, with an option from below. |
| `sudo /opt/guard/bin/guard-setup status` | Says what is installed. |
| `sudo /opt/guard/bin/guard-setup restart` | Starts the service again. |
| `sudo /opt/guard/bin/guard-setup uninstall` | Removes an install made without the package. With the package, use `sudo apt remove guard`. |

### Options of `install`

On a first install, leave an option out to have its usual setting. When you install again, every setting you leave out stays as it is, and the install ends by naming those that are not the usual ones. Turning a part off also drops the options that only it uses, but on Linux `--network off` and `--tripwire off` keep theirs.

To have the usual settings throughout, remove Guard, which deletes its logs and exceptions, then install it with no options. On macOS, `uninstall --export-history DIR` saves the record of what was stopped first.

The options of `ssh-agent`, `git-login`, `connections`, `docker`, `drives`, `records`, `searching`, `analyser` and `log-detail` are under [Settings](#settings). These are others:

| Option | Values, the usual one first | What it is about |
|---|---|---|
| `--remote-sessions` | macOS `told`, Linux `off`; `refused` | Logins over SSH. On Linux either setting makes every such login a session, which cannot use `sudo` or change Guard. **Never turn it on for a Linux machine you reach only over SSH.** On macOS only `refused` stops `sudo`. |
| `--exposed-sessions` | `told`, `refused`, `off` | What is started by a program that other machines can reach. |
| `--disguise` | `told`, `off` | Files whose names hide what they are. |
| `--bind-tools` | off unless given | On macOS, lets Homebrew’s `gh` use its login in a session, until Homebrew upgrades it: then run `guard-setup bind-tools`, above. On Linux, lets Ubuntu’s `git` and `gh` use theirs, at a cost to debugging on the whole machine. `--no-bind-tools` ends it. |
| `--canaries` | off unless given | Decoy credentials. |
| `--forward-blocks` | off unless given | macOS only: copies each alert to the system’s log, for a company’s collector. |

Each installer has more, described in the comments at the top of `packaging/guard-setup.sh` and `packaging/linux/guard-setup.sh`.
