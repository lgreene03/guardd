# What Guard does not protect against

Guard does one thing: it limits what a coding agent, an install script or code from outside can do with your access. Much lies outside that, and it is better to know it before relying on Guard than after.

## Things it does not try to do

**A harmful program you start yourself.** What you run in your own terminal, or by opening it, is taken to be yours. That includes a command you paste, an editor’s extension, and a package’s code once a program you started loads it: only the package’s install and build scripts are held. With the analyser on, Guard writes down some of what these do, for an administrator to look at, and stops none of it. That includes a program they set to start by itself, in the main places for it. On Linux those are systemd’s units and the desktop’s autostart entries, newly put there by a program still running when Guard looks (a quick `mv` or `ln` has ended by then). There a change written into an entry’s existing file is missed, a job added with the `crontab` command is at most a line in the log, and an extension that writes the file from inside the editor is taken for the editor. Guard is not an antivirus.

**An agent it does not recognise.** Such an agent opens no session, so nothing it does is judged. Amp and Goose are two; on Linux `guard status` names those it finds in the usual places. An agent is known by its signature on macOS, by its program’s name on Linux, or by where its installer puts it. So on Linux a copy of Claude Code that you renamed is not held, nor is Copilot CLI installed as root in `/usr/local/bin`, where AWS Copilot has the same name. AWS Copilot kept in `~/.local/bin` is taken for GitHub’s, and refused your AWS credentials. On macOS OpenCode built by Homebrew carries no signature of its maker’s and is not held. Aider started as `python -m aider`, and OpenClaw run from a copy of its source, are held on neither.

**A few agents’ installs, in part.** Install Cline with `npm install -g`, not `npx`: its install script puts the program in place, and Guard may then hold it back. The same goes for OpenCode on Linux. On macOS use OpenCode’s own installer, since Guard refuses the start its npm package makes as it is installed. Install or update nvm from your own terminal: a session may not change `~/.nvm/nvm.sh`, which your shell runs, though it may install a version of Node.js. The same goes for a new Linux kernel, whose files in `/boot` are refused to every session. Kiro CLI and OpenClaw keep their logins in a database, which only the agent’s own process may read, so a command of theirs that the agent itself starts from a shell may ask you to sign in.

**Agents inside an editor or a desktop app, in part.** Agents started from Visual Studio Code’s own terminal, and from its extensions’ process, were held in tests on macOS 26 and 27. An editor’s own agent panel, an agent built into an editor, and one that a desktop app starts have not been tested. On Linux Guard is written to hold the agents it recognises inside an extension too, but each way of installing them has not been tried.

**A faulty or hostile system.** A flaw in the operating system’s kernel, or a program outside every session that already runs as the administrator, can get past Guard or switch it off. On Linux that is so of a session too, if it does become the administrator: Guard refuses it the usual ways of getting there, such as `sudo`, but on its usual settings does not fully protect itself after that.

**What your code does later.** If an agent writes something harmful into your project and you run it yourself, that is you running it. Guard does not read code. It also does not remark on an agent changing instruction files such as `CLAUDE.md`, or a project’s `.git/config`, though both can change what a later program does. It does stop a package’s install script writing instruction files outside the package’s own folder.

## Things it does only in part

**Ruby gems.** Guard holds the build of a gem with native code, but not what a gem does when your program or `gem` itself loads it, which is how many harmful gems act. Nor does it hold a gem’s `configure` script, though it holds the `make` after it, nor a build file with a name of its own in a folder called `extconf`. A gem written in Rust that must be compiled here can fail, since a build may not unpack crates into `~/.cargo/registry`: install the gem’s ready-built version. With `--network on`, on Linux, a gem that downloads as it builds fails too.

**Your installed applications.** On macOS an install script may not change an application in `/Applications` or `~/Applications`. An agent may, because installing and updating applications is ordinary work: Guard tells you the first time it changes each one, and does not stop it, unless it replaces more than 50 existing files in `~/Applications` within ten seconds, which counts as deleting or overwriting your files. What a program open to the network or a content handler starts is told of in the same way, whichever application it changes, since an application may update itself through one. An agent that moves a whole folder of applications is not told of. An application kept anywhere else is not covered. On Linux nobody is stopped: Guard tells you once in a session for each kind when a session changes the system’s programs, its libraries, or an application in `/opt` or from Flatpak. A package manager you have an agent run as root does all of these, so expect a few lines for one install, and no more in that session. An application unpacked in a folder of your own naming is not covered, nor is `/usr` when it is a file system of its own.

**Your browser’s settings on Linux.** A program other than the browser can name an extension in your browser profile’s own settings. Guard tells you once in a session and does not stop it. A browser kept in your home folder, or one from Flatpak, counts as another program when an agent runs it on your own profile. A profile that a test makes for itself is left alone.

**Programs outside the session.** On macOS, when a session sends a program outside it a signal that ends or pauses it, such as a server in another terminal, Guard tells you and does not stop it, because developers ask agents to do this. You are told once in a session for each program, and at most 50 times, so a second server run by the same `node` is not told again. An application the agent opened with `open` counts as outside. Where Guard cannot show that the program is outside the session, it says nothing. You are not told of a signal that has a server read its settings again (HUP), nor of `launchctl stop`. If you did not ask for it, stop the agent and check that the program still works. On Linux you are not told.

**The mark on a downloaded file.** macOS marks what your browser downloads, and checks a marked program before it first opens. When a session takes that mark off a file outside its project, Guard tells you and does not stop it, because installers do the same. You are told once in a session for each folder, or for an application as a whole, and at most 50 times. All that lies below a folder such as `~/Downloads/sdk` or `~/Library/Caches` counts as that one folder, so a later removal there is not told again. You are not told of it inside the session’s project, nor of a mark that is changed and not removed, nor of a file that never had one, such as one fetched with `curl`.

**The use of a login.** Guard stops an agent from copying a credential file. Where a tool may read its own login in a session, an agent can still ask that tool to act, and some tools will print the login when asked. Your SSH keys can be used through the SSH agent while they are loaded, though not copied. On Linux, keys you load in another SSH agent, such as the desktop’s own, are not covered.

**The network.** On a new install connections are told and not refused. An agent can send your source code anywhere, and you may only see a notification, of a new server or of a large amount sent. Guard never looks at what is sent. On Linux you are told once when a session opens a raw or packet socket, as `tcpdump` and an old `iptables` do, but not what it then reads. On Linux, `--network on` refuses install scripts everything but their package registry. On macOS no setting of Guard’s refuses a connection.

**Credentials it does not know.** Guard protects a list of places. A key copied somewhere else, or a password in a file of your own naming, is not on it. Some files, such as `.env` files and a Vault token, are kept from install scripts and not from agents. An agent may read your shell history too: Guard tells you the first time in a session.

**Keys in environment variables.** A program inherits the variables of the shell that starts it. If yours holds a key, such as `AWS_SECRET_ACCESS_KEY`, the agent has it, and Guard neither removes nor protects it. On macOS you can start the agent with `guard-launch`, which takes such variables out. Linux has no such program. There Guard refuses a session, in part, the variables your other programs were started with, but never its own, so start the agent from a shell without them.

**Your other files.** An agent can read nearly all of them. The exceptions are your credentials, your browsers’ saved sign-ins, your mail and, on a Mac, your messages, each in the places Guard knows. Deleting or overwriting many files outside its project is stopped, but only after 50 within ten seconds. Done more slowly it is not stopped, and you are told at the 100th file within an hour. Files in the hidden folders at the top of your home folder are not counted, nor those in `~/Library`, apart from cloud folders such as iCloud Drive. For an agent started in your home folder you are only told. If a session renames 20 of your files within an hour to add the same ending, in its project or in your home folder, as ransomware does, you are told once. That stops nothing by itself. It does not notice files encrypted without a new name or with the old ending replaced, nor files encrypted into new ones and the old ones deleted, which inside the project nothing else counts either. Keep a backup.

**Asking another program.** On macOS an agent can ask another app to do something through AppleScript or `open`. Guard tells you and cannot stop it. A program that asks macOS to start something by speaking to `launchd`, the system’s own starter of programs, and not through the `launchctl` command, is not refused either.

**Docker.** On Linux an agent that may use Docker can become the administrator through it. By default you are told, and it is not refused. On macOS a container can read the folders Docker shares, often your whole home and the credentials in it. There Guard tells you, once a week, when an agent tries to use Docker Desktop, Colima, OrbStack, Rancher Desktop or a Podman machine in the usual place, and does not refuse it. It tells you even if the engine was not running. The exception is an older Colima or Rancher Desktop, which passes its socket through `ssh`: that is refused, because Guard takes it for an SSH connection of yours. Guard does not see what a container does, nor an engine reached another way: over a TCP port, on another machine, or by the `podman` command, which normally uses SSH.

**A fake prompt.** Any program can draw a window that looks like a request for your password. Your Guard phrase lets you tell Guard’s own from another, but only if you look for it.

## When Guard is not there

If the service fails, the system starts it again. For up to about a second on a Mac, and about a tenth of a second on Linux, nothing is checked. On a Mac, agents already running are then treated as your own programs until Guard has found them again: about one and a half seconds after the crash when measured, and at most a few seconds more. On Linux, a restart also ends every exception you had given. On macOS, after a restart, a program whose agent had already ended is no longer recognised as part of a session.

## What has not been shown

- Guard has run in virtual machines, not on people’s everyday machines.
- How often it raises a false alarm, or stops real work, has not been measured.
- On an Intel or AMD processor, the Linux version has run only on a hosted test machine.
- On macOS it needs a permission that Apple has not given, so it cannot run on an ordinary Mac at all.

## Seeing the limits on your own machine

```sh
guard coverage
```

This lists each kind of credential, whether a session can read it or use it, which agents are recognised, and the gaps that are known. [Where each system stands](../where-each-os-stands.md) gives the state of each part, and the [security model](../security-model.md) sets out every limit in detail.
