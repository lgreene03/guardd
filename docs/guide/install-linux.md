# Installing on Linux

Guard on Linux is a preview for Ubuntu 24.04 alone. It has been run in virtual machines and not on anyone’s everyday machine, so use a virtual machine, or a machine you can spare. There is nothing to download: you build the package yourself.

## What you need

- Ubuntu 24.04 with systemd, and an account that may use `sudo`. A container will not do. On Debian, Fedora or another Ubuntu, the build and the install both stop and say so, having changed nothing.
- Rust, installed with `rustup`, with its stable version: `rustup toolchain install stable`. Also a C compiler: `sudo apt install build-essential`.
- A clean copy of this repository that no agent has worked in, since the administrator will run what you build.

Ask first whether your machine will do. This changes nothing and needs no `sudo`:

```sh
sh packaging/linux/guard-setup.sh check
```

Each line starts with `yes`, `NO`, `less` or `?`. `NO` means Guard cannot be installed, or would not run. `less` means it would work with a part missing, and the line says which. `?` means the check could not find out, and the line says what to look at. It also names the coding agents it finds in the usual places, and says of each whether Guard would hold it.

## Build and install

From the root of the repository:

```sh
cargo fetch --locked
```

```sh
packaging/linux/build-deb.sh ~/guard-build
```

The build ends by printing the package’s SHA-256, a checksum. Copy the package to a folder only an administrator can change, and compare the checksum there with the one printed:

```sh
sudo install -d -o root -g root -m 0755 /var/lib/guard-package
```

```sh
sudo install -o root -g root -m 0644 ~/guard-build/guard_*.deb /var/lib/guard-package/
```

```sh
sha256sum /var/lib/guard-package/guard_*.deb
```

If they are the same, install it:

```sh
sudo apt install /var/lib/guard-package/guard_*.deb
```

The install prints every change it makes. That is a long list, and the last screen is the part to read: what is refused from now on, what is not, and what to do next.

Then log out and in again, and run `ssh-add`. Guard puts its own SSH agent in place of yours, and it starts with no keys in it, so `git push` over SSH may fail until you do. Start again any coding agent that was running.

## What changes on the machine

- Guard’s programs go in `/opt/guard`, its settings in `/etc/guard-linux`, and its log in `/var/lib/guard-linux`, which only an administrator can read.
- systemd starts Guard’s service with the machine, and a notifier when you log in. It also starts the analyser, a second program that looks through Guard’s log for suspicious patterns. The package turns that on.
- Two more small services stand between a session and the system. One passes on the names of servers a session looks up. The other passes on its messages to your desktop, over what is called the session bus.
- Accounts that no one can log in to are made for Guard’s SSH agent and for the service that looks up names.
- A rule is added to polkit, the part of Linux that decides who may act as the administrator, so that a session is refused. Another is added to `apt`, so that Guard checks the tools it trusts after each package change.
- Small programs of Guard’s are loaded into the kernel. They stay there if the service stops.
- `/usr/bin/ssh` is given to a group of Guard’s, so that no other program can interfere with it while it uses your keys.
- If your git settings store passwords in a file, git is pointed at Guard’s helper for that file.
- Claude Code and Codex are given a small hook, which tells them why something was refused. A company’s own Claude Code settings can leave it out: see [what Guard does only in part](limits.md#things-it-does-only-in-part).
- If you have Node.js, up to two settings for it are written in `~/.config/environment.d`, so that an agent that runs on Node.js can read its own files and login. They count from your next desktop login. One is written only if every Node.js that Guard finds accepts it, which needs version 22.14 or later. An older Node.js you install afterwards will not start with it: `sudo /opt/guard/bin/guard-setup node-flag` takes it away again. Without it, a Claude Code or Codex that Node.js itself runs, as older installs from npm are, is refused its own saved login.
- A memory dump of a program that runs with raised rights is no longer written.

Removing the package undoes these. [Removing Guard](remove.md) says what is left.

## Check that it worked

```sh
guard self-test
```

It puts a harmless file where AWS credentials and SSH keys are kept, tries to open each as an install script would, and removes them. It should say `All 2 file opens denied.` A place where you already have a real file is skipped. This shows that Guard refuses an install script. It does not show that your agent is held.

```sh
guard status
```

The first line shows your **Guard phrase**, four words. Every password prompt that Guard itself raises starts with the same four words. A command you start with `sudo` yourself, like those on this page, shows `sudo`’s own prompt, without them. The line that begins `In short:` is the one to read.

### Check that your agent is held

Start your agent and ask it to run this, with a credential file you really have:

```sh
wc -c ~/.aws/credentials
```

It only counts the bytes in the file, so the agent learns no secret even if it works. It should be refused, and `guard log` should then say that it was started by your agent. If it prints a number, or `guard log` does not name the agent, take it that your agent is not held.

`guard status` names each agent it finds and whether it is held.

## Which agents Guard holds

Guard on Linux holds Claude Code, Codex, Gemini CLI, Cursor’s command-line agent, GitHub Copilot CLI, OpenCode, Aider, Kiro CLI, Cline’s CLI and OpenClaw. It knows each by the name of its program, or by the folder that its installer, npm, uv, pipx or Homebrew puts it in. **It does not hold Amp or Goose, nor an agent built into an editor itself.** Those can read your credentials as you can. Nor does it hold an agent whose program you renamed, or Copilot CLI installed as root in `/usr/local/bin`, where AWS Copilot has the same name.

`guard status`, the `check` above and the install’s last screen name the agents found in the usual places, and say one of these:

- **held**: Guard refuses it what it refuses any agent.
- **held, but refused its own saved login too**: other programs of yours can change the agent’s program where it is installed, so Guard does not trust it with that login. It may ask you to sign in each time. The agent’s own installer or `npm install -g` avoids this.
- **held, but may be refused its own saved login too**: Guard does not know this very file. Start the agent again if it was updated, or install it again from a terminal of your own.
- **not held**: as above.
- **not told from here**: a script or a version manager starts the agent, and Guard did not find what it starts.

Update an agent from a terminal of your own, or let your editor do it, and then start it again. A session is refused a change to any agent’s program, except that Claude Code and Codex may each update their own copy.

All of this is for homes in `/home`, and the administrator’s. In a home kept elsewhere, Guard does not know which files are an agent’s.

## Upgrade

From the root of a clean copy of the new version, fetch the crates, and build into a folder that is not there yet:

```sh
cargo fetch --locked
```

```sh
packaging/linux/build-deb.sh ~/guard-build-new
```

Copy the package beside the first one, and compare its checksum with the one the build printed:

```sh
sudo install -o root -g root -m 0644 ~/guard-build-new/guard_*.deb /var/lib/guard-package/upgrade.deb
```

```sh
sha256sum /var/lib/guard-package/upgrade.deb
```

Every build has the same version number for now, so `apt` may do nothing. `dpkg` installs it all the same:

```sh
sudo dpkg --install /var/lib/guard-package/upgrade.deb
```

Your settings are kept. Each exception you gave with `guard allow` ends when Guard starts again.

## If it does not start

```sh
sudo /opt/guard/bin/guard-setup status
```

```sh
sudo journalctl -u guardd-linux -n 20
```

An install that fails part way says how it left the machine: Guard off, the Guard you had before put back, or the new one still starting. [When Guard is in the way on Linux](recovery-linux.md) says how to go on from there, and how to turn Guard off if the machine misbehaves.

Next: [Everyday use](everyday-use.md).
