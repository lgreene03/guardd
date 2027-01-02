# Everyday use

Guard watches coding agents and install scripts, and everything they start. It does not judge what you type yourself, so your own terminal should behave as it did before. The one thing it judges there is the install and build scripts that packages bring. If anything else you run yourself stops working after the install, that is a fault in Guard.

## Working with an agent

Ask it to read, edit, build, test and commit, and you should notice nothing. You will notice Guard when the agent does one of these:

- **Opens a credential.** This is refused, and a notification says so. Guard’s hook also tells Claude Code and Codex why, and asks them to leave that step if it failed, go on with the rest and tell you what was refused. `guard coverage` says when it last ran.
- **Changes settings that decide what runs**, such as your editor’s settings or a git hook in the project. This is allowed and you are told, because it is worth a look.
- **Changes your own start-up files, or settings of yours that can run something**, such as `~/.zshrc` or `~/.gitconfig`. This is refused, and neither an exception nor a pause allows it. Make that change yourself.
- **Works outside the folder it was started in.** A project’s settings files are refused in another project of yours, apart from the agent’s own settings, which it may change there and you are told. An agent may still clone a repository or add a worktree beside its project or in a temporary folder, and work there: you are told once for each. On macOS it may not make a link among your other projects after a clone.
- **Deletes or overwrites many files outside its project at once.** After 50 within ten seconds, more are refused for five minutes. A slower run is allowed, and you are told at the 100th file within an hour. In a git repository, the whole repository counts as the project, unless the repository is your `Documents` folder or one like it.
- **Runs `rm` on your whole home folder**, on a folder above it, or on one of its standard folders, such as `Documents`, `Desktop`, `Downloads` or `.ssh`, on purpose or through a stray space or an empty variable. `rm` is refused before it starts, so nothing is deleted. On Linux the error then speaks of a shared library that cannot be opened; nothing is wrong with the library. To empty one of these folders, do it in your own terminal.
- **Renames many of your files to add the same ending**, such as `.locked`, in its project or in your home folder. You are told once, at the 20th file within an hour, and that stops nothing by itself. Files it encrypts into new ones before it deletes the old ones are not told of this way. If you did not ask for it, stop the agent and check your files against a backup.
- **Uses `sudo`.** This is refused. Run that step yourself.
- **Connects to a server for the first time in a session.** It is allowed and you are told. Places that packages and code usually come from, such as GitHub, are told once a week.
- **Sends a lot of data beyond this machine.** It is allowed, and you are told how much and where. For an agent’s commands the limit is usually 10 MB to one place, and for an install script 2 MB in all.

Start an agent in a project folder, not in your home folder. From the home folder Guard cannot tell what the project is. It then refuses changes to the settings files of every project, and it only tells you of many files deleted or overwritten, and never stops that. An `rm` of your whole home folder it still refuses.

On Linux, some ways of installing an agent put it where your other programs can change it, as pnpm and Bun do with Claude Code and Codex. Guard still holds such an agent, but does not trust it with its own saved login, so it may ask you to sign in each time. `guard status` says which agents this is so for, and [Installing Guard on Linux](install-linux.md#which-agents-guard-holds) says what avoids it.

## Installing packages

`npm install`, `cargo build`, `bundle install` and installing a Python package work as usual for nearly everything. The scripts that packages bring are held more tightly than an agent is, even when you ran the install. They may not read `.env` files, though they may read templates such as `.env.example`. Nor may they add programs to the folders your shell looks in, add git hooks or start a coding agent. A package that truly needs one of these will fail to install, and [When Guard stops something](when-guard-stops-something.md) says what to do.

To publish a package, use your own terminal. In a session, nothing may read the tokens that npm, Cargo, RubyGems and Python’s tools publish with.

## git and SSH

Git over SSH works from a session through your SSH agent, the small program that holds your keys. An agent can sign in with a key while the SSH agent holds it, but cannot read or copy the key.

This makes `ssh-add` matter. After an install, log out and in and run it, or `git push` from an agent fails. The `ssh` program tries your key file first each time, which is refused, and then asks the SSH agent. So a notification about your SSH key after a push that worked is harmless.

You are told the first time anything in a session signs in to a server that is new to your account, as far as Guard has seen. On Linux, an agent that runs its commands in a sandbox of its own cannot use `ssh` at all.

Git over HTTPS depends on where your login is kept:

- On macOS, Apple’s own git may use its stored login in a session.
- On Linux, git can use a login stored in `~/.git-credentials` or `~/.config/git/credentials`, through a helper that Guard sets up when git was already set to store it there.

## Command-line tools and their logins

A tool’s own login can be read by that tool alone, and only where Guard can be sure which program it is. On macOS this works for GitHub’s own build of `gh`, Amazon’s own build of `aws` and HashiCorp’s `terraform`, and for `kubectl` and `docker` where the installer found them. Homebrew’s `gh` works if you install Guard with `--bind-tools`. Remember that `gh` can print its own login, so an agent can then get at it. Homebrew’s `aws` is refused.

Guard knows Homebrew’s copies of `gh`, `kubectl` and `docker` by their exact content, so after Homebrew upgrades one, it is refused its login until you run this. Add `--gh` if `gh` was not bound before, or lost its place when you upgraded Guard. It shows what it found and asks first; agree only to what you installed yourself.

```sh
sudo '/Library/Application Support/Guard/bin/guard-setup' bind-tools
```

On Linux, none of these can read its login in a session. Installing with `--bind-tools` changes that for Ubuntu’s own `git` and `gh` alone, and changes the whole machine.

Nothing in a session may use the logins of `gcloud` or `az`. Where a tool is refused, run it in your own terminal.

## Docker

On Linux, anyone who can talk to Docker can become the administrator through it, and so can an agent of yours. By default Guard tells you when an agent does this, and does not stop it. Installing with `--root-sockets all` refuses it, and then agents cannot use Docker, Podman, LXC or Incus.

On macOS, Guard tells you when an agent tries to use Docker, Colima, OrbStack, Rancher Desktop or a Podman machine, once a week for each, and does not stop it. It may tell you again after Guard restarts. An older Colima or Rancher Desktop, one built on Lima before 2.3.0, is refused: it passes its socket through `ssh`, and an agent may not use an SSH connection it did not start. A container can read any folder shared with it, so in the engine’s settings share only the folders your work needs. On either system, what happens inside a container is outside what Guard sees as the session.

## How often you will hear from it

An agent’s session gives one notification for each file, and no more than six arrive in a minute, at most three of them for things that were only told. The rest are put together into one. `guard log` has them all. How often false alarms happen in real work has not been measured.
