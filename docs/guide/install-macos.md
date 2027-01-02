# Installing on macOS

Read this first: Guard does not run on an ordinary Mac today. It needs the Endpoint Security entitlement, a permission Apple gives to security tools, and does not have it. Without it, macOS starts Guard only where System Integrity Protection is switched off, and that should happen only in a virtual machine you can throw away. **Do not switch System Integrity Protection off on a Mac you use.** It protects you from more than Guard does.

So this page is for trying Guard in a macOS virtual machine. It has been tested on macOS 26 and 27.

## What you need

- A macOS virtual machine with System Integrity Protection off, and nothing in it you would miss.
- Rust, installed with `rustup`, with its stable version: `rustup toolchain install stable`. Also Apple’s Command Line Tools.
- A clean copy of this repository that no agent has worked in, since the administrator will run what you build.

Use the virtual machine’s own screen, not a login over SSH. A new install limits what an SSH login may do, and changing Guard is part of that.

## Build and install

From the root of the repository, build into a new folder:

```sh
packaging/make-payload.sh ~/guard-payload
```

The last line it prints is a checksum. Give it to the installer in place of `HEX`, so that it refuses anything that changed since the build:

```sh
sudo ~/guard-payload/bin/guard-setup install --from ~/guard-payload --expect-sums HEX
```

The installer numbers its steps and says what each one changes. One of them asks you to grant **Full Disk Access**, in System Settings under Privacy & Security, to Guard’s service, `guardd`, which cannot start without it. The installer prints where it is. It may be listed as “Guard Daemon” or as `guardd`.

Then log out and in again and run `ssh-add`. Guard puts its own SSH agent in place of Apple’s, and it starts with no keys in it. Start again any coding agent that was running.

## What changes on the Mac

- Guard’s programs and settings go in `/Library/Application Support/Guard`.
- Its log goes in `/Library/Logs/Guard`, which only an administrator can read.
- `Guard.app`, a shield in the menu bar, goes in `/Applications`.
- The commands `guard` and `guard-launch` go in `/usr/local/bin`.
- macOS is told to start Guard’s service with the machine, and the notifier, the menu and the SSH agent when you log in.
- Claude Code and Codex are given a small hook, which tells them why something was refused. A company’s own Claude Code settings can leave it out: see [what Guard does only in part](limits.md#things-it-does-only-in-part). If a `/etc/codex/requirements.toml` is there already, the installer leaves it alone.

Nothing is sent anywhere, and Guard does not look for updates.

## Check that it worked

```sh
guard self-test
```

This puts harmless files where credentials are normally kept, tries to open each one as an agent and as an install script would, and removes them. Its last lines should say that all the file opens were denied. Places where you already have a real file are skipped.

```sh
guard status
```

The first line shows your **Guard phrase**, four words. Every password prompt that Guard itself raises starts with the same four words. A command you start with `sudo` yourself shows `sudo`’s own prompt, without them. After that it should say that Guard is running and enforcing.

The shield in the menu bar is green when all is well, and red when Guard is not running.

## If it does not start

The usual causes are System Integrity Protection still being on, and Full Disk Access not granted. This changes nothing and says how the service last ended:

```sh
sudo '/Library/Application Support/Guard/bin/guard-setup' status
```

Next: [Everyday use](everyday-use.md). To take it off again: [Removing Guard](remove.md).
