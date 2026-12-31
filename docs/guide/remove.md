# Removing Guard

Removing Guard takes one command. It works whether or not Guard is running, and it must be run from your own terminal, since an agent’s session is refused it. On macOS, run it at the Mac itself: in a login over SSH, Guard refuses changes to itself.

## Linux

```sh
sudo apt remove guard
```

This stops the service, takes Guard’s programs out of the kernel, and puts back what the install changed: the ownership of `ssh`, your git settings, the settings for Node.js, the hooks for Claude Code and Codex, and the system settings. It deletes Guard’s log.

It ends with `left: none`, or names what it could not put back. In your git settings it puts back only the lines it changed, if you have edited the file since. A hook file you have changed is left as it is and named, so that you can take Guard’s lines out yourself.

If you installed from the script and not from the package, use this:

```sh
sudo /opt/guard/bin/guard-setup uninstall
```

Afterwards:

- Terminals that were already open still point at Guard’s SSH agent. Log out and in, or run `unset SSH_AUTH_SOCK` in each.
- What remains on purpose is the group `guard-ssh-client`, which has no members, the lines Guard wrote to the system’s journal, and the folder `/var/lib/guard-package`, where you put the package yourself.
- `sudo apt purge guard` clears away what is left of Guard’s own files. It puts no setting back. If the removal named a setting it could not restore, purge prints the old value and deletes the record of it, so put the setting back by hand first.

## macOS

```sh
sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall
```

Or choose **Uninstall Guard…** from the shield in the menu bar.

In a terminal it first asks whether to keep the history:

> Export Guard's history (its decision logs and exceptions) before it is deleted?

Type the name of a folder, or press Return to delete it.

It then removes the service, the app, the commands, the logs and the hooks, and puts Apple’s SSH agent back. It writes a list of what it did, `guard-uninstall-` and the time, in `/Library/Logs`, or in your Downloads folder when you started it from the menu. The list should end with `left: none`, followed by a line on what to check in System Settings and one that says where the list is. If you changed `/etc/codex/requirements.toml` and it still runs Guard’s hook, it is kept and named after `left:`. Take those lines out yourself, since the program they run is gone.

Afterwards log out and in, so that your terminals use Apple’s SSH agent again, and run `ssh-add` if you use one. If Guard’s programs are still listed under Full Disk Access in System Settings, remove them there.

## Your own files

Your credentials are where they were. Guard does not move or change them. If on macOS you gave Guard a secret of its own to keep, with `guard broker add`, the removal hands it back to you.

An agent or a package you run from now on can read everything you can. Guard leaves nothing behind that would stop it.

## If the removal does not finish

On macOS, or after an install from the script, run the same command again. It carries on from what is left.

With the Linux package, running `apt` again does nothing, since the package is already gone. Use this, if the file is still there:

```sh
sudo /opt/guard/bin/guard-setup uninstall
```

If that cannot run either, [the recovery page](recovery-linux.md#by-hand) has the steps by hand, and how to start the machine without Guard.
