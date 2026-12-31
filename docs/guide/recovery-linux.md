# When Guard is in the way on Linux

This page is for a machine that Guard is troubling: it refuses something it should not, everything is slow, or you cannot log in. Start at the top and stop at the first step that helps.

Every command here is yours to run and none is an agent’s. They need `sudo`, and an agent’s session is refused `sudo` and everything polkit decides. Run them in a terminal of your own, not in one an agent opened.

Tests check that every path and service named here is one the installer writes, and an installer’s check in a virtual machine turns Guard off and on and uninstalls it. **The steps at the boot menu, in recovery mode and under “By hand” have not been tried yet.** They are marked below.

## Guard refuses something it should not

Guard never judges what you type in your own terminal, but for the install and build scripts of packages. So the quickest way is often to run that one step there yourself.

```sh
guard log
```

It names what was refused, and the command that allows it where an exception is possible, such as this one:

```sh
guard allow ~/.aws/credentials --tool cat --for 1h
```

To let agents read most of your credentials for a while:

```sh
guard pause 15m
```

`guard resume` ends that. If one kind of refusal is no use to you, [change that setting](when-guard-stops-something.md#turn-one-part-off) and leave the rest on.

## Everything is slow, or programs hang

Stop Guard, and see whether it helps:

```sh
sudo systemctl stop guardd-linux
```

From then on Guard refuses an agent none of your files. If the machine is as slow as before, it was not Guard. Start it again:

```sh
sudo /opt/guard/bin/guard-setup restart
```

If programs hang so that you cannot type the command, wait a few minutes. Guard watches itself, and ends and starts again where it is stuck. If you still cannot, use a text console or start the machine without Guard, both below.

If it was Guard, please report it, as `CONTRIBUTING.md` in the repository says. Run `sudo guard diagnose` before you stop it, if you can. It writes a folder where you are, with versions, settings and counts, and none of your files’ content. It can name accounts and folders, so read it before you send it to anyone.

## Turn Guard off until you turn it on

```sh
sudo systemctl disable --now guardd-linux
```

It stops now and does not start with the machine. Two things stay:

- **Guard’s small programs in the kernel** go on refusing agents a few things, such as asking another program to start something for them. They end when the machine starts again. They do not judge what you do yourself.
- **Guard’s SSH agent** answers no one while Guard is off, since it cannot tell you from an agent. In a terminal where `ssh` or `git push` cannot sign in, run `unset SSH_AUTH_SOCK`, and `ssh` uses your key files.

To turn it on again:

```sh
sudo systemctl enable guardd-linux
```

```sh
sudo /opt/guard/bin/guard-setup restart
```

Installing or upgrading Guard turns it on again too.

**While it is off, an agent or an install script can read everything you can.** `guard status` says that Guard is not running, and why.

## You cannot log in

Try a text console, which does not need the desktop. Press Ctrl+Alt+F3, log in there with your name and password, and turn Guard off as above. Ctrl+Alt+F1 or F2 goes back to the desktop.

A login over SSH does as well, unless you set `--remote-sessions` to `told` or `refused`. With either, such a login is held as an agent is, and `sudo` is refused to it.

If neither works, start the machine without Guard.

## Start the machine once without Guard

*Not yet tried on a machine.*

1. Restart the machine. As it starts, hold Shift, or press Esc a few times on a newer machine, until the GRUB menu shows.
2. With the first line, “Ubuntu”, chosen, press `e`.
3. Find the line that begins with `linux`. Go to its end and add a space and this:

   ```text
   systemd.mask=guardd-linux.service
   ```

4. Press Ctrl+X or F10 to start.

Guard does not run this time, and its programs are not in the kernel. The change is for this one start. Before you restart again, turn Guard off or remove it, or it starts as usual.

If the machine does not get as far as a login, choose “Advanced options for Ubuntu” in the same menu, then a line that ends in “(recovery mode)”, then “root”. Guard is not started there. *Not yet tried either.* These turn it off:

```sh
mount -o remount,rw /
```

```sh
systemctl disable guardd-linux
```

```sh
reboot
```

## Remove Guard

```sh
sudo apt remove guard
```

If you installed it from the script, or `apt` says that Guard is not installed though it still runs:

```sh
sudo /opt/guard/bin/guard-setup uninstall
```

Both end with what is left, or `left: none`. [Removing Guard](remove.md) says what they put back.

## An install or upgrade failed

Its last lines say which of these it left:

- **GUARD IS OFF.** No Guard was on before, so Guard’s services are stopped and disabled. The files are there.
- **Whether Guard is off is not known.** No Guard was on before, and systemd did not say that each service is stopped. It names each, and `systemctl status` with that name shows it.
- **The Guard that ran before is put back.** Its programs, services and settings are as they were, unless a list follows with the heading “NOT put back”. Each line of the list names one thing, with the command that mends it where there is one. What `--bind-tools`, the git helper and the protection of `ssh` change on the machine is never put back by a failed run, and is listed if the run was changing it.
- **The guardd-linux it put in place runs.** A later step failed, such as making the SSH agent.
- **The guardd-linux it put in place is still starting.** It had not said within two minutes that it started, and it is alive, so it is left to go on. The old one is not put back for being quicker, since a hostile program could make the machine slow on purpose to keep an upgrade off. `guard status` says once it is on. If it never is, see [Back to the version before](#back-to-the-version-before).

A Guard that was on is never turned off for you, even if neither the new one nor the old one starts: it goes on trying, and the last lines say so.

Put right what it names and run the command its last line gives. Or remove Guard, as above.

A run killed outright, by `kill -9` or a power cut, puts nothing right and says nothing. Run the same commands after one.

### Back to the version before

*Not yet tried on a machine.*

For a new version that hangs, or that you do not want. An earlier version goes over it as an upgrade does, and your choices are kept. You need the files of that version, since Guard keeps no copy of it.

From its package:

```sh
sudo dpkg --install guard_OLD.deb
```

From the folder it was installed from, which only root can write, as at an install:

```sh
sudo sh FOLDER/guard-setup.sh upgrade --programs FOLDER
```

It can take a minute and a half to stop one that hangs. With neither to hand, turn Guard off, as above, until you have a version that starts.

If only settings were changed, the version is the same one. The last lines of the failed run give the commands that bring the old settings back: they put the changed lines of Guard’s record of its settings back, then run an upgrade, which reads every setting there. Where no command can carry an old value, those lines name each setting and what it was. Use the lines of the first run that failed: another run over the same settings has only those to go back to, so it cannot give the old ones. If the upgrade stops before it begins, as over SSH where it asks for `--remote-over-ssh`, the record already holds the old settings while Guard still runs with the new ones: run the upgrade again as it asks.

### By hand

*Not yet tried on a machine.*

If the uninstall itself cannot run, these take away what matters. Go in this order. A line that says something is not there is no trouble.

1. Turn it off, and the services beside it:

   ```sh
   sudo systemctl disable --now guardd-linux.service
   sudo systemctl disable --now guard-dns.service
   sudo systemctl disable --now guard-analyse.service
   sudo systemctl disable --now guard-ssh-agent-$(id -u).service
   sudo systemctl --global disable guard-notify.service
   sudo systemctl --global disable guard-bus-proxy.socket
   ```

2. Remove Guard’s rule for polkit. **Do this before you remove Guard’s programs.** The rule asks one of them, and refuses everyone where it is gone.

   ```sh
   sudo rm /etc/polkit-1/rules.d/00-guard-linux.rules
   ```

3. Remove what makes other programs run Guard’s:

   ```sh
   sudo rm /etc/apt/apt.conf.d/80guard-linux
   sudo rm /etc/profile.d/guard-ssh-agent.sh
   sudo rm /etc/claude-code/managed-settings.d/50-guard.json
   ```

   In `/etc/codex/requirements.toml`, take out the lines that run `/opt/guard/bin/guard`.

4. See whether Guard holds `ssh`:

   ```sh
   dpkg-statoverride --list /usr/bin/ssh
   ```

   Only if it answers `root guard-ssh-client 2755 /usr/bin/ssh`, give `ssh` back the owner and mode it has in Ubuntu. Any other answer is a setting of your own, and none means there is nothing to do.

   ```sh
   sudo dpkg-statoverride --remove /usr/bin/ssh
   sudo chown root:root /usr/bin/ssh
   sudo chmod 755 /usr/bin/ssh
   ```

5. If `git config --global --get-regexp 'credential.*helper'` names `/opt/guard/bin/git-credential-guard`, run `git config --global --edit` and put `store` in its place.

6. If you installed the package, remove it too, or its next upgrade turns Guard on again:

   ```sh
   sudo apt remove guard
   ```

7. Restart the machine, which takes Guard’s programs out of the kernel.

What is left does nothing by itself: the programs in `/opt/guard`, the settings in `/etc/guard-linux`, the log in `/var/lib/guard-linux`, and the units in `/etc/systemd/system` whose names begin with `guard`. Settings for memory dumps stay changed, in `/etc/sysctl.d/zz-guard-linux-dumps.conf` and, with `--bind-tools`, `/etc/sysctl.d/zz-guard-linux.conf`; `/etc/guard-linux` holds the values from before, so read those before you delete it.

## If Guard keeps failing by itself

systemd starts Guard again whenever it ends, and never gives up. That is on purpose: a limit is something a hostile program could try to reach.

- **It ends before it guards anything**, as where the kernel lacks something it needs. After five of these in a row each try waits first, up to a minute, so the machine is not kept busy and the journal does not fill. The journal says once that the waits begin. `guard status`, `sudo guard diagnose` and `sudo /opt/guard/bin/guard-setup status` say how many there were and the last reason. Until a start succeeds, agents are refused only what Guard’s programs in the kernel refuse, if an earlier start put them there.
- **It ends after it was guarding.** It is started again at once, each time, since any wait would leave your files open for that long. If that repeats, turn it off as above.
- **Its program is missing.** `guard status` says so. Install Guard again. If the program was only away for a moment and is back, run `sudo /opt/guard/bin/guard-setup restart`: Guard may start by itself within a minute, or not before the machine does, by how it was started and by the version of systemd. Only root can take the program away.

The journal keeps at most 10,000 of Guard’s lines in 30 seconds, and says how many it left out. An agent can reach that by opening files it is refused over and over, so a warning may be missing from `journalctl -u guardd-linux`, and from the warnings that `guard-setup status` takes from there. Whether Guard is running does not depend on it: `guard status` and the installer ask Guard and systemd. Nor does the decision log, which `guard log` reads: it is a file of its own.
