#!/bin/sh
# guard-setup.sh. This check comes first, within the script's first
# kilobytes, which the shell has read before it runs anything: run as root,
# the script must be a file only root can change, in folders only root can
# change, none a link, since a shell reads its script as it runs and would
# run, as root, whatever another account added to it.
if [ "$(id -u)" = 0 ]; then
	gs_self=${0#./}
	case $gs_self in /*) ;; *) gs_self=$(pwd -P)/$gs_self ;; esac
	case $gs_self in
	*/./* | */../* | */. | */..) gs_bad="its path has a . or .. in it" ;;
	*) gs_bad="" ;;
	esac
	gs_p=$gs_self
	while [ -z "$gs_bad" ]; do
		gs_o=$(stat -c '%u %a' -- "$gs_p" 2> /dev/null)
		if [ -L "$gs_p" ]; then
			gs_bad="$gs_p is a link"
		else
			case $gs_o in
			"0 "*) [ $((0${gs_o#0 } & 022)) = 0 ] || gs_bad="$gs_p may be written by others than root" ;;
			*) gs_bad="$gs_p is not root's, or not there" ;;
			esac
		fi
		[ -n "$gs_bad" ] || [ "$gs_p" != / ] || break
		gs_p=$(dirname -- "$gs_p")
	done
	if [ -z "$gs_bad" ] && { [ ! -f "$gs_self" ] || [ "$(stat -c %h -- "$gs_self")" != 1 ]; }; then
		gs_bad="it is not a regular file with one name"
	fi
	if [ -n "$gs_bad" ]; then
		echo "guard-setup: as root, run this script only from a file only root can change, in folders only root can change, none a link, such as the copy in the programs folder; $gs_self: $gs_bad" >&2
		exit 1
	fi
fi

# guard-setup.sh: Guard on a developer's own Ubuntu 24.04 machine: install
# it, upgrade it, remove it, or say what is there. Run as root, through
# sudo. It downloads nothing.
#
#   guard-setup.sh install --programs DIR [--bind-tools | --no-bind-tools] [--ssh-agent | --no-ssh-agent] [--ssh-protection | --no-ssh-protection] [--git-helper | --no-git-helper]
#                          [--session-bus told|refused] [--path-lookalike off|told|refused] [--developer NAME]
#                          [--canaries | --no-canaries]
#                          [--remote-sessions off|told|refused [--remote-over-ssh]]
#                          [--content-sessions off|told|refused (--handler NAME=own:PATH | --handler NAME=child:PATH | --handler NAME=mediator:PATH)...]
#                          [--exposed-sessions off|told|refused [--listing-interval-s SECONDS]]
#                          [--root-sockets told|scripts|all]
#                          [--tripwire off|told|paused|stopped [--tripwire-threshold N] [--tripwire-window-s SECONDS]]
#                          [--input off|told|refused] [--history off|told]
#                          [--session-tools off|told]
#                          [--device-capture off|told|refused] [--device-raw off|told|refused]
#                          [--volumes off|told [--volume MOUNT]... [--volume-own MOUNT]...] [--no-volume] [--no-volume-own]
#                          [--log-level decisions|sessions|all]
#                          [--analyse on|off [--analyse-model NAME [--analyse-server-user ACCOUNT] [--analyse-server-file PATH]]]
#                          [--analyse-detector DETECTOR=off|shadow|told]...
#                          [--analyser-action off|told|paused [--analyser-hold DETECTOR]... [--analyser-per-day N]]
#                          [--traces off|told|refused]
#                          [--disguise off|told]
#                          [--attach off|told|refused] [--signals off|told|refused]
#                          [--guard-files off|told|refused] [--guard-signals off|told|refused]
#                          [--exec-by-fd off|told|refused] [--hidden-attributes off|told]
#                          [--trace-programs off|told|refused]
#                          [--system-secrets off|told|refused]
#   guard-setup.sh upgrade --programs DIR [--developer NAME] [--remote-over-ssh]
#   guard-setup.sh check
#   guard-setup.sh uninstall
#   guard-setup.sh status
#   guard-setup.sh ssh-agent enable --user NAME
#   guard-setup.sh ssh-agent disable
#   guard-setup.sh set NAME VALUE
#   guard-setup.sh restart
#   guard-setup.sh repair-holds
#   guard-setup.sh node-flag [--remove]
#
# check       says what this machine has of what Guard needs, and what Guard
#             does without it; it changes nothing and needs no sudo, so it
#             can be run from the source before anything is built.
#
# --programs  a folder holding guardd-linux, built with `cargo build
#             --release -p linux-client`, guard, built with `cargo build
#             --release -p guard`, this script as guard-setup.sh, and,
#             unless --no-git-helper is given, git-credential-guard, built
#             with `cargo build --release -p git-credential-guard`: it and
#             every folder above it root's and writable by no one else, and
#             so each of them, since they are copied into /opt/guard/bin and
#             run as root or set-group-ID, the script by apt after each run
#             of dpkg. The script run must be that copy: run as root from a
#             file another account could change, it stops before anything
#             else. Unless --no-ssh-agent is given it holds guard-ssh-agent
#             too, built with guardd-linux; and guard-bus-proxy, built with
#             it, is installed whenever the folder holds it. With --analyse on
#             it holds guard-analyse, built with cargo build --release -p
#             analyse, and guard-analyse.service, packaging/linux/guard-analyse.service,
#             each root's alone as the rest are.
#
# --remote-sessions, off by default, makes every SSH login a session of its
#             own, told or refused: its root is sshd's process for the login,
#             so the developer's own work over SSH is refused sudo, polkit's
#             requests and any change to Guard, told keeping R-027's and
#             R-028's refusals, and this machine is then
#             administered only at its console, or from a login as root, which
#             is not contained. So it is off unless given, and refused from an
#             SSH login, known by sshd's file among this run's own ancestors,
#             never by the SSH_ variables, unless --remote-over-ssh asks for it
#             all the same;
#             and it is written last, once guardd-linux runs without it, so an
#             install made from an SSH login is whole whatever the switch then
#             makes of the login. upgrade keeps it as recorded, and so does
#             install where it is not given.
#
# --content-sessions, off by default, makes what a program that handles
#             untrusted content starts that is not its own code a session of
#             its own, told or refused: each handler, a browser, a mail or
#             chat client, a viewer, or a mediator that opens files for a
#             confined one, named by its packaged files, --handler
#             NAME=own:PATH for each of its own images and NAME=child:PATH for
#             a program it may start that is no root, or NAME=mediator:PATH
#             alone for a mediator, whose every exec is a root. Each line is
#             judged by the new guardd-linux --check-handler, which refuses a
#             shell, an interpreter, a general tool, a deputy, a loader, a
#             set-user-ID file and a file the account can write, and its
#             file's MD5 must be the one its package recorded, before anything
#             changes. upgrade keeps both as recorded, judging each again: a
#             line refused whatever its file stops it, but one whose file now
#             fails is kept and said, as guardd-linux keeps it, marking by its
#             path alone. install keeps both where neither is given.
#
# --exposed-sessions, told by default, makes what a
#             process listening beyond loopback starts that is not its own code
#             a session of its own, told or refused, and off leaves it off: a
#             development server's compilers and shells, a notebook's
#             kernels, and a terminal a server on 0.0.0.0 serves,
#             which are then refused sudo, polkit's requests and any change to
#             Guard. --listing-interval-s says how often a listing marks
#             listeners whose socket was handed to them rather than listened,
#             a minute unless given. upgrade keeps both as recorded, and so
#             does install where they are not given.
#
# --attach, --signals, --guard-files, --guard-signals, --exec-by-fd,
#             --hidden-attributes and --trace-programs, each OFF by default,
#             turn on a BPF program of Guard's that has not yet run in a
#             virtual machine, each as guardd-linux's option of the same
#             name: told lets what the program judges through and tells it,
#             refused refuses it, off, which the unit gives as no flag, judges
#             none. --hidden-attributes takes off or told alone, since the
#             hook it is on also carries setcap and package installs. They
#             are one table, below, applied to each name; install keeps a
#             recorded one that is not given and clears it when given off,
#             and upgrade keeps all as recorded. What each judges is in the
#             usage of guardd-linux.
#
# --root-sockets, told by default, says which sessions are refused a
#             connection to a socket as good as root, one a container runtime,
#             a virtual machine manager or a disk group's service listens on:
#             told refuses it to no session but an exposed or a content one,
#             where those kinds are on; scripts refuses it to an install or
#             build script's session too, wherever it runs; all refuses it to
#             every session, a coding agent's among them, which then loses
#             docker, podman, lxc and incus. The developer, and whatever runs
#             outside every session, is never refused. upgrade keeps it as
#             recorded, and so does install where it is not given.
#
# --tripwire, told by default, is the probing tripwire:
#             a session refused --tripwire-threshold different things (5
#             unless given) within --tripwire-window-s seconds (600 unless
#             given) is told to the developer, or with paused its processes
#             are stopped until guard tripwire resume, or with stopped
#             ended; off counts nothing. upgrade keeps all three as
#             recorded.
#
# --input, told by default, sets how a session's connection to a display,
#             audio or accessibility server is judged (R-035): told lets it
#             through and tells it, refused refuses it for every kind of
#             session, off judges none. A headed browser or a desktop test an
#             agent runs connects to these in ordinary work, which is why
#             told is the default. upgrade keeps it as recorded, and an
#             install made before it has none recorded, which reads as told.
#
# --history, told by default, sets whether a session's write to the history a
#             shell or a command keeps is told (R-100): bash's, zsh's, sh's,
#             fish's and the interpreters' and database clients', once for
#             each session and file. Told only, never refused, since most
#             interactive shells rewrite their history when they end; off
#             tells none. --traces (R-044) judges a history in /home or /root
#             first, so with --traces refused, the default, or told this tell
#             is made only for a history in another home, and with --traces
#             off for each. upgrade keeps it as recorded, and an install made
#             before it has none recorded, which reads as told.
#
# --system-secrets, refused by default, sets how a session's open of a file
#             that holds the machine's own secrets is judged (R-101): host
#             keys, keytabs and Kerberos caches, the stores of sssd and
#             samba, WireGuard, IPsec and TLS keys, a Kubernetes node's keys,
#             relay logins and mail spools, and the password files. refused
#             refuses the keys and tells the password files, which useradd,
#             passwd and getent read by design; told tells every one and
#             refuses none; off judges none. Only a session running as root
#             can open them, and a process outside every session is never
#             judged. The unit gives nothing for refused, its default, which
#             upgrade keeps as recorded, as an install made before it has
#             none recorded reads as refused.
#
# --session-tools, told by default, sets whether a session's first run of
#             each program of a named kind is let through and told (R-103): a
#             prompt program such as zenity or pinentry, a program that
#             captures the screen, the clipboard, sound or video, a password
#             cracker, a cryptocurrency miner, a mail-sending program, and
#             kmod, the one file insmod, modprobe, rmmod and lsmod are on
#             current distributions (unverified here); and each command
#             that does one of a few things malware does, such as running
#             what curl fetches as it arrives.
#             off tells none; refused is not offered, since a
#             program's name is not its identity. upgrade keeps it as recorded, and an install made
#             before it has none recorded, which reads as told.
#
# --device-capture and --device-raw set how a session's open of a device node
#             is judged (R-102), by the node's type and numbers: capture, an
#             input, video, sound or framebuffer device or a node that injects
#             input, told by default, since a headed browser or a desktop test
#             opens them as ordinary work, or refused to refuse them; raw, a
#             block device, a SCSI generic or NVMe node or kernel memory,
#             refused by default for an open
#             for writing and told for a read, told to tell both. off judges
#             none of its class, and with both off Guard's BPF program is not
#             loaded. An agent flashing a card is refused: run it yourself,
#             outside the session. upgrade keeps both as recorded, and an
#             install made before them has none recorded, which reads as the
#             defaults.
#
# --volumes, told by default, sets whether a session's first write to, and
#             first open of a file on, a removable disk or a share outside
#             its project is let through and told (R-036): told does,
#             off judges none. Told only, never refused, since fanotify
#             reports a use after it is made. A first install given no
#             --volumes names the file system the developer's home is on,
#             if it is not the root's, as their own. --volume MOUNT, which may repeat, names a mount point
#             that is removable whatever its disk says, as a loopback image
#             or a USB disk that reports itself fixed; --volume-own MOUNT,
#             which may repeat, names one that is the developer's own and is
#             never judged. A mount point is an absolute path of letters,
#             digits and . _ + - @ : , = / alone, at most 4095 bytes, which
#             neither a unit's command line nor setup.conf could read
#             otherwise; one that is not goes in a drop-in of the unit.
#             --no-volume and --no-volume-own clear each list. install keeps
#             what is recorded where it is not given, upgrade always does,
#             and an install made before the choice has none recorded, which
#             reads as off and is written so by the next upgrade.
# --disguise, told by default, tells of a disguised name or program, and
#             never refuses: a session's make or write of a file whose name
#             reverses its display, hides a character or ends in a space, or
#             is a dot name in /tmp, /var/tmp or /dev/shm, and its run of a
#             program with a document's name, named like a system program
#             where anyone can write, hidden there, run from /dev/shm, a copy
#             of a system program under another name or packed, is let
#             through and told; off judges nothing and marks nothing.
#             upgrade keeps it as recorded.
#
# --path-lookalike, refused by default, is what guardd-linux does with a
#             session's putting a file, a folder or a link named guard,
#             guard-launch, guard-setup or git-credential-guard in a folder on
#             the PATH that R-013 names, such as /usr/local/bin or
#             ~/.local/bin, where a fake one could take what is typed into the
#             real one: an open for writing is refused, and a rename or a link
#             seen once made is held, or removed if a link, since fanotify
#             refuses neither; told lets it through and tells it once for each
#             session and folder where R-013 does not refuse it; off leaves it
#             to R-013 alone. A folder on the PATH that R-013 does not name is
#             not judged. upgrade keeps it as recorded.
#
# --log-level, decisions by default and sessions where a new install turns the
# analyser on, says which events of a session the
#             decision log records beside its decisions: sessions adds each
#             program a session runs, all adds each file a session opens
#             under a home folder or in a system place Guard lists (logs,
#             release and package records, network, login and password
#             settings, web roots), and each file it creates below a home
#             folder, in /tmp, /var/tmp, /dev/shm, a volume's mount point or
#             a web root, outside the folders that builds make, at most 100 a
#             second for each session. Either makes the log grow with what
#             sessions do, which has not been measured on Linux. What the
#             developer runs outside every session is recorded only where a
#             rule decides, as for a protected credential it opens.
#             upgrade keeps it as recorded.
#
# With none of the analyser's options given, install turns it on where the
#             programs folder holds it, with discovery_burst told, every other
#             detector in shadow and the decision log at sessions, which adds
#             each program a session runs and no file it opens. --analyse off,
#             or --log-level decisions, leaves it off. Where a choice is
#             recorded, off among them, install and upgrade both keep it.
#
# --analyse on installs Guard's analyser: guard-analyse
#             watch, run as root in a service of its own, guard-analyse.service,
#             narrowed as its unit says, which reads the decision log and writes
#             what it finds to /var/lib/guard-linux/analyse/findings.jsonl, root's alone,
#             and tells and blocks nothing. Its configuration,
#             /etc/guard-linux/analyse.json, root's, mode 600, names every
#             detector in shadow and is written again from the choices recorded
#             in setup.conf by each install and upgrade, so a change made to it
#             by hand does not last. With no --analyse-model its backend is off,
#             which still runs every deterministic detector. --analyse-model
#             NAME makes it ask the model NAME of the server on this machine's
#             loopback port 11434, Ollama's, run by --analyse-server-user, ollama
#             unless given, an account that must be here and be neither root's
#             nor the developer's, from --analyse-server-file, /usr/local/bin/ollama
#             unless given, whose SHA-256 is recorded in the configuration as the
#             file is when install runs, once it and every folder above it are
#             root's alone; the analyser asks nothing of a server whose file
#             differs, so once the server's file changes, install with
#             --analyse-model NAME again, and the server's options where they
#             are not the defaults, to record its digest anew. This
#             installer makes no account. The analyser reads the opens, creates and
#             moves of a session, which the decision log writes at the level all
#             alone (more records, so a larger log: rotated and bounded as the
#             log always is), so with --analyse on the level is all unless
#             --log-level says otherwise; at sessions it sees each program a
#             session runs, and at the default, decisions, little beyond the
#             blocks. upgrade keeps it as recorded and refuses these options; status says
#             whether it is on and where its findings are; uninstall removes its
#             service, its configuration and its findings with their rotated
#             files.
#
# --analyse-detector DETECTOR=STATE, once for each detector, needs --analyse
#             on and sets that detector's state in the analyser's
#             configuration: off, shadow, which writes what it finds and tells
#             no one, or told, which also sends it to guardd-linux, whose
#             notifier shows it to the session's account under R-040. A told
#             detector stops and refuses nothing. hold is --analyser-hold's to
#             give, and one detector may not be named by both. upgrade keeps
#             them as recorded and refuses the option; install again keeps
#             each not named. credential_sweep, which watches the programs
#             outside every session, is off or shadow and nothing else: shadow
#             unless given, and once off, here or by hand in that file, off
#             until it is named again or the analyser itself is turned off.
#
# --analyser-action, off by default, says what guardd-linux does with a
#             request of the analyser's that a session be paused: told answers
#             it as one that would have paused and stops nothing, paused pauses
#             the session, as the probing tripwire does, resumed by root with
#             guard tripwire resume, and off refuses it. told and paused each
#             need --analyser-hold DETECTOR, once for each, one of the twelve
#             detectors, the only ones whose requests guardd-linux takes;
#             --analyser-per-day N, 1 to 24, 3 unless given, is the most it
#             takes in a day. They are given to guardd-linux's unit as it checks
#             them, so that the unit is never one it refuses: a detector that
#             is none of the twelve, one named twice, a list with the action
#             off, told or paused with no list, an option given twice, and
#             --analyser-per-day with the action off, which would set nothing,
#             are refused before anything changes. A detector named by
#             --analyser-hold is written hold in the analyser's configuration,
#             where --analyse on installs it, and every other detector shadow,
#             since the analyser asks for a pause only of a detector in hold;
#             with at least one detector held that file also sets push to
#             true, without which the analyser sends guardd-linux no request,
#             and with none held it sets no push; its other fields are as they
#             were, and an upgrade, ssh-agent or network change writes it again
#             from the list recorded. These need no --analyse: guardd-linux
#             may be asked by hand, and status says whether the analyser is
#             installed and, from that file, whether it sends alerts to
#             guardd-linux. upgrade keeps all three as recorded and refuses
#             these options; install again keeps each not given.
#
# --traces, refused by default, is the rule on the records of what happened
#             (R-044): a session's open for writing of a history, a system
#             log, the login records, a local mail store or a file that
#             routes mail is refused with refused, let through and told with
#             told, and not judged with off; a session's removal of one is
#             told with told and refused, never undone. upgrade keeps it as
#             recorded.
#
# An install again keeps every setting setup.conf records that it is not given,
# and says at its end, as upgrade does, which of them are not the usual ones,
# decoys and the hosts of network add among them. A setting with none
# recorded is its default. --no-bind-tools, --ssh-agent, --ssh-protection and
# --git-helper turn back what --bind-tools, --no-ssh-agent,
# --no-ssh-protection and --no-git-helper chose. --ssh-agent is for the
# developer recorded, unless --developer names another. To have the default of
# every setting, uninstall, which deletes Guard's logs and exceptions, and
# install. Turning a part off drops what only it uses:
# --content-sessions off its handlers, --analyser-action off its detectors and
# number, and --analyse off the model and the detectors' states. Turning the
# analyser on or off sets the decision log's level that goes with it, unless
# --log-level is given, and a detector other than discovery_burst newly told or
# held raises it to all, since it reads files. --remote-over-ssh is for the run
# it is given in, and is not recorded.
#
# install runs guardd-linux as root's systemd service, guardd-linux.service,
# in enforce mode, with the default roots (Claude Code, Codex, Gemini CLI,
# Copilot CLI, OpenCode, Cursor's agent, Aider, Kiro CLI, Cline and
# OpenClaw, and npm's, Cargo's, Python's and Ruby's package scripts) and no
# closed folder. It records the SHA-256 of each credential's own tool it binds,
# Ubuntu's git and gh where their packages are installed, in
# /etc/guard-linux/consumers, once the file is root's alone down its path
# and its MD5 is the one its package recorded; ssh is never bound. And it adds an apt
# hook, /etc/apt/apt.conf.d/80guard-linux, which after each run of dpkg
# records again each tool whose file changed, after the same checks, and
# has guardd-linux read them again with no restart. Where polkit is
# installed it adds a rule, /etc/polkit-1/rules.d/00-guard-linux.rules,
# that refuses a coding agent's or a package script's session every request
# polkit decides, systemctl's to stop a service among them, asking
# guardd-linux at its polkit socket. It refuses every request while
# guardd-linux runs but gives no answer in time, and leaves every request
# to polkit's other rules while guardd-linux is not running; the
# developer's own requests are as they were. guardd-linux offers its
# report socket, /run/guard/guardd.sock, so that each account's `guard log`,
# `guard status` and `guard coverage`, installed at /usr/local/bin/guard,
# show it its own sessions' blocks with no sudo. guardd-linux writes each
# decision record to /var/lib/guard-linux/decisions.jsonl, root's alone,
# which root's `guard log` reads, and only its lines in words to the
# journal, which every account in adm, systemd-journal or wheel reads; the
# folder and the log are removed at uninstall. And the notifier, `guard
# notify`, is a systemd user unit, guard-notify.service, enabled for every
# account and started with each desktop session, which tells the account of
# each block through the desktop's notifications; with no desktop session
# it does not start. And Guard's filtering proxy for the session bus,
# guard-bus-proxy, is a pair of
# user units, guard-bus-proxy.socket and its service, enabled for every
# account and started at once in each account logged in: the socket listens
# at /run/user/UID/guard-bus, the account's alone, and guardd-linux answers
# the proxy at /run/guard-linux-bus/ask.sock. A session reaches the desktop's
# notifications through it, and the Secret Service only from a credential's
# own tool for the items /etc/guard-linux/secret-items maps to it, which
# install writes with none, so every session is refused the Secret Service;
# root edits it, and upgrade keeps it. It says what it changes. Run again,
# install ends in the same state; over an earlier install the choices given
# replace the recorded ones, and every other is kept.
#
# --bind-tools makes binding possible on Ubuntu's defaults, where no tool
# binds, since a bound tool on Linux needs the machine set for it. It
# changes the whole machine, so it is off unless given, and install says so;
# --no-bind-tools puts back what it changed. It stops, disables and masks
# apport, which is given every core dump whatever a core limit says, so that dumps are written to
# a file, `core`, as apport's own stop sets; raises Yama's ptrace_scope to 2
# with /etc/sysctl.d/zz-guard-linux.conf, named to come after every other
# sysctl file so that it holds at boot, so that only root may trace a
# process, gdb and strace included; and has guardd-linux give every
# program a session starts a core limit of 0 (--no-session-cores), so that
# a script in a session that raises its own core limit, as some test
# harnesses do, is refused. What it finds is kept in
# /etc/guard-linux/restore, the first time only, and uninstall puts back
# each setting still as Guard left it, and says which root changed since.
#
# Guard's own SSH agent, unless --no-ssh-agent is given, is put where the
# developer's SSH_AUTH_SOCK points, for the developer: the account
# --developer names, as for the git helper, or else the one that ran sudo. Without
# it nothing on Linux guards an agent's socket, and every session can have
# the developer's agent sign for it. It makes an account of the agent's
# own, guard-ssh-UID, which no one logs in as; runs guard-ssh-agent as that
# account in guard-ssh-agent-UID.service, which starts OpenSSH's ssh-agent
# with its socket where no process of the developer's can reach it, and
# listens at /run/guard-ssh-UID/agent.sock; has guardd-linux answer it on
# /run/guard-linux-agent/ask.sock; records ssh's SHA-256 in
# /etc/guard-linux/agent-clients, for the agent alone, after the same checks
# as git's, which the apt hook makes again; and writes
# /etc/profile.d/guard-ssh-agent.sh, which names the agent in SSH_AUTH_SOCK
# for each login shell of an account that has one. The developer loads keys
# into it with ssh-add, and a session's ssh, judged by its file alone, signs
# in with them on Ubuntu's defaults. The desktop's own agents, gcr's and
# GNOME Keyring's, are left alone: install and status warn that a key loaded
# into one of them, or into any other agent, is not kept from sessions.
# Where no account can be named, since neither --developer nor SUDO_UID names
# one but root's, as under
# an unattended apt or from a root shell, install installs everything else,
# makes no agent, records it as on by default with none named, and says how
# to make one: ssh-agent enable --user NAME, which makes it for that
# account as an install through sudo from it would; ssh-agent disable
# removes it. Both keep every other choice and run as the installed copy,
# /opt/guard/bin/guard-setup. An upgrade keeps an agent made, or one turned
# off, and makes the default one once SUDO_UID names an account.
#
# ssh's protection, on unless --no-ssh-protection is given, and made only
# while Guard's SSH agent is, keeps every other process of the developer's
# from a session's ssh: at Ubuntu's ptrace_scope of 1 a session may
# otherwise attach to the ssh it started, take a copy of its connection to
# the agent with pidfd_getfd, or write its memory, and so choose what is
# signed on a connection judged as ssh's. It makes a group no account holds,
# guard-ssh-client, and has dpkg make /usr/bin/ssh root's, set-group-ID to
# it, mode 2755, with dpkg-statoverride, which changes no byte of the file
# and which dpkg applies again at each upgrade of openssh-client. The
# kernel then keeps every process of the developer's out of each ssh,
# whatever ptrace_scope, while the developer's own gdb and strace work on
# every other program. It sets fs.suid_dumpable to 0 as the git helper
# does, sharing its sysctl file, its drop-in and its record, so that either
# may be turned off first. guardd-linux is given --agent-client-setgid, and
# lets a session's ssh use the agent only while it holds that group, so an
# ssh whose bit was left ignored, by no_new_privs, a tracer or a nosuid
# mount, is refused; so is ssh in a session under no_new_privs or a
# seccomp filter, as an unprivileged Landlock or seccomp sandbox sets it.
# What it found is kept in /etc/guard-linux/restore-ssh-client, and
# uninstall, install with --no-ssh-protection, or ssh-agent disable removes
# the override and puts ssh's owner, group and mode back as found while
# they are as Guard left them. The group is kept, never removed, so that its
# number is never given to another group.
#
# The git helper, on unless --no-git-helper is given, binds git over HTTPS
# with stored credentials with no machine-wide change to tracing and no
# sudo from the developer day to day: it covers ~/.git-credentials and
# ~/.config/git/credentials alone, and --bind-tools stays the way for
# every other tool. It makes a group no account holds, guard-git-helper,
# and puts Guard's own credential helper at
# /opt/guard/bin/git-credential-guard, root's, set-group-ID to that group,
# mode 2755, recording its SHA-256 as a consumer of git's credentials.
# guardd-linux binds it at any ptrace_scope while its process holds that
# group, so the developer's gdb and strace keep working. It sets
# fs.suid_dumpable to 0, so that no program that changes privilege on exec
# leaves a core dump, the helper among them, Canonical's own mitigation for
# CVE-2025-5054: with /etc/sysctl.d/zz-guard-linux-dumps.conf, named to come
# last, for boot, and a drop-in for apport.service that applies that file
# again after apport's start, which writes 2. The developer's own crashes,
# and apport's reports of them, are unchanged. And it replaces each
# credential.helper=store in the developer's own git configuration,
# ~/.gitconfig and ~/.config/git/config, with the helper's full path, so
# that git runs the helper rather than its own store beside it. The
# developer is the account --developer names, or else the one that ran
# sudo, by SUDO_USER; with neither, no configuration is changed and install
# says how to name the helper. Each file is read and changed as the
# developer, never as root, and only a regular file the developer owns; a
# copy of it as it was is kept, root's alone, in /etc/guard-linux/git-config.
# What the helper changes is kept in /etc/guard-linux/restore-git-helper,
# and uninstall, or install with --no-git-helper, puts each back: each
# configuration file exactly as it was, if it is still as Guard left it,
# and otherwise only the lines Guard changed, saying so; fs.suid_dumpable
# while it is still 0, as Guard set it; and the group, if Guard made it.
#
# upgrade replaces the programs and keeps the recorded choices; an install
# from before the git helper had the choice is upgraded with it on, as
# install's default is, and says so, and whose git configuration it changes,
# before it acts; --developer names that account, as for install, and
# without it an upgrade, by whoever runs it, is for the account the install
# recorded.
# uninstall stops and removes every part, guardd-linux's cgroup hierarchy
# among them, puts back what --bind-tools and the git helper changed, and
# checks that nothing is left. A unit or file that is no longer this
# installer's is kept and named, and so is guardd-linux while a kept unit
# runs it.
# status says what is installed, which tools are recorded and whether each
# is the file recorded, whether a tool can bind now, and why not, and how
# many files guardd-linux holds, or, loudly, that it cannot read its record
# of them.
#
# node-flag, which install runs too, is for an agent installed by npm: on
# Linux one run by Node.js owns its own login only if that Node.js cannot
# be signalled into its inspector, that is, was started with
# --disable-sigusr1 (Node.js 22.14 and later); and
# Node.js may read its own installed code only if
# libuv opens its files with no io_uring thread, whose opens Guard cannot
# tell from writes (libuv 1.45 to 1.48 make one unless UV_USE_IO_URING=0,
# as Ubuntu 24.04's Node.js 18 does). Run through sudo, where it finds any
# Node.js for the developer, it sets UV_USE_IO_URING=0 for them in
# ~/.config/environment.d/90-guard-node-options.conf, written as them, and
# NODE_OPTIONS=--disable-sigusr1 beside it, but only where every Node.js it
# finds for them accepts that: the system's, and nvm's, fnm's, Volta's and
# asdf's, each run as them with the environment cleared, `node
# --disable-sigusr1 -e 0` and the same through NODE_OPTIONS, since an option
# a Node.js does not know there stops it from starting. Where one does not,
# it leaves NODE_OPTIONS out, and says which. environment.d
# (environment.d(5)) is read by the user's service manager for every
# service it starts, GNOME's terminal among them, whatever the shell, from
# the next login; an SSH or console login does not read it. With --remove
# it takes the settings away, as written; uninstall does so too.
#
# repair-holds is for when guardd-linux cannot read its record of held
# files, /var/lib/guard-linux/held, which it says loudly as it starts and
# status says: it then holds every file in a place that runs code later
# from every process, reads included, but its own and those root needs to
# become root. Key login over SSH meanwhile fails for every account that
# keeps its keys in ~/.ssh/authorized_keys or authorized_keys2, sshd's
# default, so repair then needs a console. repair-holds moves the record aside, kept for reading, makes its
# folder root's alone again, and starts guardd-linux again with no record,
# so nothing is held. What a session put in place while the record could
# not be read is not known, so the places are worth a look.
#
# Decoy credentials (R-030) are offered and left off
# unless --canaries asks for them: guard canaries on then plants them as
# the developer named by --developer or SUDO_USER, each a new file
# nothing legitimate reads, records them in /etc/guard-linux/canaries,
# root's alone by its mode, and says where they are; guardd-linux, given
# --canaries-register for that file, watches them whether or not any are
# planted. An upgrade reconciles what is there, recording a decoy found
# gone or changed as left removed; --no-canaries removes every decoy
# still as planted. guard canaries on and off do the same later, and
# guard canaries reader add|remove IDENTITY names a program whose touches
# are recorded and not told. Shared with macOS, this command accepts the
# same code-identity syntax for a reader, though no Linux process carries
# one yet, and never checks a decoy's digest, which only macOS makes a
# real SHA-256 of.
#
# Exit codes: 0 done; 1 refused or failed (for uninstall, something is
# left); 2 a wrong command line.
set -u
umask 022
# A preserved environment, as sudo -E keeps it, must not choose where root
# builds its files.
unset TMPDIR

BIN=/opt/guard/bin
ETC=/etc/guard-linux
CONF=$ETC/setup.conf
CONSUMERS=$ETC/consumers
PACKAGE_RECORD=/var/lib/guard/package-install
# The package's copy of what changed in each version.
CHANGES=/usr/share/doc/guard/CHANGELOG.md.gz
# Where the install guide has the built package copied.
PACKAGE_COPY=/var/lib/guard-package
# The setup script as the package unpacks it, root's alone.
PACKAGE_SETUP=/usr/lib/guard/guard-setup.sh
# Decoy credentials (R-030): root's alone, never read by a session
# through its mode; guardd-linux
# watches it through --canaries-register, below.
REGISTER=$ETC/canaries
# Each account's phrase: made by guardd-linux at an account's first ask,
# root's, mode 600, and kept at an upgrade; uninstall removes it.
PHRASES=$ETC/phrases
# The developer's exceptions and pause, which guard allow and guard pause
# write and guardd-linux reads: kept by an upgrade, removed by uninstall.
GUARDS=$ETC/guards.json
RESTORE=$ETC/restore
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
APT_HOOK=/etc/apt/apt.conf.d/80guard-linux
# polkit's rule, named to come before every other, which refuses a session
# every request polkit decides, asking guardd-linux at its polkit socket;
# polkit reads its rules from this folder.
POLKIT_RULES=/etc/polkit-1/rules.d
POLKIT_RULE=$POLKIT_RULES/00-guard-linux.rules
POLKIT_SOCKET=/run/guard-linux-polkit/polkit.sock
# The groups that make an account as good as root, which no rule of Guard's
# can see used: a daemon trusts them with root (docker, lxd, incus,
# incus-admin, libvirt), or they reach the raw disk (disk).
# Incus's documentation gives incus-admin full access to its daemon through
# the local socket (https://linuxcontainers.org/incus/docs/main/explanation/security/).
# The daemon's list is ROOT_GROUPS in crates/linux-client/src/outside/tables.rs,
# which a test holds to this.
ROOT_GROUPS="docker lxd incus incus-admin libvirt disk"
# The socket guard and its notifier read (control::paths::SOCKET on Linux).
REPORT_SOCKET=/run/guard/guardd.sock
# Where guardd-linux counts its starts that ended before they guarded anything.
STARTS=/run/guard/starts
# The network layer's forwarder of names, when --network is on
# (config::DEFAULT_DNS_SOCKET, dns::main::DEFAULT_DAEMON_SOCKET): guardd-linux
# makes it, owned by the forwarder's own account, and never unlinks it
# itself, on a stop or a restart without --network alike, so it is this
# uninstall's to remove, the same as the report socket beside it.
DNS_SOCKET=/run/guard/dns.sock
# guard-dns's own account (config::DEFAULT_DNS_ACCOUNT), made once, no one
# logging in as it, and its first port (config::DEFAULT_DNS_PORT): given to
# guardd-linux's unit as --network-dns-account and --network-dns-port, so
# that it looks up the same account and port its own unit gives guard-dns.
# Both are made and written only while --network is told or on.
DNS_ACCOUNT=guard-dns
DNS_PORT=890
DNS_UNIT=guard-dns.service
DNS_UNIT_FILE=/etc/systemd/system/$DNS_UNIT
DNS_COMMENT="Guard's forwarder of names"
# guard-session's own control socket (wire::DEFAULT_SOCKET), kept alongside
# the in-flight CI steps it names (control::KEPT_FILE), which the daemon
# itself never removes on a stop, by design: that file is meant to survive
# an ordinary restart, so a step open across a reload is not lost. Not meant
# to survive this uninstall, though, which is final, not a restart.
CONTROL_SOCKET=/run/guard-linux/control.sock
# The decision log guardd-linux writes, root's alone, in a folder of root's,
# mode 700, which root's guard log reads (control::paths::LINUX_DECISION_LOG):
# never the journal, which every account in adm, systemd-journal or wheel
# reads (journalctl(1)). guardd-linux rotates it, keeping five earlier files.
DECISION_DIR=/var/lib/guard-linux
DECISION_LOG=$DECISION_DIR/decisions.jsonl
# The analyser, when --analyse is on: guard-analyse watch as root's
# own service, whose unit is packaging/linux/guard-analyse.service copied as it
# is, its configuration, and its findings, written in a folder of its own
# inside the decision log's, the one place its unit lets it write, and rotated
# by the analyser, which keeps two earlier files. Its model,
# if one is named, is Ollama's server on its own port, run by an account this
# installer does not make.
ANALYSE_UNIT=guard-analyse.service
ANALYSE_UNIT_FILE=/etc/systemd/system/$ANALYSE_UNIT
ANALYSE_CONF=$ETC/analyse.json
ANALYSE_DIR=$DECISION_DIR/analyse
FINDINGS_LOG=$ANALYSE_DIR/findings.jsonl
ANALYSE_URL=http://127.0.0.1:11434
ANALYSE_SERVER_USER=ollama
ANALYSE_SERVER_FILE=/usr/local/bin/ollama
# The analyser's detectors by the names its configuration takes
# (crates/analyse/src/attack.rs), each given its state in the file, shadow
# unless held. They are the reason ids guardd-linux takes for --analyser-hold.
ANALYSE_DETECTORS="discovery_burst log_and_folder_sweep staging archive_encode database_reads history_cleared slow_destruction masquerade invisible_name resource_fork rare_interpreter server_component"
# The detector of what programs do outside every session, which is off or in
# shadow: no session can be paused for it, and guardd-linux takes no alert of it.
OUTSIDE_DETECTOR=credential_sweep
# The most sessions guardd-linux pauses at the analyser's request in any hour,
# whatever --analyser-per-day says.
ANALYSER_PER_HOUR=2
# The guard command, on every account's PATH, a link to the copy in $BIN.
GUARD_LINK=/usr/local/bin/guard
# The notifier: a systemd user unit for every account, started with each
# desktop session, where systemd reads units for every user
# (systemd.unit(5)).
USER_UNITS=/etc/systemd/user
NOTIFY_UNIT=guard-notify.service
NOTIFY_FILE=$USER_UNITS/$NOTIFY_UNIT
# Guard's filtering proxy for the session bus: a user unit for every account,
# started by its socket, guard-bus in the account's runtime folder, when a
# program first connects there, with guardd-linux answering it at its own
# socket; and the Secret Service items each credential's own tool owns, none
# until root maps one.
BUS_PROXY=$BIN/guard-bus-proxy
BUS_PROXY_UNIT=guard-bus-proxy.service
BUS_PROXY_SOCKET_UNIT=guard-bus-proxy.socket
BUS_PROXY_FILE=$USER_UNITS/$BUS_PROXY_UNIT
BUS_PROXY_SOCKET_FILE=$USER_UNITS/$BUS_PROXY_SOCKET_UNIT
BUS_PROXY_WANTS=$USER_UNITS/sockets.target.wants/$BUS_PROXY_SOCKET_UNIT
BUS_SOCKET=/run/guard-linux-bus/ask.sock
SECRET_ITEMS=$ETC/secret-items
# The proxy's socket in each account's runtime folder, as guardd-linux's unit
# names it, so that Guard's BPF programs send a session's connection to its
# bus there and refuse it the real bus: %U for the account's uid, written %%U,
# since systemd reads %U in a unit as its own manager's uid, 0 in root's, and
# hands on %% as one % (systemd.unit(5), "Specifiers").
BUS_PROXY_AT=/run/user/%%U/guard-bus
# Named to sort after every other sysctl file, /etc/sysctl.conf's link
# 99-sysctl.conf among them, since at boot the last setting of a key wins
# (sysctl.d(5)). An earlier version used the second.
SYSCTL=/etc/sysctl.d/zz-guard-linux.conf
OLD_SYSCTL=/etc/sysctl.d/60-guard-linux.conf
MARK_TEXT="Written by Guard's guard-setup.sh for this developer's machine; removed when Guard is uninstalled."
# Install's settings for remote logins and listeners' children where none is
# given. Remote is off: told keeps R-027's and R-028's refusals, so sudo and
# polkit's requests would be refused in every SSH login, and a machine
# reached only over SSH could no longer be administered. Exposed is told;
# sshd and system units' own programs are never marked.
REMOTE_DEFAULT=off
EXPOSED_DEFAULT=told
# Which sessions are refused a socket as good as root: none but those of the
# kinds whose switches are on, as before --root-sockets.
ROOT_SOCKETS_DEFAULT=told
# The tools bound, NAME:PATH. git and gh print their secret as part of
# their work, so binding them gives a session no more than their use
# already does. Interpreted tools, such as the AWS CLI and npm, and tools whose
# credential file also names programs to run, such as kubectl and Docker's
# CLI, are not bound on Linux. git is recorded twice, each file by its own digest: the git
# the developer runs, and the git of git's own folder, which git starts for
# its builtins through sh, its store among them, so that credential.helper=
# store binds under --bind-tools in the real flow too.
TOOLS="git:/usr/bin/git git:/usr/lib/git-core/git gh:/usr/bin/gh"
PATTERN=/proc/sys/kernel/core_pattern
SUID=/proc/sys/fs/suid_dumpable
PIPE_LIMIT=/proc/sys/kernel/core_pipe_limit
SCOPE=/proc/sys/kernel/yama/ptrace_scope
APPORT=apport.service
# Where guardd-linux keeps the name of its cgroup hierarchy, which holds each
# session's processes, since this boot.
LINEAGE=/run/guard-linux-lineage
# Where guardd-linux pins its BPF programs' links and maps, which refuse a
# session's starts outside itself and go on refusing while it is stopped.
BPF_PINS=/sys/fs/bpf/guard-linux
# Guard's SSH agent's parts. The account, the unit and the runtime folder
# are each named by the developer's user ID.
AGENT_CLIENTS=$ETC/agent-clients
AGENT_SOCKET=/run/guard-linux-agent/ask.sock
PROFILE=/etc/profile.d/guard-ssh-agent.sh
# The hooks that tell Claude Code and Codex why Guard refused something, each
# in its agent's own folder for a machine's settings: a drop-in beside any
# settings of the organisation's, and Codex's one file, only where there is
# none, known as Guard's by its first line.
CLAUDE_HOOKS_DIR=/etc/claude-code/managed-settings.d
CLAUDE_HOOK=$CLAUDE_HOOKS_DIR/50-guard.json
CODEX_DIR=/etc/codex
CODEX_HOOK=$CODEX_DIR/requirements.toml
# The folders made for them, which uninstall removes once empty.
HOOK_FOLDERS=$ETC/hook-folders
CODEX_MARK="# Guard's Codex hook, written by guard-setup and removed when Guard is uninstalled."
SSHD=/usr/sbin/sshd
# sshd's files, by which an SSH login is known among a run's own ancestors:
# Ubuntu 24.04's sshd, and OpenSSH 9.8's per-session program where a later
# OpenSSH places it (lineage::SSHD_OWN_ON_LINUX).
SSHD_FILES="/usr/sbin/sshd /usr/lib/openssh/sshd-session /usr/libexec/openssh/sshd-session /usr/lib/ssh/sshd-session"
# Where each process's files are read, which a host check stands in for.
PROC=/proc
AGENT_COMMENT="Guard's SSH agent for uid"
agent_unit_of() { echo "guard-ssh-agent-$1.service"; }
agent_unit_file_of() { echo "/etc/systemd/system/guard-ssh-agent-$1.service"; }
agent_account_of() { echo "guard-ssh-$1"; }
agent_socket_of() { echo "/run/guard-ssh-$1/agent.sock"; }
# guardd-linux's record of the files it holds, and the marker it leaves
# beside it when the record cannot be read.
HELD_DIR=/var/lib/guard-linux
HELD=$HELD_DIR/held
# The record and its two companions, the writer's next copy and the marker
# of a record that cannot be read: all repair-holds moves or removes in a
# folder the decision log shares.
HELD_FILES="held held.new held.failed"
# Who node-flag set NODE_OPTIONS for, and where (node-flag, above).
NODE_RECORD=$ETC/node-options
NODE_CONF_NAME=90-guard-node-options.conf
GIT_HELPER=$BIN/git-credential-guard
HELPER_GROUP=guard-git-helper
HELPER_RESTORE=$ETC/restore-git-helper
GITCONF_SAVED=$ETC/git-config
# ssh's protection: OpenSSH's client, as openssh-client installs it, made
# set-group-ID to a group no account holds through dpkg's own record of
# overrides, which dpkg applies again at each upgrade of the package; its
# content is never changed.
SSH_CLIENT=/usr/bin/ssh
# OpenSSH's agent, which Guard's SSH agent starts.
SSH_AGENT_BIN=/usr/bin/ssh-agent
SSH_GROUP=guard-ssh-client
SSH_RESTORE=$ETC/restore-ssh-client
# The override as dpkg-statoverride lists it once Guard has made it.
SSH_OVERRIDE="root $SSH_GROUP 2755 $SSH_CLIENT"
DUMPS_SYSCTL=/etc/sysctl.d/zz-guard-linux-dumps.conf
APPORT_DROPIN_DIR=/etc/systemd/system/apport.service.d
APPORT_DROPIN=$APPORT_DROPIN_DIR/zz-guard-linux.conf
SYSTEMD_SYSCTL=/usr/lib/systemd/systemd-sysctl
# What machine_look reads of the distribution and the running kernel.
OS_RELEASE=/etc/os-release
FIRST_PROCESS=/proc/1/comm
MOUNTS=/proc/self/mounts
KERNEL_BOOT=/boot
KERNEL_MODULES=/usr/lib/modules
KERNEL_TYPES=/sys/kernel/btf/vmlinux
KERNEL_LSMS=/sys/kernel/security/lsm
BPF_FS=/sys/fs/bpf

say() { printf 'guard-setup: %s\n' "$*"; }
die() {
	printf 'guard-setup: %s\n' "$*" >&2
	exit 1
}
usage() {
	[ $# -eq 0 ] || printf 'guard-setup: %s\n' "$*" >&2
	echo "usage: guard-setup.sh install --programs DIR [--bind-tools | --no-bind-tools] [--ssh-agent | --no-ssh-agent] [--ssh-protection | --no-ssh-protection] [--git-helper | --no-git-helper] [--session-bus told|refused] [--path-lookalike off|told|refused] [--developer NAME] [--canaries | --no-canaries] [--remote-sessions off|told|refused [--remote-over-ssh]] [--content-sessions off|told|refused (--handler NAME=own:PATH | --handler NAME=child:PATH | --handler NAME=mediator:PATH)...] [--exposed-sessions off|told|refused [--listing-interval-s SECONDS]] [--root-sockets told|scripts|all] [--network off|told|on (told unless given or recorded; off keeps the old default) [--network-agents told|refused] [--network-remote off|told|refused]] [--tripwire off|told|paused|stopped [--tripwire-threshold N] [--tripwire-window-s SECONDS]] [--input off|told|refused] [--volumes off|told [--volume MOUNT]... [--volume-own MOUNT]...] [--no-volume] [--no-volume-own] [--history off|told] [--system-secrets off|told|refused] [--session-tools off|told] [--device-capture off|told|refused] [--device-raw off|told|refused] [--traces off|told|refused] [--disguise off|told] [--log-level decisions|sessions|all] [--analyse on|off [--analyse-model NAME [--analyse-server-user ACCOUNT] [--analyse-server-file PATH]]] [--analyse-detector DETECTOR=off|shadow|told]... [--analyser-action off|told|paused [--analyser-hold DETECTOR]... [--analyser-per-day N]] | upgrade --programs DIR [--developer NAME] [--remote-over-ssh] | check | uninstall | status | ssh-agent (enable --user NAME|disable) [--remote-over-ssh] | set NAME VALUE | restart | repair-holds | node-flag [--remove] | network (add|remove) LIST=HOST --programs DIR [--developer NAME] [--remote-over-ssh]" >&2
	echo "       BPF programs, each off unless asked for, on install: [--attach off|told|refused] [--signals off|told|refused] [--guard-files off|told|refused] [--guard-signals off|told|refused] [--exec-by-fd off|told|refused] [--hidden-attributes off|told] [--trace-programs off|told|refused]" >&2
	exit 2
}

# Whether a mode, as stat gives it in octal, lets the group or others write.
others_write() { [ $((0$1 & 022)) != 0 ]; }

marked() { head -n 1 "$1" 2> /dev/null | grep -qF "$MARK_TEXT"; }

# Whether any process runs PROGRAM, known by its executable, which the
# kernel names, rather than by a command line any account can write; one
# whose program was removed since shows " (deleted)" after it.
runs_program() {
	for rp_d in /proc/[0-9]*; do
		rp_x=$(readlink "$rp_d/exe" 2> /dev/null) || continue
		if [ "$rp_x" = "$1" ] || [ "$rp_x" = "$1 (deleted)" ]; then
			return 0
		fi
	done
	return 1
}

# Nothing if PATH and every folder above it are root's, writable by no
# group and no other user, and none a link; otherwise why not, on one line.
# A part not there yet is passed over, and its folder judged instead.
unsafe_folder() {
	uf_p=$1
	while :; do
		if [ -L "$uf_p" ]; then
			echo "$uf_p is a symbolic link"
			return
		fi
		if [ -e "$uf_p" ]; then
			if [ ! -d "$uf_p" ]; then
				echo "$uf_p is not a folder"
				return
			fi
			if [ "$(stat -c %u "$uf_p")" != 0 ]; then
				echo "$uf_p is owned by $(stat -c %U "$uf_p"), not root"
				return
			fi
			if others_write "$(stat -c %a "$uf_p")"; then
				echo "$uf_p may be written by others than root (mode $(stat -c %a "$uf_p"))"
				return
			fi
		fi
		[ "$uf_p" = / ] && return
		uf_p=$(dirname "$uf_p")
	done
}

# Nothing if FILE is absent, or a regular file of root's with one name,
# writable by no one else, and, when MARKED is yes, carrying guard-setup's
# mark on its first line; otherwise why it is left as it is.
unsafe_file() {
	uq_f=$1
	if [ -L "$uq_f" ]; then
		echo "$uq_f is a symbolic link"
		return
	fi
	[ -e "$uq_f" ] || return
	if [ ! -f "$uq_f" ]; then
		echo "$uq_f is not a regular file"
		return
	fi
	if [ "$(stat -c %u "$uq_f")" != 0 ] || others_write "$(stat -c %a "$uq_f")"; then
		echo "$uq_f is not root's alone"
		return
	fi
	if [ "$(stat -c %h "$uq_f")" != 1 ]; then
		echo "$uq_f has more than one name"
		return
	fi
	if [ "${2:-no}" = yes ] && ! marked "$uq_f"; then
		echo "$uq_f is not this installer's: its first line is not guard-setup.sh's mark"
	fi
}

# The groups of ACCOUNT that make it as good as root, in ROOT_GROUPS' order.
root_groups() {
	rg_has=" $(id -nG "$1" 2> /dev/null) "
	rg_out=""
	for rg_g in $ROOT_GROUPS; do
		case $rg_has in *" $rg_g "*) rg_out="$rg_out $rg_g" ;; esac
	done
	printf '%s' "${rg_out# }"
}

# Tell, with SAY (say or echo), whether the developer's account, the one
# that ran this through sudo, is in a group that makes it as good as root:
# then any session of the account can be root through it, which no rule of
# Guard's sees.
tell_root_groups() {
	trg_account=${SUDO_USER:-}
	if [ -z "$trg_account" ] || [ "$trg_account" = root ]; then
		$1 "the developer's account is not known, since this was not run through sudo, so its groups are not looked at"
		return
	fi
	trg_groups=$(root_groups "$trg_account")
	if [ -n "$trg_groups" ]; then
		$1 "warning: $trg_account is in $trg_groups, which make an account as good as root, so any session of $trg_account can become root through them, which Guard cannot see; take $trg_account out of them to close it"
	else
		$1 "$trg_account is in none of the groups that make an account as good as root ($ROOT_GROUPS)"
	fi
}

# A setting's value in /proc, its one line; nothing if it cannot be read.
proc_value() { head -n 1 "$1" 2> /dev/null; }

# apport's unit: is-enabled or is-active, its first word; nothing if unknown.
# Kept and compared only in the states that last: is-enabled as enabled,
# masked or neither, is-active as active or inactive, a state on its way to
# one counted as that one, so a passing state when it was read, such as
# activating, cannot leave uninstall unable to match it. norm_state takes a word as systemctl gives it, or as an older
# restore file kept it.
norm_state() {
	case $1:$2 in
	is-enabled:enabled | is-enabled:enabled-runtime) echo enabled ;;
	is-enabled:masked | is-enabled:masked-runtime) echo masked ;;
	is-enabled:*) echo neither ;;
	is-active:active | is-active:activating | is-active:reloading | is-active:refreshing) echo active ;;
	*) echo inactive ;;
	esac
}
apport_state() { norm_state "$1" "$(systemctl "$1" "$APPORT" 2> /dev/null | head -n 1)"; }
# A state of apport's kept in RESTORE, in the same few words.
kept_state() {
	case $1 in
	apport_enabled) norm_state is-enabled "$(kept_value apport_enabled)" ;;
	*) norm_state is-active "$(kept_value apport_active)" ;;
	esac
}

# A value --bind-tools kept in RESTORE.
kept_value() { sed -n "s/^$1=//p" "$RESTORE" | head -n 1; }

# Root's private folder for this run's new files, each made by name below
# and each removed by name at the end, then the folder, once empty.
WORK_FILES="claude-hook codex-hook setup.conf restore sysctl consumers unit apt polkit notify agent-clients agent-unit profile node-options helper-restore ssh-restore dumps dropin bus-socket bus-unit secret-items dns-unit analyse-conf apt-said"
# What is kept there of the Guard that ran before, each as was-NAME: the files
# put back by a copy (mend_path), and what mend_begin notes of them.
MEND_FILES="guardd-linux guard guard-setup guard-ssh-agent guard-bus-proxy guard-dns guard-analyse unit dns-unit analyse-unit analyse-conf bus-socket bus-unit secret-items notify apt polkit consumers agent-clients agent-unit profile claude-hook codex-hook"
MEND_NOTES="git-helper conf list units"
work=""
pt_tmp_now=""
STAND_IN=guard-stand-in.service
STAND_IN_FILE=/run/systemd/system/$STAND_IN
# Whether one stands for this run, which then ends it: one it started, or one
# left by a start that failed.
standing=no
# Remove the work folder DIR: its files by their names, then it, once empty.
work_gone() {
	for wg_f in $WORK_FILES; do
		rm -f "${1:?}/${wg_f:?}"
	done
	for wg_f in $MEND_FILES $MEND_NOTES; do
		rm -f "${1:?}/was-${wg_f:?}"
	done
	rmdir "${1:?}" 2> /dev/null
}
cleanup() {
	# An end inside hushed shows what it had kept back.
	[ -z "$hushing" ] || cat "$work/apt-said" >&2
	hushing=""
	[ -z "$pt_tmp_now" ] || rm -f "${pt_tmp_now:?}"
	pt_tmp_now=""
	mend
	stand_in_end
	[ -n "$work" ] || return 0
	[ "$mend_partly" = yes ] || work_gone "$work"
	work=""
}
hushing=""
# What an end of install_all part way finds: no, nothing to mend; off, no
# guardd-linux was on here; back, one was, and is kept in $work; new, only the
# last step is left to do.
mending=no
mend_kept=no
# Whether a file could not be put back, so that its copy in $work stays.
mend_partly=no
# The process of guardd-linux this run started last, 0 where it had none.
new_pid=""
# The shell runs an EXIT trap at a signal only if the signal is trapped too,
# so each that ends a run cut short is, PIPE among
# them, which a reader of the output that stops early sends.
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 141' PIPE
trap 'cleanup; exit 143' TERM

# Every folder put writes into, where a run cut short can leave its new
# file behind.
PUT_FOLDERS="/etc/systemd/system $USER_UNITS /etc/apt/apt.conf.d /etc/sysctl.d /etc/profile.d $POLKIT_RULES $BIN /opt/guard $ETC $APPORT_DROPIN_DIR $GITCONF_SAVED"

# What runs cut short left: put's new files, by the name its template
# gives, in each folder it writes into, and work folders in /run, but not
# this run's own.
leftovers() {
	for lo_d in $PUT_FOLDERS; do
		[ -d "$lo_d" ] && [ ! -L "$lo_d" ] || continue
		find "$lo_d" -maxdepth 1 -type f -user 0 -name '.guard-setup.??????~' 2> /dev/null
	done
	find /run -maxdepth 1 -type d -user 0 -name 'guard-setup.??????' 2> /dev/null | grep -v -x -F -e "${work:-/nonexistent}"
}

# Remove one leftover: a file, or a work folder's files by their names and
# then the folder, once empty.
remove_leftover() {
	if [ -d "$1" ] && [ ! -L "$1" ]; then
		work_gone "$1"
	else
		rm -f "${1:?}"
	fi
}

# Whether the folder DIR holds nothing but what this installer puts in its
# folders, or is not there: so it is this installer's even after an
# uninstall cut short has removed setup.conf.
only_ours() {
	[ -d "$1" ] && [ ! -L "$1" ] || return 0
	for oo_f in "$1"/* "$1"/.[!.]* "$1"/..?*; do
		[ -e "$oo_f" ] || [ -L "$oo_f" ] || continue
		case ${oo_f##*/} in
		guardd-linux | guard | guard-setup | guard-ssh-agent | guard-analyse | git-credential-guard | bin | setup.conf | analyse.json | consumers | canaries | phrases | .phrases.* | guards.json | .guards.json.* | .guards.lock | agent-clients | hook-folders | restore | restore-git-helper | restore-ssh-client | git-config | node-options | .guard-setup.??????~) ;;
		*) return 1 ;;
		esac
	done
}
# It is made in /run, which only root may write, by a template naming it,
# whatever the environment says, so no other account can put anything in
# its place between a file's writing and its copy.
make_work() {
	[ -z "$work" ] || return 0
	mw_why=$(unsafe_folder /run)
	[ -z "$mw_why" ] || die "cannot make a private folder: $mw_why"
	work=$(mktemp -d /run/guard-setup.XXXXXX) || die "cannot make a private folder in /run"
}

# The Claude Code hook's settings.
claude_hook_text() {
	printf '{\n  "hooks": {\n'
	for ch_e in PreToolUse PostToolUseFailure PostToolUse; do
		ch_end=,
		[ "$ch_e" != PostToolUse ] || ch_end=""
		printf '    "%s": [{"matcher": "*", "hooks": [{"type": "command", "command": "%s hook claude", "timeout": 5}]}]%s\n' "$ch_e" "$BIN/guard" "$ch_end"
	done
	printf '  }\n}\n'
}

# The Codex hook's requirements.
codex_hook_text() {
	printf '%s\n[features]\nhooks = true\n' "$CODEX_MARK"
	for ch_e in PreToolUse PostToolUse; do
		printf '\n[[hooks.%s]]\nmatcher = "*"\n\n[[hooks.%s.hooks]]\ntype = "command"\ncommand = "%s hook codex"\ntimeout = 5\n' "$ch_e" "$ch_e" "$BIN/guard"
	done
}

# Whether the file is the Claude Code or the Codex hook this installer writes,
# byte for byte, so that settings an organisation adds to one are never
# replaced or removed. A version that changes the text must know the old one.
claude_hook_ours() { [ -f "$CLAUDE_HOOK" ] && claude_hook_text | cmp -s - "$CLAUDE_HOOK"; }
codex_hook_ours() { [ -f "$CODEX_HOOK" ] && codex_hook_text | cmp -s - "$CODEX_HOOK"; }

# Make the hook folder DIR and those above it, recording each made here.
hook_folder() {
	[ ! -d "$1" ] || return 0
	hook_folder "$(dirname "$1")" || return 1
	(umask 022 && mkdir "$1") 2> /dev/null || return 1
	printf '%s\n' "$1" >> "$HOOK_FOLDERS"
}

# The hook files kept that may still run Guard's hook, and Guard's other
# files kept since they are not as this installer leaves them, each a path on
# a line of its own, for the uninstall's list of what is left.
kept_hooks=""
kept_changed=""
NEWLINE='
'

# kept FILE WHY: say that Guard's file is left where it is, and why.
kept() {
	say "kept $1: $2"
	kept_changed=$kept_changed$1$NEWLINE
}

# hook_state FILE AGENT: whether FILE, Codex's requirements or Claude Code's
# settings, runs Guard's hook for AGENT, codex or claude: runs; no, with none
# of it but in a comment or in some other word; or unclear, where the hook is
# there in a form not read here, in a string over several lines, in JSON with
# comments, beside a setting that turns hooks off, or in a file too long.
# guard coverage reads it the same way, and packaging/hook-cases.tsv holds
# each to the same answers.
hook_state() {
	[ -r "$1" ] && [ "$(wc -c < "$1")" -le 1048576 ] || {
		echo unclear
		return 0
	}
	LC_ALL=C tr '\n' '\001' < "$1" | LC_ALL=C fold -b -w 1 | LC_ALL=C awk -v agent="$2" '
		function tail(s) { return length(s) > 200 ? substr(s, length(s) - 199) : s }
		BEGIN {
			toml = agent == "codex"
			key = "(^|[{,])command" (toml ? "=" : ":") "$"
			off = toml ? "(^|[{,.])hooks=false$" : "(^|[{,])disableAllHooks:true$"
			ours = "/guard[\"\047]? hook " agent "$"
			words = "guard[\"\047\\\\]* hook " agent "$"
		}
		{
			c = $0 == "\001" ? "\n" : $0
			if (state == "line") {
				if (c != "\n") next
				state = ""
			}
			if (state == "block") {
				if (c == "/" && before == "*") state = ""
				before = state == "" ? "" : c
				next
			}
			seen = tail(seen c)
			if (seen ~ words) said = 1
			if (state == "string") {
				if (escaped) {
					escaped = 0
					value = tail(value (c == "\"" || c == "\\" ? c : "\\" c))
				} else if (c == "\\" && quote == "\"") escaped = 1
				else if (c == quote) {
					state = ""
					if (mask ~ key && value ~ ours) runs = 1
					mask = tail(mask (value ~ /^(command|hooks|disableAllHooks)$/ ? value : "S"))
					empty = value == "" ? quote : ""
				} else if (c == "\n") {
					state = mask = ""
					odd = 1
				} else value = tail(value c)
				next
			}
			if (c == "\"" || (toml && c == "\047")) {
				if (empty == c) odd = 1
				state = "string"
				quote = c
				value = empty = before = ""
				next
			}
			empty = ""
			if (c == "#" || (!toml && c == "/" && before == "/")) {
				state = "line"
				if (!toml) odd = 1
				before = ""
				next
			}
			if (!toml && c == "*" && before == "/") {
				state = "block"
				odd = 1
				before = ""
				next
			}
			before = c
			if (toml && c == "\n") mask = ""
			if (c !~ /[ \t\r\n\/]/) mask = tail(mask c)
			if (mask ~ off) odd = 1
		}
		END { print (runs && !odd ? "runs" : runs || said ? "unclear" : "no") }'
}

# Say that a hook file this installer did not leave as it is now is kept, if
# there is anything of Guard's in it: its command, or its mark. Only one that
# may still run Guard's hook is work left to do.
hook_changed() {
	[ -f "$1" ] || return 0
	hc_state=$(hook_state "$1" "$2")
	if [ "$hc_state" = no ]; then
		! grep -q -F -e "$BIN/guard hook $2" -e "$CODEX_MARK" "$1" ||
			say "NOTE: kept $1, which was changed since it was installed; it runs nothing of Guard's now, so remove it by hand if you do not want it"
		return 0
	fi
	say "NOTE: kept $1, which was changed since it was installed: take \"$BIN/guard hook $2\" out of it by hand"
	kept_hooks=$kept_hooks$1$NEWLINE
}

# Why the hook file FILE is not to be written, or nothing: its folder or it
# could be another account's to change, or it is there and OURS says it is
# not this installer's.
hook_kept() {
	hk_why=$(unsafe_folder "$(dirname "$1")")
	[ -n "$hk_why" ] || hk_why=$(unsafe_file "$1")
	[ -n "$hk_why" ] || [ ! -e "$1" ] || "$2" || hk_why="$1 is not as this installer writes it"
	[ -n "$hk_why" ] || hook_folder "$(dirname "$1")" || hk_why="cannot make $(dirname "$1")"
	printf '%s' "$hk_why"
}

# Say why the hook file $2 for the agent $1, $4 to guard hook, was not
# written, $3: one changed since but with Guard's command still in it tells
# the agent all the same.
hook_left() {
	hl_state=no
	[ ! -f "$2" ] || [ -L "$2" ] || hl_state=$(hook_state "$2" "$4")
	case $hl_state in
	runs) say "left $2 as it is, with Guard's hook for $1 in it: $3" ;;
	unclear) say "left $2 as it is, with Guard's hook for $1 in it in a form this cannot read, so whether $1 is told why Guard refuses something is not known: $3" ;;
	*) say "$1 is not told why Guard refuses something: $3" ;;
	esac
}

# The hooks written. Enforcement never depends on them, so one that cannot
# be is said and passed over.
put_hooks() {
	ph_why=$(hook_kept "$CLAUDE_HOOK" claude_hook_ours)
	if [ -n "$ph_why" ]; then
		hook_left "Claude Code" "$CLAUDE_HOOK" "$ph_why" claude
	else
		claude_hook_text > "$work/claude-hook"
		put "$work/claude-hook" "$CLAUDE_HOOK" 644
	fi
	ph_why=$(hook_kept "$CODEX_HOOK" codex_hook_ours)
	if [ -n "$ph_why" ]; then
		hook_left "Codex" "$CODEX_HOOK" "$ph_why" codex
	else
		codex_hook_text > "$work/codex-hook"
		put "$work/codex-hook" "$CODEX_HOOK" 644
	fi
}

# The hooks removed, each only if it is as this installer writes it, and the
# folders it made, once empty.
undo_hooks() {
	if claude_hook_ours; then
		gone "$CLAUDE_HOOK"
	else
		hook_changed "$CLAUDE_HOOK" claude
	fi
	if codex_hook_ours; then
		gone "$CODEX_HOOK"
	else
		hook_changed "$CODEX_HOOK" codex
	fi
	for uh_d in "$CLAUDE_HOOKS_DIR" "$(dirname "$CLAUDE_HOOKS_DIR")" "$CODEX_DIR"; do
		grep -q -x -F "$uh_d" "$HOOK_FOLDERS" 2> /dev/null && rmdir "$uh_d" 2> /dev/null && say "removed $uh_d"
	done
	[ ! -e "$HOOK_FOLDERS" ] || gone "$HOOK_FOLDERS"
	return 0
}

# Put SRC at TARGET, root's with MODE and the group GROUP, root unless
# given, through a new file in TARGET's folder renamed over it, so a link
# put at TARGET is replaced, never followed. Its group is set before its
# mode, since a change of group clears a set-group-ID bit. The new file's
# name ends in ~, which apt, systemd and sysctl all pass over. Says what
# changed, and sets put_changed.
put() {
	pt_src=$1
	pt_target=$2
	pt_mode=$3
	pt_group=${4:-root}
	put_changed=no
	if [ -f "$pt_target" ] && [ ! -L "$pt_target" ] && cmp -s "$pt_src" "$pt_target" && [ "$(stat -c '%u %G %a' "$pt_target")" = "0 $pt_group $pt_mode" ]; then
		say "unchanged $pt_target"
		return
	fi
	pt_was=wrote
	if [ -e "$pt_target" ] || [ -L "$pt_target" ]; then
		pt_was=replaced
	fi
	pt_tmp=$(mktemp --suffix='~' "$(dirname "$pt_target")/.guard-setup.XXXXXX") || die "cannot write in $(dirname "$pt_target")"
	pt_tmp_now=$pt_tmp
	if ! { cat "$pt_src" > "$pt_tmp" && chown "root:$pt_group" "$pt_tmp" && chmod "$pt_mode" "$pt_tmp" && mv -f "$pt_tmp" "$pt_target"; }; then
		pt_tmp_now=""
		rm -f "${pt_tmp:?}"
		die "cannot write $pt_target"
	fi
	say "$pt_was $pt_target"
	put_changed=yes
}

# Remove FILE if it is guard-setup's, saying so; keep it, saying why, if it
# is not.
gone() {
	gn_why=$(unsafe_file "$1" "${2:-no}")
	if [ ! -e "$1" ] && [ ! -L "$1" ]; then
		say "absent $1"
	elif [ -n "$gn_why" ]; then
		kept "$1" "$gn_why"
	else
		rm -f "${1:?}"
		say "removed $1"
	fi
}

# The one package that owns FILE in dpkg's database; nothing if none, if
# more than one, or if a diversion is in the way.
owner_package() {
	dpkg-query -S -- "$1" 2> /dev/null | awk -v f="$1" '
		index($0, "diversion by ") == 1 { bad = 1; next }
		{ n = index($0, ": "); if (n && substr($0, n + 2) == f) { pk = substr($0, 1, n - 1); c++ } }
		END { if (!bad && c == 1 && pk !~ /[ ,]/) print pk }'
}

# Whether the tool NAME at PATH may be recorded, as bind-consumers.sh
# judges it, but only for a file a package owns: every link followed to
# its file; it and every folder above it root's alone; its MD5 the one its
# package recorded, as dpkg-query --control-show gives it; then its SHA-256. A file no
# package owns has no record to tell an upgrade from a replacement by, so
# it is not recorded. Sets tool_line, the consumer, or nothing, and
# tool_note, what was found. With a third word, agent, ssh may be recorded,
# for the agent clients file alone, where it binds to the SSH agent and
# never to a key file.
check_tool() {
	tool_line=""
	tool_note=""
	ct_name=$1
	ct_given=$2
	if [ "$ct_name" = ssh ] && [ "${3:-}" != agent ]; then
		tool_note="ssh is never bound: sessions use SSH keys only through the developer's SSH agent"
		return
	fi
	if ! ct_file=$(readlink -e -- "$ct_given"); then
		tool_note="$ct_given is not installed"
		return
	fi
	ct_why=$(unsafe_folder "$(dirname "$ct_file")")
	[ -n "$ct_why" ] || ct_why=$(unsafe_file "$ct_file")
	if [ -n "$ct_why" ]; then
		tool_note="$ct_file is not root's alone down its path: $ct_why"
		return
	fi
	ct_pkg=$(owner_package "$ct_file")
	if [ -z "$ct_pkg" ]; then
		tool_note="$ct_file is owned by no one package, so there is no record to check it against"
		return
	fi
	# dpkg's own record, through dpkg-query rather than its database's files,
	# which dpkg keeps to itself; by the native architecture's name too, for a
	# package installed for more than one.
	ct_sums=$(dpkg-query --control-show "$ct_pkg" md5sums 2> /dev/null) ||
		ct_sums=$(dpkg-query --control-show "$ct_pkg:$(dpkg --print-architecture)" md5sums 2> /dev/null) ||
		ct_sums=""
	ct_want=$(printf '%s\n' "$ct_sums" | awk -v p="${ct_file#/}" '$2 == p { print $1; exit }')
	ct_md5=$(md5sum < "$ct_file" | cut -d' ' -f1)
	if [ -z "$ct_want" ] || [ "$ct_want" != "$ct_md5" ]; then
		tool_note="$ct_file's MD5 is $ct_md5, not the one package $ct_pkg records (${ct_want:-none})"
		return
	fi
	ct_sha=$(sha256sum < "$ct_file" | cut -d' ' -f1)
	ct_version=$(dpkg-query -W -f='${Version}' "$ct_pkg" 2> /dev/null)
	tool_line="$ct_name:file:$ct_file:sha256:$ct_sha"
	tool_note="$ct_file, from $ct_pkg $ct_version, matches dpkg's MD5 record; SHA-256 $ct_sha"
}

# The consumers file's line for the tool NAME at the file FILE; nothing if
# it has none.
consumer_line() {
	awk -v p="$1:file:$2:sha256:" 'index($0, p) == 1 { print; exit }' "$CONSUMERS" 2> /dev/null
}

# The consumers file as it should be now: a line for each tool whose file
# passes every check, and none for any other. Written only when it
# differs, saying for each tool what changed. Sets consumers_changed.
record_tools() {
	consumers_changed=no
	make_work
	rt_new=$work/consumers
	{
		echo "# $MARK_TEXT"
		echo "# The credentials' own tools guardd-linux binds, NAME:file:/PATH:sha256:HEX, each recorded once its"
		echo "# file was root's alone down its path and its MD5 the one its package recorded (--consumers-file),"
		echo "# and Guard's own git helper, once its SHA-256 was the one this installer put there."
	} > "$rt_new"
	for rt_t in $TOOLS; do
		rt_name=${rt_t%%:*}
		check_tool "$rt_name" "${rt_t#*:}"
		# The line kept for this file, by its name and its file, as two
		# tools share a name.
		rt_file=$(readlink -e -- "${rt_t#*:}" 2> /dev/null) || rt_file=${rt_t#*:}
		rt_old=$(consumer_line "$rt_name" "$rt_file")
		[ -z "$tool_line" ] || printf '# %s: %s\n%s\n' "$rt_name" "$tool_note" "$tool_line" >> "$rt_new"
		if [ -n "$tool_line" ] && [ "$tool_line" = "$rt_old" ]; then
			say "$rt_name: unchanged: $tool_note"
		elif [ -n "$tool_line" ] && [ -n "$rt_old" ]; then
			say "$rt_name: recorded again: $tool_note; it was ${rt_old##*:}"
		elif [ -n "$tool_line" ]; then
			say "$rt_name: recorded: $tool_note"
		elif [ -n "$rt_old" ]; then
			say "$rt_name: no longer recorded, so it binds nothing: $tool_note"
		else
			say "$rt_name: not recorded, so it binds nothing: $tool_note"
		fi
	done
	if [ "$(conf_value git_helper)" = yes ]; then
		check_helper
		rt_old=$(grep "^git:file:$GIT_HELPER:" "$CONSUMERS" 2> /dev/null | head -n 1)
		[ -z "$helper_line" ] || printf '# git helper: %s\n%s\n' "$helper_note" "$helper_line" >> "$rt_new"
		if [ -n "$helper_line" ] && [ "$helper_line" = "$rt_old" ]; then
			say "git helper: unchanged: $helper_note"
		elif [ -n "$helper_line" ]; then
			say "git helper: recorded: $helper_note"
		else
			say "git helper: not recorded, so it binds nothing: $helper_note"
		fi
	fi
	if [ -f "$CONSUMERS" ] && [ ! -L "$CONSUMERS" ] && cmp -s "$rt_new" "$CONSUMERS"; then
		return
	fi
	put "$rt_new" "$CONSUMERS" 644
	consumers_changed=yes
}

# The agent clients file as it should be now: ssh, by the same checks as
# each consumer, while Guard's SSH agent is chosen, and no file otherwise. Written
# only when it differs. Sets agent_clients_changed.
record_agent_clients() {
	agent_clients_changed=no
	if ! agent_on "$ssh_agent"; then
		if [ -e "$AGENT_CLIENTS" ] || [ -L "$AGENT_CLIENTS" ]; then
			gone "$AGENT_CLIENTS"
			agent_clients_changed=yes
		fi
		return
	fi
	make_work
	ra_new=$work/agent-clients
	{
		echo "# $MARK_TEXT"
		echo "# The programs that may use the SSH agent from a session, for the agent alone, NAME:file:/PATH:sha256:HEX,"
		echo "# each recorded once its file was root's alone down its path and its MD5 the one its package recorded"
		echo "# (--agent-clients-file)."
	} > "$ra_new"
	check_tool ssh /usr/bin/ssh agent
	ra_old=$(grep "^ssh:file:" "$AGENT_CLIENTS" 2> /dev/null | head -n 1)
	[ -z "$tool_line" ] || printf '# ssh: %s\n%s\n' "$tool_note" "$tool_line" >> "$ra_new"
	if [ -n "$tool_line" ] && [ "$tool_line" = "$ra_old" ]; then
		say "ssh, for the SSH agent: unchanged: $tool_note"
	elif [ -n "$tool_line" ]; then
		say "ssh, for the SSH agent: recorded: $tool_note"
	else
		say "ssh, for the SSH agent: not recorded, so no session's ssh uses the agent: $tool_note"
	fi
	if [ -f "$AGENT_CLIENTS" ] && [ ! -L "$AGENT_CLIENTS" ] && cmp -s "$ra_new" "$AGENT_CLIENTS"; then
		return
	fi
	put "$ra_new" "$AGENT_CLIENTS" 644
	agent_clients_changed=yes
}

# Whether ACCOUNT is one this installer made for an SSH agent: a name of
# the form guard-ssh-UID whose comment is this installer's for that UID.
our_agent_account() {
	oa_uid=${1#guard-ssh-}
	case $oa_uid in '' | *[!0-9]*) return 1 ;; esac
	[ "$(getent passwd "$1" | cut -d: -f5)" = "$AGENT_COMMENT $oa_uid" ]
}

# Every developer's user ID this installer made an SSH agent for, by its
# accounts and by its units, so that what a run cut short left is found.
agent_uids() {
	{
		getent passwd | cut -d: -f1 | grep -E '^guard-ssh-[0-9]+$' | while IFS= read -r au_name; do
			! our_agent_account "$au_name" || echo "${au_name#guard-ssh-}"
		done
		for au_f in /etc/systemd/system/guard-ssh-agent-*.service; do
			[ -f "$au_f" ] && marked "$au_f" || continue
			au_uid=${au_f#/etc/systemd/system/guard-ssh-agent-}
			au_uid=${au_uid%.service}
			case $au_uid in '' | *[!0-9]*) ;; *) echo "$au_uid" ;; esac
		done
	} | sort -u
}

# The account the developer UID's SSH agent and its proxy run as: made once,
# a system account no one logs in as, its comment naming whose it is.
make_agent_account() {
	ma_name=$(agent_account_of "$1")
	if getent passwd "$ma_name" > /dev/null; then
		our_agent_account "$ma_name" || die "the account $ma_name is here, but this installer did not make it; nothing of the SSH agent changed"
		say "unchanged account $ma_name"
		return
	fi
	useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "$AGENT_COMMENT $1" "$ma_name" || die "cannot make the account $ma_name"
	say "made the account $ma_name, which no one logs in as, for the SSH agent of uid $1"
}

# The SSH agent's unit for the developer UID, and the shell start file
# that names it, put; sets agent_unit_changed.
put_agent_unit() {
	pa_name=$(agent_account_of "$1")
	cat > "$work/agent-unit" << EOF
# $MARK_TEXT
# Guard's SSH agent for uid $1, written by packaging/linux/guard-setup.sh.
# guard-ssh-agent runs as $pa_name, an account of its own, so that no process of uid $1's,
# an agent session's included, can reach the agent's own socket, replace the proxy's, or stop
# either. It starts OpenSSH's ssh-agent as its child and asks guardd-linux who connected.

[Unit]
Description=Guard: the SSH agent of uid $1, kept from coding agents and package scripts
After=$UNIT
StartLimitIntervalSec=0

[Service]
Type=simple
User=$pa_name
Group=$pa_name
ExecStart=$BIN/guard-ssh-agent --for $1 --dir /run/guard-ssh-$1 --ask $AGENT_SOCKET
RuntimeDirectory=guard-ssh-$1
RuntimeDirectoryMode=0755
UMask=0077
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# What the proxy and the agent need, and nothing more:
# Unix sockets, and netlink for the kernel's socket diagnostics.
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallFilter=@system-service
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictNamespaces=yes
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
	put "$work/agent-unit" "$(agent_unit_file_of "$1")" 644
	agent_unit_changed=$put_changed
	echo "# $MARK_TEXT" > "$work/profile"
	cat >> "$work/profile" << 'EOF'
# Guard: SSH_AUTH_SOCK names Guard's SSH agent in each login shell of an account that has one.
# Keys loaded with ssh-add go into it.
if [ -S "/run/guard-ssh-$(id -u)/agent.sock" ]; then
	SSH_AUTH_SOCK="/run/guard-ssh-$(id -u)/agent.sock"
	export SSH_AUTH_SOCK
fi
EOF
	put "$work/profile" "$PROFILE" 644
}

# What of the desktop's own SSH agents would still name another agent in
# SSH_AUTH_SOCK for programs started from the desktop, on one line;
# nothing if neither is set to start.
desktop_agents() {
	da_out=""
	if [ -f /usr/lib/systemd/user/gcr-ssh-agent.socket ] && [ "$(systemctl --global is-enabled gcr-ssh-agent.socket 2> /dev/null)" = enabled ]; then
		da_out="gcr's agent, gcr-ssh-agent.socket, is enabled for every account"
	fi
	da_k=/etc/xdg/autostart/gnome-keyring-ssh.desktop
	if [ -f "$da_k" ] && ! grep -q -i '^Hidden=true' "$da_k"; then
		da_out="${da_out:+$da_out, and }GNOME Keyring's starts with the desktop ($da_k)"
	fi
	[ -z "$da_out" ] || echo "the desktop's own SSH agent may be named in SSH_AUTH_SOCK for programs started from the desktop, and keys loaded into it are not kept from sessions: $da_out"
}

# A sign-in to this machine: a session able to steer its own ssh can bind its agent
# connection with a key of its own and so sign in here with a key Guard's
# agent holds, reaching a shell outside the session. That needs an SSH
# server listening here and the key in a local account's authorised keys,
# so status says when both hold. No private key is read: only the agent's
# public keys, through the proxy, and the authorised keys files.

# The keys of KEYS, the agent's public keys as ssh-add -L lists them, that
# FILE authorises, one line each, "NAME<tab>FILE": NAME the key's comment,
# or its type and the start of its blob. A key is matched by its blob as a
# whole field, whatever options come before it; comment lines are skipped.
authorized_matches() {
	am_keys=$1
	am_file=$2
	[ -f "$am_file" ] || return 0
	printf '%s\n' "$am_keys" | while read -r am_type am_blob am_comment; do
		case $am_blob in
		AAAA*) ;;
		*) continue ;;
		esac
		if awk -v k="$am_blob" '!/^[[:space:]]*#/ { for (i = 1; i <= NF; i++) if ($i == k) f = 1 } END { exit !f }' "$am_file" 2> /dev/null; then
			printf '%s\t%s\n' "${am_comment:-$am_type $(printf '%s' "$am_blob" | cut -c1-24)...}" "$am_file"
		fi
	done
}

# The files sshd reads authorised keys from for the account USER, whose
# home is HOME and user ID UID, one a line, by PATTERNS, sshd's
# AuthorizedKeysFile: its tokens %h, %u, %U and %% filled in, a pattern not
# beginning with / taken under HOME, and none meaning none.
authorized_files_of() {
	af_user=$1
	af_home=$2
	af_uid=$3
	shift 3
	for af_p in "$@"; do
		[ "$af_p" = none ] && continue
		af_f=$(awk -v p="$af_p" -v h="$af_home" -v u="$af_user" -v n="$af_uid" 'BEGIN {
			o = ""
			for (i = 1; i <= length(p); i++) {
				c = substr(p, i, 1)
				if (c == "%" && i < length(p)) {
					i++
					d = substr(p, i, 1)
					if (d == "h") o = o h; else if (d == "u") o = o u; else if (d == "U") o = o n; else if (d == "%") o = o "%"; else o = o "%" d
				} else o = o c
			}
			print o
		}')
		case $af_f in
		/*) echo "$af_f" ;;
		*) echo "$af_home/$af_f" ;;
		esac
	done
}

# The warning for the key NAME, held by Guard's agent, authorised in FILE.
local_sign_in_text() {
	echo "SSH agent: warning: an SSH server is listening on this machine, and the key $1, held by Guard's SSH agent, is in $2: a session able to steer its own ssh could sign in here with it and reach a shell outside the session. Turning off the SSH server, or removing that key from $2, closes it"
}

# Whether an SSH server listens here: OpenSSH's socket unit active, or an
# sshd listening on any port.
ssh_server_listening() {
	systemctl is-active --quiet ssh.socket 2> /dev/null && return 0
	ss -Hltnp 2> /dev/null | grep -q '"sshd"'
}

# A warning for each key Guard's SSH agent for the developer UID holds that
# a local account's authorised keys would let sign in to an SSH server
# listening here; nothing when no server listens or no key matches. Run as
# root, which the proxy passes on whole.
local_sign_in_warnings() {
	ssh_server_listening || return 0
	lw_keys=$(SSH_AUTH_SOCK="$(agent_socket_of "$1")" timeout 5 ssh-add -L 2> /dev/null)
	case $lw_keys in
	*AAAA*) ;;
	*"no identities"*) return 0 ;;
	*)
		echo "SSH agent: an SSH server is listening on this machine, and the keys in Guard's SSH agent could not be listed, through $(agent_socket_of "$1"), to say whether one would sign in here"
		return 0
		;;
	esac
	lw_pat=""
	[ -x "$SSHD" ] && lw_pat=$("$SSHD" -T 2> /dev/null | sed -n 's/^authorizedkeysfile //p' | head -n 1)
	[ -n "$lw_pat" ] || lw_pat=".ssh/authorized_keys .ssh/authorized_keys2"
	getent passwd | while IFS=: read -r lw_user _ lw_uid _ _ lw_home _; do
		[ -d "$lw_home" ] || continue
		# shellcheck disable=SC2086
		authorized_files_of "$lw_user" "$lw_home" "$lw_uid" $lw_pat | while read -r lw_file; do
			authorized_matches "$lw_keys" "$lw_file"
		done
	done | sort -u | while IFS="	" read -r lw_name lw_file; do
		local_sign_in_text "$lw_name" "$lw_file"
	done
}

# Stop and remove the SSH agent of the developer UID: its unit, then its
# account, once nothing runs as it. Keys loaded into it are gone with it.
undo_agent_of() {
	ua_unit=$(agent_unit_of "$1")
	ua_file=$(agent_unit_file_of "$1")
	ua_why=$(unsafe_file "$ua_file" yes)
	if [ -n "$ua_why" ]; then
		kept "$ua_file" "$ua_why"
	elif [ -e "$ua_file" ]; then
		systemctl disable --now "$ua_unit" > /dev/null 2>&1
		say "stopped and disabled $ua_unit; the keys loaded into it are gone"
		rm -f "${ua_file:?}"
		say "removed $ua_file"
		systemctl daemon-reload
	fi
	ua_name=$(agent_account_of "$1")
	if our_agent_account "$ua_name"; then
		if pgrep -u "$ua_name" > /dev/null; then
			say "kept the account $ua_name: a process still runs as it"
		elif userdel "$ua_name" > /dev/null 2>&1; then
			getent group "$ua_name" > /dev/null && groupdel "$ua_name" > /dev/null 2>&1
			say "removed the account $ua_name"
		else
			say "could not remove the account $ua_name"
		fi
	fi
}

# Each sysctl file applied after Guard's, by name, that sets Yama's scope,
# from every folder systemd reads them from: at boot the last one wins.
later_scope_files() {
	for ls_d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do
		for ls_f in "$ls_d"/*.conf; do
			[ -f "$ls_f" ] || continue
			ls_n=${ls_f##*/}
			[ "$ls_n" != "${SYSCTL##*/}" ] || continue
			[ "$(printf '%s\n%s\n' "$ls_n" "${SYSCTL##*/}" | LC_ALL=C sort | tail -n 1)" = "$ls_n" ] || continue
			grep -Eq '^[[:space:]]*-?kernel[./]yama[./]ptrace_scope[[:space:]]*=' "$ls_f" && echo "$ls_f"
		done
	done
}

# Why no recorded tool can bind now, a reason a line; nothing if one can.
binding_blocked() {
	bb_pattern=$(proc_value "$PATTERN")
	case $bb_pattern in
	'|'*)
		bb_prog=${bb_pattern#|}
		echo "core dumps are piped to ${bb_prog%% *} (kernel.core_pattern), which is given a dump whatever a core limit says, so a session could have a bound tool dump its memory where the account can read it"
		;;
	'') echo "kernel.core_pattern cannot be read" ;;
	esac
	bb_scope=$(proc_value "$SCOPE")
	case $bb_scope in
	2 | 3) ;;
	*) echo "Yama's ptrace_scope is ${bb_scope:-unreadable}, below 2, so a process of the account may attach to a tool it started and read its memory" ;;
	esac
	if ! grep -q -- '--no-session-cores' "$UNIT_FILE" 2> /dev/null; then
		echo "sessions' programs keep the account's core limit, which they may raise, so a bound tool could be made to dump its memory into a file the account can read"
	fi
}

# How many times guardd-linux's current run has said it read its consumers
# again.
reloads_said() {
	rs_inv=$(systemctl show -p InvocationID --value "$UNIT")
	# Anchored to the daemon's own words at the start of its line, so a path
	# a session chose, quoted in another line, cannot count.
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$rs_inv" 2> /dev/null | grep -c '^guardd-linux: read the consumers again on SIGHUP'
}

# Ask guardd-linux to read its consumers again, and say whether it has:
# systemctl reload returns once the signal is sent, so its own line is
# waited for, up to 5 s. False if it could not be
# asked.
reload_daemon() {
	rd_n=$(reloads_said)
	systemctl reload "$UNIT" || return 1
	rd_i=0
	while [ $rd_i -lt 50 ]; do
		if [ "$(reloads_said)" -gt "$rd_n" ]; then
			say "guardd-linux read its consumers again, with no restart"
			return 0
		fi
		sleep 0.1
		rd_i=$((rd_i + 1))
	done
	say "asked guardd-linux to read its consumers again; it has not said so within 5 s, and until it does it judges by the ones it had"
}

# Restart guardd-linux with a stand-in beside it, which refuses a session its
# files while no daemon judges them; wait_started ends the stand-in. Its unit is
# the daemon's own, one flag added, in /run, so the next boot has none. Without
# one the restart goes on as it would have.
restart_daemon() {
	# Someone asked for this start, so it waits for none that failed before.
	rm -f -- "${STARTS:?}"
	if systemctl is-active --quiet "$STAND_IN"; then
		# Left by a start that failed: it covers this one, and ends with it.
		standing=yes
	elif systemctl is-active --quiet "$UNIT" && "$BIN/guardd-linux" --help 2> /dev/null | grep -q -e '--stand-in'; then
		stand_in_start || {
			stand_in_end
			[ "${no_gap:-no}$mending" != yesback ] || die "Guard could not keep your files protected while it restarts, so it did not restart"
			say "NOTE: nothing could stand in for guardd-linux, so a session's reads are not refused for the moment its restart takes"
		}
	fi
	systemctl restart "$UNIT" || return 1
	new_pid=$(systemctl show -p MainPID --value "$UNIT")
}

stand_in_start() {
	[ -d "$(dirname "$STAND_IN_FILE")" ] && [ ! -L "$STAND_IN_FILE" ] || return 1
	standing=yes
	sed -e '/^ExecStart=/s/$/ --stand-in/' -e 's/^Restart=.*/Restart=no/' -e '/^RestartSec=/d' -e '/^ExecReload=/d' -e '/^ExecStartPost=/d' \
		-e 's/^Description=.*/Description=Guard: stands in for guardd-linux while it restarts/' "$UNIT_FILE" > "$STAND_IN_FILE" || return 1
	systemctl daemon-reload || return 1
	systemctl start "$STAND_IN" 2> /dev/null || return 1
	si_i=0
	while [ $si_i -lt 50 ]; do
		systemctl is-active --quiet "$STAND_IN" || return 1
		si_inv=$(systemctl show -p InvocationID --value "$STAND_IN")
		if [ -n "$si_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$si_inv" 2> /dev/null | grep -q '^guardd-linux: standing in for a restart'; then
			return 0
		fi
		sleep 0.1
		si_i=$((si_i + 1))
	done
	return 1
}

stand_in_end() {
	[ "$standing" = yes ] || return 0
	standing=no
	if [ "${1:-stop}" != leave ]; then
		systemctl stop "$STAND_IN" 2> /dev/null
	fi
	rm -f -- "$STAND_IN_FILE"
	systemctl daemon-reload 2> /dev/null
	return 0
}

# How long a guardd-linux that is starting is waited for, in seconds. A
# session can make the machine slow, so one that is alive is never taken for
# one that failed.
START_WAIT=120

# Seconds that only go forward, whatever sets the clock.
uptime_s() { cut -d. -f1 /proc/uptime; }

# Wait for the guardd-linux restart_daemon started, no longer than SECONDS,
# START_WAIT unless given: 0 once it says it started, printing its lines about
# its consumers, 1 where it ended, 2 where it is starting still. By the clock,
# since on a slow machine one look can take a second.
wait_started() {
	ws_from=$(uptime_s)
	ws_said=no
	ws_state=$(start_state "$new_pid")
	while [ "$ws_state" = starting ]; do
		ws_for=$(($(uptime_s) - ws_from))
		[ "$ws_for" -lt "${1:-$START_WAIT}" ] || break
		if [ "$ws_said" = no ] && [ "$ws_for" -ge 10 ]; then
			say "guardd-linux is still starting; it is waited for up to $START_WAIT s"
			ws_said=yes
		fi
		sleep 0.1
		ws_state=$(start_state "$new_pid")
	done
	if [ "$ws_state" != started ]; then
		# Still starting, perhaps: the stand-in ends by itself.
		stand_in_end leave
		[ "$ws_state" = starting ] && return 2
		return 1
	fi
	daemon_said | grep -e 'consumer' -e 'core dumps' -e 'ptrace_scope' -e 'core limit' | sed 's/^/guard-setup: guardd-linux says: /'
	if [ "$standing" = yes ] && ! systemctl is-active --quiet "$STAND_IN"; then
		say "NOTE: what stood in for guardd-linux ended before guardd-linux said it started, so a session's reads may have been let through for a moment" >&2
	fi
	stand_in_end
}

# start_state PID: what the start of guardd-linux that is the process PID came
# to: started; starting; or ended, another process or none in its place. It says
# so in $STARTS, root's alone to write: its journal may leave lines out while a
# session has it say many. A unit from before it did names no such file, and
# only the journal tells.
start_state() {
	sa_pid=$(systemctl show -p MainPID --value "$UNIT")
	if [ -n "$sa_pid" ] && { [ "$sa_pid" = 0 ] || [ "$sa_pid" != "$1" ]; }; then
		echo ended
	elif ! grep -q -e ' --starts-file ' "$UNIT_FILE" 2> /dev/null; then
		if daemon_said | grep -q '^guardd-linux: started in'; then echo started; else echo starting; fi
	elif grep -q -x "started=$1" "$STARTS" 2> /dev/null; then
		echo started
	elif [ "$(starts_begun)" -gt 1 ]; then
		echo ended
	else
		echo starting
	fi
}

# How many starts of guardd-linux there were since one last guarded.
starts_begun() {
	sb_n=$(sed -n 's/^begun=\([0-9]\{1,9\}\)$/\1/p' "${1:-$STARTS}" 2> /dev/null | head -n 1)
	echo "${sb_n:-0}"
}

# Where an install writes the file MEND_FILES names NAME.
mend_path() {
	case $1 in
	guard*) echo "$BIN/$1" ;;
	unit) echo "$UNIT_FILE" ;;
	dns-unit) echo "$DNS_UNIT_FILE" ;;
	analyse-unit) echo "$ANALYSE_UNIT_FILE" ;;
	analyse-conf) echo "$ANALYSE_CONF" ;;
	bus-socket) echo "$BUS_PROXY_SOCKET_FILE" ;;
	bus-unit) echo "$BUS_PROXY_FILE" ;;
	secret-items) echo "$SECRET_ITEMS" ;;
	notify) echo "$NOTIFY_FILE" ;;
	apt) echo "$APT_HOOK" ;;
	polkit) echo "$POLKIT_RULE" ;;
	consumers) echo "$CONSUMERS" ;;
	agent-clients) echo "$AGENT_CLIENTS" ;;
	agent-unit) ! agent_on "$mend_agent" || agent_unit_file_of "$mend_agent" ;;
	profile) echo "$PROFILE" ;;
	claude-hook) echo "$CLAUDE_HOOK" ;;
	codex-hook) echo "$CODEX_HOOK" ;;
	esac
}
was_file() { echo "$work"/was-"$1"; }
# What mend_begin found of NAME: its mode, absent, or other, not a plain file.
was_there() { sed -n "s/^$1 //p" "$(was_file list)"; }
was_value() { sed -n "s/^$1=//p" "$(was_file conf)" | head -n 1; }

# Before install_all changes anything: keep the Guard that is on now, running
# or not at this moment. One turned off is left to services_off.
mend_begin() {
	mending=off
	mend_kept=no
	mend_started=no
	mend_choosing=no
	mend_ran=no
	case $(systemctl is-active "$UNIT" 2> /dev/null) in active | activating | reloading | refreshing) mend_ran=yes ;; esac
	mend_enabled=no
	case $(systemctl is-enabled "$UNIT" 2> /dev/null) in enabled*) mend_enabled=yes ;; esac
	[ "$mend_ran$mend_enabled" != nono ] || return 0
	[ -f "$UNIT_FILE" ] && [ -f "$CONF" ] && [ -f "$BIN/guardd-linux" ] || return 0
	# Until the copies are whole, a run that ends has changed nothing.
	mending=no
	mend_agent=$(conf_agent)
	{
		cat "$CONF" > "$(was_file conf)" && : > "$(was_file list)" && : > "$(was_file units)" &&
			{ [ ! -f "$GIT_HELPER" ] || cat "$GIT_HELPER" > "$(was_file git-helper)"; }
	} || mend_cannot
	for mb_n in $MEND_FILES; do
		mb_p=$(mend_path "$mb_n")
		[ -n "$mb_p" ] || continue
		if [ -L "$mb_p" ] || { [ -e "$mb_p" ] && [ ! -f "$mb_p" ]; }; then
			echo "$mb_n other"
		elif [ ! -e "$mb_p" ]; then
			echo "$mb_n absent"
		else
			cat "$mb_p" > "$(was_file "$mb_n")" || mend_cannot
			echo "$mb_n $(stat -c %a "$mb_p")"
		fi >> "$(was_file list)"
	done
	for mb_u in "$DNS_UNIT" "$ANALYSE_UNIT" $(! agent_on "$mend_agent" || agent_unit_of "$mend_agent"); do
		mb_en=no
		! systemctl is-enabled --quiet "$mb_u" 2> /dev/null || mb_en=yes
		case $(systemctl is-active "$mb_u" 2> /dev/null) in
		active | reloading | refreshing) mb_on=$(systemctl show -p MainPID --value "$mb_u") ;;
		activating) mb_on=0 ;;
		*) mb_on=no ;;
		esac
		echo "$mb_u $mb_en $mb_on" >> "$(was_file units)"
	done
	mend_pid=$(systemctl show -p MainPID --value "$UNIT")
	mend_notify=no
	[ ! -L "$NOTIFY_WANTS" ] || mend_notify=yes
	mend_bus=no
	[ ! -L "$BUS_PROXY_WANTS" ] || mend_bus=yes
	# Who ran each, for one that is off for every account.
	mend_notify_ran=$(who_runs "$NOTIFY_UNIT")
	mend_bus_ran=$(who_runs "$BUS_PROXY_SOCKET_UNIT")
	[ "$(starts_begun)" != 0 ] || mend_started=yes
	mend_gitconfig=$(helper_kept gitconfig_1_file)
	mend_ssh=no
	[ "$(conf_value ssh_protection)" != yes ] || ! agent_on "$mend_agent" || mend_ssh=yes
	mend_kept=yes
	mending=back
}
# The accounts whose own systemd runs UNIT, a line each.
who_runs() {
	for wr_u in $(user_managers); do
		# One between two restarts is activating, and runs there too.
		case $(systemctl --user -M "$wr_u@" is-active "$1" 2> /dev/null) in active | activating | reloading) echo "$wr_u" ;; esac
	done
}
mend_cannot() { die "cannot keep a copy of the Guard that runs in $work, so nothing is changed"; }

# At any end of the run: where install_all did not reach its last step, a
# guardd-linux it started that is alive stays; or else the Guard that was on
# before is put back; and where there was none every service is stopped. A
# Guard that was on is never turned off here, nor a new one taken back,
# however slow it is to start: a session could make it slow.
mend() {
	[ "$mending" != no ] || return 0
	md_from=$mending
	mending=no
	trap '' HUP INT PIPE TERM
	md_new=1
	if [ "$md_from" != off ] && [ -n "$new_pid" ]; then
		! systemctl is-active --quiet "$STAND_IN" || standing=yes
		wait_started 10 > /dev/null
		md_new=$?
	fi
	if [ $md_new = 0 ]; then
		say "this run ended before its last step. The guardd-linux it put in place runs and guards; what comes after it may not be done, and $(run_again) finishes it"
	elif [ $md_new = 2 ]; then
		say "this run ended before its last step. The guardd-linux it put in place is alive and STILL STARTING, so it is left to go on, and nothing holds an agent until guard status says that Guard is on; $(run_again) finishes the rest. Should it never start: $(way_back)"
	elif [ "$mend_kept" = yes ]; then
		mend_back
		md_put="put back"
		[ "$mend_partly" = no ] || md_put="ONLY PARTLY put back"
		case $mend_state in
		runs) md_is="the Guard that ran before is $md_put, and runs" ;;
		starting) md_is="the Guard that ran before is $md_put and IS STILL STARTING, so nothing holds an agent until guard status says that Guard is on" ;;
		stopped) md_is="the Guard that was here before is $md_put, not running, as it was before this run" ;;
		unknown) md_is="the Guard that was here before is $md_put, but whether it runs IS NOT KNOWN: systemctl status $UNIT says so once systemd answers" ;;
		*) md_is="the Guard that ran before HAS NOT STARTED AGAIN, so nothing holds an agent; systemctl says of $UNIT: $(systemctl is-active "$UNIT" 2> /dev/null), $(systemctl is-enabled "$UNIT" 2> /dev/null); journalctl -u $UNIT has its last words, and sudo systemctl disable --now guardd-linux turns it off" ;;
		esac
		if [ -z "$mend_left" ]; then
			say "this run ended before its last step, so $md_is. Its programs, services and settings are as they were; $(run_again) tries again"
		else
			say "this run ended before its last step, so $md_is. NOT put back:"
			printf '%s' "$mend_left" | sed 's/^/guard-setup:   - /'
			say "$(run_again) tries again"
		fi
	elif services_off; then
		say "this run ended before its last step, so GUARD IS OFF: its services are stopped and disabled, nothing holds an agent, and it does not start with the machine. Once the cause above is put right, $(run_again) turns it on; $(uninstall_command) takes away what was put in place"
	else
		say "this run ended before its last step, and whether Guard is off IS NOT KNOWN:"
		printf '%s' "$so_left" | sed 's/^/guard-setup:   - /'
		say "sudo systemctl disable --now NAME, for each, turns it off, and $(uninstall_command) takes away all of it"
	fi
}

# What to do about a new guardd-linux that hangs. The copies of the one before
# go with this run, so an earlier version comes from where it came from first.
way_back() {
	wb_which="the version before"
	# The Guard before this run may be the one that hangs, left by an earlier
	# run.
	[ "$mend_started" = yes ] || wb_which="the last version that started"
	if [ "$mend_kept" != yes ]; then
		:
	elif [ "$mend_started" = yes ] && cmp -s "$(was_file guardd-linux)" "$BIN/guardd-linux"; then
		was_changed
		if [ "$wa_set" = none ]; then
			echo "$(was_again); and "
		elif [ -n "$wa_set" ]; then
			echo "$(was_again) makes the choices of before again, and "
		fi
	elif [ -f "$PACKAGE_RECORD" ]; then
		echo "sudo dpkg --install FILE, with the package file of $wb_which, goes back to that one, and "
	else
		echo "sudo sh FOLDER/guard-setup.sh upgrade --programs FOLDER, with the folder of $wb_which, goes back to that one, and "
	fi | tr -d '\n'
	echo "sudo systemctl disable --now guardd-linux turns Guard off"
}

# The command that failed, to run again: dpkg's where the package's own script
# ran this.
run_again() {
	if [ "${GUARD_PACKAGE_RECORD:-}" = yes ]; then
		echo "sudo dpkg --configure guard"
	else
		echo "sudo sh$(as_typed "$(realpath -- "$0" 2> /dev/null || echo "$0")")${ran:-}"
	fi
}
# Each word after a space, in quotes where a shell would not take it as it is.
as_typed() {
	for at_w in "$@"; do
		case $at_w in '' | *[!A-Za-z0-9_./:=,@+-]*) at_w="'$at_w'" ;; esac
		printf ' %s' "$at_w"
	done
}

not_back() { mend_left=$mend_left$1$NEWLINE; }
# file_not_back WHAT NAME: a file whose copy, NAME, could not be put back.
file_not_back() {
	mend_partly=yes
	not_back "$1; the one before is kept until the machine restarts: $(was_file "$2")"
}

# The Guard kept in $work put back: the files by their copies, the accounts its
# units run as, and each service as it was. Sets mend_state, what became of
# guardd-linux, runs, starting, stopped, ended or unknown, and mend_left, a line for each
# thing that is not as it was.
mend_back() {
	mend_left=""
	mb_changed=" "
	# What this run made, and the Guard before did not have.
	for mb_uid in $(agent_uids); do
		[ "$mb_uid" = "$mend_agent" ] || (undo_agent_of "$mb_uid")
	done
	[ "$(was_there dns-unit)" != absent ] || [ ! -e "$DNS_UNIT_FILE" ] || (undo_dns)
	[ "$(was_there analyse-unit)" != absent ] || [ ! -e "$ANALYSE_UNIT_FILE" ] || (undo_analyse)
	[ "$(was_there notify)" != absent ] || systemctl --global disable "$NOTIFY_UNIT" > /dev/null 2>&1
	[ "$(was_there bus-socket)" != absent ] || [ ! -e "$BUS_PROXY_SOCKET_FILE" ] || (undo_bus_proxy)
	case $(was_there dns-unit) in *[0-9]*) (make_dns_account) || not_back "the account $DNS_ACCOUNT, which $DNS_UNIT runs as" ;; esac
	case $(was_there agent-unit) in *[0-9]*) (make_agent_account "$mend_agent") || not_back "the account $(agent_account_of "$mend_agent"), which Guard's SSH agent runs as" ;; esac
	for mb_n in $MEND_FILES; do
		mb_p=$(mend_path "$mb_n")
		mb_was=$(was_there "$mb_n")
		case $mb_was in
		'' | other) continue ;;
		absent)
			[ -e "$mb_p" ] || continue
			(gone "$mb_p")
			[ ! -e "$mb_p" ] || not_back "$mb_p, which was not there"
			;;
		*)
			! cmp -s "$(was_file "$mb_n")" "$mb_p" || continue
			(put "$(was_file "$mb_n")" "$mb_p" "$mb_was") || file_not_back "$mb_p, which is the new one or none" "$mb_n"
			;;
		esac
		mb_changed="$mb_changed$mb_n "
	done
	# The helper goes with its SHA-256 in the consumers file put back.
	if [ -f "$(was_file git-helper)" ] && [ -f "$GIT_HELPER" ] && ! cmp -s "$(was_file git-helper)" "$GIT_HELPER"; then
		(put "$(was_file git-helper)" "$GIT_HELPER" 2755 "$HELPER_GROUP" && helper_set sha256 "$(sha256sum < "$GIT_HELPER" | cut -d' ' -f1)") || file_not_back "$GIT_HELPER, which is the new one" git-helper
	fi
	mend_choices
	systemctl daemon-reload || not_back "systemd's own copy of the units: sudo systemctl daemon-reload"
	mend_daemon
	mend_services
}

# setup.conf put back, but for the choices whose changes to the machine are not
# undone here, each of which stays as install_all recorded it and is said.
mend_choices() {
	while IFS= read -r mc_line; do
		case $mc_line in
		bind_tools=* | git_helper=* | ssh_protection=* | decision_dir_made=*)
			mc_now=$(conf_value "${mc_line%%=*}")
			mc_line=${mc_line%%=*}=${mc_now:-${mc_line#*=}}
			;;
		esac
		printf '%s\n' "$mc_line"
	done < "$(was_file conf)" > "$work/setup.conf"
	(put "$work/setup.conf" "$CONF" "$(stat -c %a "$CONF")") || file_not_back "$CONF, which holds the new choices" conf
	mc_ssh=no
	! ssh_protected_now || mc_ssh=yes
	mc_any=no
	mend_choice "what --bind-tools changes" "$(was_value bind_tools)" "${bind_tools:-no}"
	# No choice against it recorded: an upgrade over that record turns it on.
	mc_helper=no
	[ -n "$(was_value git_helper)" ] || mc_helper=yes
	mend_choice "what the git helper changes" "$(was_value git_helper)" "${git_helper:-no}" "$mc_helper"
	mc_default=no
	[ "$(was_value ssh_protection)" = no ] || [ "$(was_value ssh_agent)" = no ] || mc_default=yes
	mend_choice "what protects ssh" "$mend_ssh" "$mc_ssh" "$mc_default"
	[ "$mc_any" = no ] || not_back "to put back what the choices above change: $(was_again)"
	# The helper on before and after, but for an account that had none. One
	# an earlier install changed keeps this run from changing another.
	[ "$(was_value git_helper)" = yes ] && [ -z "$mend_gitconfig" ] || return 0
	for mc_n in 1 2; do
		mc_file=$(helper_kept "gitconfig_${mc_n}_file")
		[ -z "$mc_file" ] || not_back "$mc_file, which names the git helper now: an uninstall puts it back"
	done
}
# mend_choice WHAT WAS NOW [DEFAULT]: DEFAULT is yes where no one chose WAS.
mend_choice() {
	[ "$mend_choosing" = yes ] && [ "${2:-no}" != "$3" ] || return 0
	if [ "$3" = yes ] && [ "${4:-no}" = yes ]; then
		not_back "$1 of this machine, which this run turned on, or began to, as any upgrade does where no choice was recorded"
		return 0
	fi
	mc_any=yes
	not_back "$1 of this machine, which this run turned from ${2:-no} to $3, or began to"
}

# The choices setup.conf records now that are not those of the Guard kept, as
# sed's instructions that put each line back, in wa_set, and as words, in
# wa_said. A line it did not have goes, and an upgrade settles it as for any
# record that old. What no command can carry leaves wa_set as "none".
was_changed() {
	wa_set=""
	wa_said=""
	wa_odd=no
	for wa_k in $(sed -n 's/^\([a-z0-9_]*\)=.*/\1/p' "$CONF"); do
		# A fact of this machine, not a choice.
		[ "$wa_k" != decision_dir_made ] || continue
		wa_v=$(was_value "$wa_k")
		if ! grep -q "^$wa_k=" "$(was_file conf)"; then
			wa_set="$wa_set -e '/^$wa_k=/d'"
			wa_said="$wa_said $wa_k was not recorded,"
			continue
		fi
		[ "$wa_v" != "$(conf_value "$wa_k")" ] || continue
		# One left to the first developer known goes to that one again, but
		# where this run turned it off.
		[ "$wa_k" != ssh_agent ] || [ "$wa_v" = no ] || agent_on "$wa_v" || ! agent_on "$(conf_value ssh_agent)" || continue
		case $wa_v in *[!A-Za-z0-9_./:=,@+\ -]*) wa_odd=yes ;; esac
		wa_set="$wa_set -e 's|^$wa_k=.*|$wa_k=$wa_v|'"
		wa_said="$wa_said $wa_k was ${wa_v:-empty},"
	done
	wa_said=$(printable "${wa_said%,}")
	[ "$wa_odd" = no ] || wa_set=none
}

# The commands that make the choices of the Guard kept again: its lines of
# setup.conf, then an upgrade, which takes every choice from there and undoes
# what is chosen no longer. An install cannot be told them all.
was_again() {
	was_changed
	if [ "$wa_set" = none ]; then
		echo "no command can put back every choice; in $CONF, before this run:$wa_said"
		return
	fi
	wa_out=""
	[ -z "$wa_set" ] || wa_out="sudo sed -i$wa_set $CONF && "
	# An upgrade takes no folder without guard-setup.sh, as $BIN is, which
	# ssh-agent enable and disable run from.
	if [ -f "$programs/guard-setup.sh" ]; then
		echo "${wa_out}sudo sh$(as_typed "$programs/guard-setup.sh" upgrade --programs "$programs")"
	elif [ -f "$PACKAGE_RECORD" ] && [ -f "$PACKAGE_SETUP" ]; then
		echo "${wa_out}sudo sh $PACKAGE_SETUP upgrade --programs ${PACKAGE_SETUP%/*}"
	else
		echo "with FOLDER the one Guard was installed from, ${wa_out}sudo sh FOLDER/guard-setup.sh upgrade --programs FOLDER"
	fi
}

# guardd-linux as it was: running from the files put back, or stopped, and
# started with the machine or not.
mend_daemon() {
	if [ "$mend_enabled" = yes ]; then
		systemctl enable "$UNIT" > /dev/null 2>&1 || not_back "guardd-linux's start with the machine: sudo systemctl enable guardd-linux"
	else
		case $(systemctl is-enabled "$UNIT" 2> /dev/null) in enabled*) systemctl disable "$UNIT" > /dev/null 2>&1 ;; esac
	fi
	mend_state=ended
	md_pid=$(systemctl show -p MainPID --value "$UNIT")
	if [ "$mend_ran" = no ]; then
		systemctl stop "$UNIT"
		mend_state=unknown
		! unit_stopped "$UNIT" || mend_state=stopped
	elif [ -n "$md_pid" ] && [ "$md_pid" != 0 ] && [ "$md_pid" = "$mend_pid" ] && [ "$(starts_begun)" -le 1 ]; then
		# Never stopped, so it may be starting, as it was.
		mend_state=runs
		[ "$(starts_begun)" = 0 ] || mend_state=starting
		case $mb_changed in *" consumers "* | *" agent-clients "*) reload_daemon > /dev/null || not_back "the tools guardd-linux binds: sudo systemctl reload guardd-linux" ;; esac
	else
		restart_daemon
		wait_started > /dev/null
		case $? in
		0) mend_state=runs ;;
		2) mend_state=starting ;;
		esac
		[ -n "$(systemctl show -p MainPID --value "$UNIT")" ] || mend_state=unknown
	fi
}

# Every other service of the Guard put back, as it was. One whose process is the
# one that ran before still has its old program and settings, so it goes on.
mend_services() {
	while read -r mv_u mv_en mv_on; do
		if [ "$mv_en" = yes ]; then
			systemctl enable "$mv_u" > /dev/null 2>&1 || not_back "$mv_u's start with the machine: sudo systemctl enable $mv_u"
		elif [ -e "${UNIT_FILE%/*}/$mv_u" ]; then
			systemctl disable "$mv_u" > /dev/null 2>&1
		fi
		if [ "$mv_on" != no ]; then
			if [ "$(systemctl show -p MainPID --value "$mv_u")" != "$mv_on" ]; then
				systemctl restart "$mv_u"
				[ "$mv_u" != "$(agent_unit_of "$mend_agent")" ] || not_back "the keys loaded into Guard's SSH agent, which started again: ssh-add, from your own terminal"
			fi
			systemctl is-active --quiet "$mv_u" || not_back "$mv_u, which does not run: sudo systemctl restart $mv_u"
		elif [ -e "${UNIT_FILE%/*}/$mv_u" ]; then
			systemctl stop "$mv_u" 2> /dev/null
		fi
	done < "$(was_file units)"
	mv_how=start
	case $mb_changed in *" guard-bus-proxy "* | *" bus-unit "* | *" bus-socket "*) mv_how=restart ;; esac
	if [ ! -e "$BUS_PROXY_SOCKET_FILE" ]; then
		:
	elif [ "$mend_bus" = yes ]; then
		[ -L "$BUS_PROXY_WANTS" ] || systemctl --global enable "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1 ||
			not_back "the bus proxy's start at each login: sudo systemctl --global enable $BUS_PROXY_SOCKET_UNIT"
		start_bus_proxies "$mv_how" > /dev/null
	elif [ -L "$BUS_PROXY_WANTS" ]; then
		# Turned off for every account before, and on by this run.
		systemctl --global disable "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1 ||
			not_back "the bus proxy, which started at no login: sudo systemctl --global disable $BUS_PROXY_SOCKET_UNIT"
		stop_bus_proxies "$mend_bus_ran" > /dev/null
	fi
	[ "$mend_bus$mv_how" != norestart ] || run_again_for "$mend_bus_ran" "$BUS_PROXY_UNIT"
	mv_how=start
	case $mb_changed in *" guard "* | *" notify "*) mv_how=restart ;; esac
	if [ ! -e "$NOTIFY_FILE" ]; then
		:
	elif [ "$mend_notify" = yes ]; then
		start_notifiers "$mv_how" > /dev/null
	elif [ -L "$NOTIFY_WANTS" ]; then
		systemctl --global disable "$NOTIFY_UNIT" > /dev/null 2>&1 ||
			not_back "the notifier, which started at no login: sudo systemctl --global disable $NOTIFY_UNIT"
		stop_notifiers "$mend_notify_ran" > /dev/null
	fi
	[ "$mend_notify$mv_how" != norestart ] || run_again_for "$mend_notify_ran" "$NOTIFY_UNIT"
}
# run_again_for ACCOUNTS UNIT: UNIT, which ACCOUNTS run by their own choice,
# from the program put back.
run_again_for() {
	for rf_u in $1; do
		systemctl --user -M "$rf_u@" daemon-reload > /dev/null 2>&1
		systemctl --user -M "$rf_u@" try-restart "$2" > /dev/null 2>&1
	done
}

# Whether systemd says that the service UNIT does not run, and, for unit_off,
# that it does not start with the machine either. No answer is no yes.
unit_stopped() {
	case $(systemctl is-active "$1" 2> /dev/null) in inactive | failed) return 0 ;; esac
	return 1
}
unit_off() {
	unit_stopped "$1" || return 1
	case $(systemctl is-enabled "$1" 2> /dev/null) in disabled | masked | masked-runtime) return 0 ;; esac
	[ ! -e "${UNIT_FILE%/*}/$1" ]
}

# Every service of Guard's stopped, and none started at boot or a login; false
# where systemd does not say so of each, with so_left a line for each it does
# not. polkit's rule goes too once guardd-linux is off, since it refuses
# everyone where that cannot be run at all.
services_off() {
	so_left=""
	if [ -e "$NOTIFY_FILE" ]; then
		stop_notifiers
		systemctl --global disable "$NOTIFY_UNIT" > /dev/null 2>&1
	fi
	if [ -e "$BUS_PROXY_SOCKET_FILE" ]; then
		stop_bus_proxies
		systemctl --global disable "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1
	fi
	for so_f in "$DNS_UNIT_FILE" "$ANALYSE_UNIT_FILE" /etc/systemd/system/guard-ssh-agent-*.service "$UNIT_FILE"; do
		[ -f "$so_f" ] && [ ! -L "$so_f" ] && marked "$so_f" || continue
		systemctl disable --now "${so_f##*/}" > /dev/null 2>&1
		if unit_off "${so_f##*/}"; then
			say "stopped and disabled ${so_f##*/}"
		else
			so_left="$so_left${so_f##*/}: systemctl is-active says $(systemctl is-active "${so_f##*/}" 2> /dev/null || :), and is-enabled $(systemctl is-enabled "${so_f##*/}" 2> /dev/null || :)$NEWLINE"
		fi
	done
	if unit_off "$UNIT"; then
		[ ! -e "$POLKIT_RULE" ] || gone "$POLKIT_RULE" yes
		remove_pins
	elif [ -z "$so_left" ]; then
		so_left="$UNIT: systemctl does not say that it is stopped$NEWLINE"
	fi
	[ -z "$so_left" ]
}

# What --bind-tools set a setting to, as RESTORE keeps it; for a RESTORE an
# earlier version wrote, with no set_ lines, what that version set.
guard_set() {
	if grep -q "^set_$1=" "$RESTORE" 2> /dev/null; then
		sed -n "s/^set_$1=//p" "$RESTORE" | head -n 1
		return
	fi
	case $1 in
	apport_enabled) echo neither ;;
	apport_active) echo inactive ;;
	core_pattern) echo core ;;
	suid_dumpable | core_pipe_limit) echo 0 ;;
	*) echo 2 ;;
	esac
}

# Whether a setting is now as --bind-tools left it: KEY and its value NOW.
# apport's unit left by an earlier version was disabled, not masked.
as_guard_left() {
	[ "$2" = "$(guard_set "$1")" ] && return 0
	[ "$1" = apport_enabled ] && [ "$2" = neither ] && ! grep -q "^set_apport_enabled=" "$RESTORE" 2> /dev/null
}

# The settings as they are now, a KEY=VALUE line each, as RESTORE keeps them.
settings_now() {
	echo "apport_enabled=$(apport_state is-enabled)"
	echo "apport_active=$(apport_state is-active)"
	echo "core_pattern=$(proc_value "$PATTERN")"
	echo "suid_dumpable=$(proc_value "$SUID")"
	echo "core_pipe_limit=$(proc_value "$PIPE_LIMIT")"
	echo "ptrace_scope=$(proc_value "$SCOPE")"
}

# apport's own pipe, as its start writes it.
apport_pipe() {
	case $1 in '|/usr/share/apport/apport' | '|/usr/share/apport/apport '*) return 0 ;; esac
	return 1
}

# --bind-tools: what it changes is first kept, as found, in RESTORE, once;
# then apport is disabled, stopped while it takes the dumps, and masked, and
# Yama's scope raised to 2, each only if it is not already so; then what it
# set is kept beside what it found, so that undo can tell what root changed
# since. A pipe to a program other than apport is not --bind-tools' to
# change, and stopping apport would write over it, so then nothing is
# changed. A run that fails part way puts back what it changed itself, and
# nothing an earlier run changed. Sets restart when
# anything changed.
apply_bind_tools() {
	make_work
	ab_did=""
	ab_pattern=$(proc_value "$PATTERN")
	case $ab_pattern in
	'|'*)
		apport_pipe "$ab_pattern" || die "core dumps are piped to ${ab_pattern%% *} (kernel.core_pattern), which is not apport's, and --bind-tools changes only apport's; nothing changed by --bind-tools"
		;;
	esac
	if [ ! -f "$RESTORE" ]; then
		{
			echo "# $MARK_TEXT"
			echo "# What guard-setup.sh --bind-tools found before it changed anything, and, as set_, what it set; uninstall puts each back."
			settings_now
		} > "$work/restore"
		# fs.suid_dumpable as found before the git helper set it, when it has,
		# so that each puts back the machine's own.
		ab_found=$(helper_kept suid_dumpable)
		if [ -n "$ab_found" ]; then
			sed -i "s/^suid_dumpable=.*/suid_dumpable=$ab_found/" "$work/restore"
		fi
		for ab_k in core_pattern suid_dumpable core_pipe_limit ptrace_scope; do
			grep -q "^$ab_k=." "$work/restore" || die "$ab_k cannot be read, so --bind-tools cannot keep it to put back; nothing changed by --bind-tools"
		done
		put "$work/restore" "$RESTORE" 644
		ab_did="$ab_did restore"
		say "kept what --bind-tools changes, as it is now, in $RESTORE, for uninstall to put back"
	fi
	if [ "$(apport_state is-enabled)" = enabled ]; then
		systemctl disable "$APPORT" > /dev/null 2>&1 || fail_bind_tools "cannot disable $APPORT"
		ab_did="$ab_did disabled"
		say "disabled $APPORT, so that it does not take core dumps again at the next boot"
		restart=yes
	fi
	if [ "$(apport_state is-active)" = active ] && apport_pipe "$(proc_value "$PATTERN")"; then
		systemctl stop "$APPORT" || fail_bind_tools "cannot stop $APPORT"
		ab_did="$ab_did stopped"
		say "stopped $APPORT: as its stop sets, core dumps are now written to a file, $(proc_value "$PATTERN"), in the crashing program's folder, with fs.suid_dumpable $(proc_value "$SUID") and core_pipe_limit $(proc_value "$PIPE_LIMIT")"
		restart=yes
	fi
	# Masked too, so that nothing starts it while Guard is installed, by
	# name, as a dependency or from a package's script.
	if [ "$(apport_state is-enabled)" != masked ]; then
		systemctl mask "$APPORT" > /dev/null 2>&1 || fail_bind_tools "cannot mask $APPORT"
		ab_did="$ab_did masked"
		say "masked $APPORT, so that nothing starts it while Guard is installed"
	fi
	ab_pattern=$(proc_value "$PATTERN")
	case $ab_pattern in
	'|'*) fail_bind_tools "core dumps are still piped to ${ab_pattern%% *} (kernel.core_pattern), and --bind-tools stops only apport" ;;
	*) say "core dumps: written to a file, $ab_pattern, not piped to a program" ;;
	esac
	case $(kept_value ptrace_scope) in
	2 | 3)
		say "kernel.yama.ptrace_scope was $(kept_value ptrace_scope) already, so it is left as it is"
		;;
	*)
		{
			echo "# $MARK_TEXT"
			echo "# Only root may attach a debugger to another process, so that a session cannot read a bound tool's memory."
			echo "kernel.yama.ptrace_scope = 2"
		} > "$work/sysctl"
		ab_had_sysctl=no
		[ ! -e "$SYSCTL" ] || ab_had_sysctl=yes
		put "$work/sysctl" "$SYSCTL" 644
		[ "$ab_had_sysctl" = yes ] || ab_did="$ab_did sysctl"
		if [ -e "$OLD_SYSCTL" ] && [ -z "$(unsafe_file "$OLD_SYSCTL" yes)" ]; then
			rm -f "${OLD_SYSCTL:?}"
			say "removed $OLD_SYSCTL, the name an earlier version used, which a later file could override at boot"
		fi
		for ab_f in $(later_scope_files); do
			say "warning: $ab_f sets kernel.yama.ptrace_scope after $SYSCTL, so at the next boot it wins, and if it is below 2 no tool binds"
		done
		ab_scope=$(proc_value "$SCOPE")
		case $ab_scope in
		2 | 3) ;;
		*)
			echo 2 > "$SCOPE" || fail_bind_tools "cannot raise kernel.yama.ptrace_scope"
			ab_did="$ab_did scope:$ab_scope"
			say "raised kernel.yama.ptrace_scope from $ab_scope to 2: only root may now attach a debugger, such as gdb or strace, to a process"
			restart=yes
			;;
		esac
		;;
	esac
	# What it set, beside what it found, so that undo can tell a setting
	# still as Guard left it from one root changed since.
	{
		grep -v '^set_' "$RESTORE"
		settings_now | sed 's/^/set_/'
	} > "$work/restore"
	put "$work/restore" "$RESTORE" 644 > /dev/null
}

# A --bind-tools run that cannot finish: put back what this run changed,
# newest first, and nothing an earlier run changed, then stop.
fail_bind_tools() {
	for fb_d in $(printf '%s\n' $ab_did | sed -n '1!G;h;$p'); do
		case $fb_d in
		scope:*)
			printf '%s\n' "${fb_d#scope:}" > "$SCOPE" 2> /dev/null && say "put kernel.yama.ptrace_scope back to ${fb_d#scope:}"
			;;
		sysctl)
			rm -f "${SYSCTL:?}"
			say "removed $SYSCTL"
			;;
		masked) systemctl unmask "$APPORT" > /dev/null 2>&1 && say "unmasked $APPORT" ;;
		stopped) systemctl start "$APPORT" && say "started $APPORT again" ;;
		disabled) systemctl enable "$APPORT" > /dev/null 2>&1 && say "enabled $APPORT again" ;;
		restore)
			rm -f "${RESTORE:?}"
			say "removed $RESTORE"
			;;
		esac
	done
	die "$1; what this run changed is put back, and nothing else"
}

# Put back what --bind-tools changed, as RESTORE kept it, but only each
# setting still as Guard left it: one root changed since is left as root
# set it, and said. apport's start writes all three
# dump settings, so it is started again only while none of them, nor its
# unit, has been changed by root. Then each setting is checked: as found,
# or as root changed it. False, with RESTORE kept, if one is neither.
undo_bind_tools() {
	[ -f "$RESTORE" ] || return 0
	ub_ok=yes
	ub_left=""
	for ub_s in "$SYSCTL" "$OLD_SYSCTL"; do
		ub_sysctl=$(unsafe_file "$ub_s" yes)
		if [ -n "$ub_sysctl" ]; then
			say "kept $ub_s: $ub_sysctl"
			ub_ok=no
		elif [ -e "$ub_s" ]; then
			rm -f "${ub_s:?}"
			say "removed $ub_s"
		fi
	done
	ub_was=$(kept_value ptrace_scope)
	ub_now=$(proc_value "$SCOPE")
	if [ "$ub_now" = "$ub_was" ]; then
		:
	elif as_guard_left ptrace_scope "$ub_now"; then
		if printf '%s\n' "$ub_was" > "$SCOPE" 2> /dev/null; then
			say "put kernel.yama.ptrace_scope back to $ub_was; it was $ub_now"
		else
			say "could not put kernel.yama.ptrace_scope back to $ub_was: it is $ub_now"
		fi
	else
		say "left kernel.yama.ptrace_scope at $ub_now, as root set it since Guard set $(guard_set ptrace_scope); it was $ub_was"
		ub_left="$ub_left ptrace_scope"
	fi
	ub_now=$(apport_state is-enabled)
	ub_was=$(kept_state apport_enabled)
	if [ "$ub_now" = "$ub_was" ]; then
		:
	elif as_guard_left apport_enabled "$ub_now"; then
		if [ "$ub_now" = masked ]; then
			systemctl unmask "$APPORT" > /dev/null 2>&1 && say "unmasked $APPORT" || say "could not unmask $APPORT"
		fi
		if [ "$ub_was" = enabled ]; then
			systemctl enable "$APPORT" > /dev/null 2>&1 && say "enabled $APPORT again" || say "could not enable $APPORT"
		fi
	else
		say "left $APPORT $ub_now, as root set it since Guard left it $(guard_set apport_enabled); it was $ub_was"
		ub_left="$ub_left apport_enabled"
	fi
	ub_dumps=ours
	for ub_kv in "core_pattern:$PATTERN" "suid_dumpable:$SUID" "core_pipe_limit:$PIPE_LIMIT"; do
		ub_k=${ub_kv%%:*}
		ub_now=$(proc_value "${ub_kv#*:}")
		if [ "$ub_now" != "$(kept_value "$ub_k")" ] && ! as_guard_left "$ub_k" "$ub_now"; then
			say "left $ub_k at $ub_now, as root set it since Guard set $(guard_set "$ub_k"); it was $(kept_value "$ub_k")"
			ub_left="$ub_left $ub_k"
			ub_dumps=changed
		fi
	done
	ub_now=$(apport_state is-active)
	ub_was=$(kept_state apport_active)
	if [ "$ub_now" = "$ub_was" ]; then
		:
	elif ! as_guard_left apport_active "$ub_now"; then
		say "left $APPORT $ub_now, as root set it since; it was $ub_was"
		ub_left="$ub_left apport_active"
	elif [ "$ub_was" = active ] && [ "$ub_dumps" = ours ] && [ "$(apport_state is-enabled)" != masked ]; then
		if systemctl start "$APPORT"; then
			say "started $APPORT again: core dumps are piped to apport once more"
		else
			say "could not start $APPORT"
		fi
	elif [ "$ub_was" = active ]; then
		say "left $APPORT stopped: starting it would write over the dump settings or the unit root changed since"
		ub_left="$ub_left apport_active"
	fi
	# Each dump setting exactly as kept, whatever apport's start wrote, but
	# only one still as Guard left it.
	for ub_kv in "core_pattern:$PATTERN" "suid_dumpable:$SUID" "core_pipe_limit:$PIPE_LIMIT"; do
		ub_k=${ub_kv%%:*}
		ub_f=${ub_kv#*:}
		ub_want=$(kept_value "$ub_k")
		ub_now=$(proc_value "$ub_f")
		if [ "$ub_now" != "$ub_want" ] && as_guard_left "$ub_k" "$ub_now"; then
			if printf '%s\n' "$ub_want" > "$ub_f" 2> /dev/null; then
				say "put $ub_k back to $ub_want"
			else
				say "could not put $ub_k back to $ub_want"
			fi
		fi
	done
	for ub_k in apport_enabled apport_active core_pattern suid_dumpable core_pipe_limit ptrace_scope; do
		case " $ub_left " in *" $ub_k "*) continue ;; esac
		case $ub_k in
		apport_enabled) ub_is=$(apport_state is-enabled) ub_was=$(kept_state apport_enabled) ;;
		apport_active) ub_is=$(apport_state is-active) ub_was=$(kept_state apport_active) ;;
		core_pattern) ub_is=$(proc_value "$PATTERN") ub_was=$(kept_value core_pattern) ;;
		suid_dumpable) ub_is=$(proc_value "$SUID") ub_was=$(kept_value suid_dumpable) ;;
		core_pipe_limit) ub_is=$(proc_value "$PIPE_LIMIT") ub_was=$(kept_value core_pipe_limit) ;;
		*) ub_is=$(proc_value "$SCOPE") ub_was=$(kept_value ptrace_scope) ;;
		esac
		if [ "$ub_is" != "$ub_was" ]; then
			say "not as before: $ub_k is ${ub_is:-unknown}, was $ub_was"
			ub_ok=no
		fi
	done
	if [ "$ub_ok" = no ]; then
		say "kept $RESTORE, since not everything --bind-tools changed is as it was"
		return 1
	fi
	if [ -n "$ub_left" ]; then
		say "as before --bind-tools, but for what root changed since, left as root set it:$ub_left"
	else
		say "as before --bind-tools: apport.service $(apport_state is-enabled) and $(apport_state is-active), kernel.core_pattern $(proc_value "$PATTERN"), fs.suid_dumpable $(proc_value "$SUID"), kernel.core_pipe_limit $(proc_value "$PIPE_LIMIT"), kernel.yama.ptrace_scope $(proc_value "$SCOPE")"
	fi
	rm -f "${RESTORE:?}"
	say "removed $RESTORE"
}

# The accounts whose systemd user manager runs now, by name, one a line:
# those logged in, root's left out.
user_managers() {
	for um_d in /run/user/*; do
		[ -d "$um_d" ] || continue
		um_uid=${um_d##*/}
		case $um_uid in '' | 0 | *[!0-9]*) continue ;; esac
		systemctl is-active --quiet "user@$um_uid.service" 2> /dev/null || continue
		getent passwd "$um_uid" | cut -d: -f1
	done
}

# The notifier, started now in each desktop session open, HOW being start
# or restart, so that no account need log in again; every other account
# starts it at its next desktop login, and one with no desktop never does.
start_notifiers() {
	for sn_u in $(user_managers); do
		systemctl --user -M "$sn_u@" daemon-reload > /dev/null 2>&1
		systemctl --user -M "$sn_u@" is-active --quiet graphical-session.target 2> /dev/null || continue
		if systemctl --user -M "$sn_u@" "$1" "$NOTIFY_UNIT" > /dev/null 2>&1; then
			say "the notifier runs in $sn_u's desktop session"
		else
			say "could not start the notifier in $sn_u's desktop session; it starts at the next desktop login"
		fi
	done
}

# The notifier, stopped in every session where it runs, before guardd-linux
# stops, so that none says Guard stopped protecting while it is removed; but
# for the accounts of LEFT, if given.
stop_notifiers() {
	for sn_u in $(user_managers); do
		! printf '%s\n' "${1:-}" | grep -q -x -F -- "$sn_u" || continue
		if systemctl --user -M "$sn_u@" is-active --quiet "$NOTIFY_UNIT" 2> /dev/null; then
			if systemctl --user -M "$sn_u@" stop "$NOTIFY_UNIT" > /dev/null 2>&1; then
				say "stopped the notifier in $sn_u's session"
			else
				say "could not stop the notifier in $sn_u's session; it ends by itself once its program is removed"
			fi
		fi
	done
}

# Where systemctl --global enable puts the notifier's link.
NOTIFY_WANTS=$USER_UNITS/graphical-session.target.wants/$NOTIFY_UNIT

# The bus proxy's socket unit: in each account's runtime folder, %t to its
# user manager (systemd.unit(5), "Specifiers"), the account's alone, one
# proxy for every connection (Accept=no, the default), and the file removed
# once stopped (RemoveOnStop=), so that uninstall leaves none
# (systemd.socket(5)); started with each login (sockets.target).
bus_proxy_socket_text() {
	cat << EOF
# $MARK_TEXT
# Guard's filtering proxy for the session bus, for each account: this socket,
# in the account's runtime folder, starts guard-bus-proxy.service when a program
# first connects, written by packaging/linux/guard-setup.sh. guardd-linux sends a
# session's connection to the account's bus here; the account's own
# programs keep the real bus.

[Unit]
Description=Guard's filtering proxy for the session bus: its socket

[Socket]
ListenStream=%t/guard-bus
SocketMode=0600
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF
}

# The bus proxy's service unit, which its socket starts: as the account, in
# the account's own user manager, handed the socket.
bus_proxy_unit_text() {
	cat << EOF
# $MARK_TEXT
# Guard's filtering proxy for the session bus, for each account, started by
# guard-bus-proxy.socket, written by packaging/linux/guard-setup.sh. It lets a
# session's programs reach the desktop's notifications, and the Secret Service
# only from a credential's own tool, and refuses the rest, telling guardd-linux.

[Unit]
Description=Guard's filtering proxy for the session bus
Requires=$BUS_PROXY_SOCKET_UNIT
After=$BUS_PROXY_SOCKET_UNIT

[Service]
Type=simple
ExecStart=$BUS_PROXY
Restart=on-failure
RestartSec=1
# It parses what sessions send, so it is narrowed as far as a user unit may
# be, with no namespace: no new privileges, no address family
# but Unix sockets and netlink, which sock_diag needs to name a client's end,
# and the system calls a service makes.
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
EOF
}

# The Secret Service items each credential's own tool owns, as install writes
# the file: none, so every session is refused the Secret Service.
secret_items_text() {
	cat << EOF
# $MARK_TEXT
# The Secret Service items each credential's own tool owns, for Guard's bus
# proxy: one line a mapping,
#   NAME ATTRIBUTE=VALUE...
# NAME a consumer's, as $CONSUMERS names it, and an item that tool's when it
# has every attribute of one of its lines, each value equal, case and all; a
# space, % or = is written %XX. A session reaches an item only through that
# tool, bound by its file. None is mapped, so every session is refused the
# Secret Service. Edit this as root, then run: systemctl reload $UNIT
EOF
}

# How many mappings FILE holds: its lines that are neither blank nor a
# comment; 0 for no file.
secret_items_count() {
	if [ -r "$1" ]; then
		grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1"
	else
		echo 0
	fi
}

# What COUNT mappings let through, for status.
bus_items_text() {
	if [ "$1" = 0 ]; then
		echo "no item is mapped to a credential's own tool in $SECRET_ITEMS, so every session is refused the Secret Service"
	else
		echo "$1 mappings in $SECRET_ITEMS: a session reaches those items only through each one's own tool, bound by its file"
	fi
}

# Whether the mapping FILE is no longer as this installer wrote it, yes or
# no: so root has changed it, and it is kept.
secret_items_edited() {
	if [ ! -e "$1" ] && [ ! -L "$1" ]; then
		echo no
	elif [ -f "$1" ] && [ ! -L "$1" ] && secret_items_text | cmp -s - "$1"; then
		echo no
	else
		echo yes
	fi
}

# The mapping removed, unless root has changed it, when it is kept and said.
secret_items_gone() {
	if [ "$(secret_items_edited "$SECRET_ITEMS")" = yes ]; then
		say "kept $SECRET_ITEMS, which root has changed from what Guard wrote; remove it by hand once done with it"
	else
		gone "$SECRET_ITEMS"
	fi
}

# The account whose bus proxy guardd-linux hears, by its
# user ID: NAMED, the developer named now, or else RECORDED, the one an
# earlier install recorded and still here; never root's; with neither,
# none, printed empty.
bus_account_choice() {
	if agent_on "$1"; then
		echo "$1"
	elif agent_on "$2"; then
		echo "$2"
	else
		echo ""
	fi
}

# What install and status say of it.
bus_account_text() {
	if [ -n "$1" ]; then
		echo "guardd-linux hears the bus proxy of uid $1 alone; another account's sessions are refused the Secret Service, and its proxy's refusals are told in its own journal alone"
	else
		echo "guardd-linux hears no account's bus proxy, since no developer's account was named, by --developer or by sudo: every session is refused the Secret Service, and the proxies' refusals are told in their own journals alone; install again through sudo, or with --developer NAME, to name one"
	fi
}

# The proxy's socket, started now in each account whose user manager runs,
# so that none need log in again; HOW, start or restart, says whether a
# proxy running now is started again, for its new program or units, which
# ends the connections it holds. Starting a socket changes nothing for the
# account's own programs, which keep the real bus. Every other account starts
# it at its next login.
start_bus_proxies() {
	for sb_u in $(user_managers); do
		systemctl --user -M "$sb_u@" daemon-reload > /dev/null 2>&1
		if systemctl --user -M "$sb_u@" start "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1; then
			[ "$1" != restart ] || systemctl --user -M "$sb_u@" try-restart "$BUS_PROXY_UNIT" > /dev/null 2>&1
			say "the bus proxy listens in $sb_u's runtime folder"
		else
			say "could not start the bus proxy's socket for $sb_u; it starts at $sb_u's next login"
		fi
	done
}

# The bus proxy's units taken away: the proxy stopped for every account,
# its socket disabled, its units gone, each only while it is this
# installer's, its link and the folder systemctl --global enable made for it
# too, once empty. Its program and its mapping are the caller's to remove.
undo_bus_proxy() {
	ub_kept=""
	for ub_f in "$BUS_PROXY_SOCKET_FILE" "$BUS_PROXY_FILE"; do
		ub_why=$(unsafe_file "$ub_f" yes)
		[ -z "$ub_why" ] || { ub_kept="$ub_kept $ub_why;" && kept_changed=$kept_changed$ub_f$NEWLINE; }
	done
	if [ -n "$ub_kept" ]; then
		say "kept the bus proxy's units:$ub_kept"
		return 0
	fi
	if [ -e "$BUS_PROXY_SOCKET_FILE" ] || [ -e "$BUS_PROXY_FILE" ]; then
		stop_bus_proxies
		systemctl --global disable "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1
		say "disabled $BUS_PROXY_SOCKET_UNIT for every account"
	fi
	gone "$BUS_PROXY_SOCKET_FILE" yes
	gone "$BUS_PROXY_FILE" yes
	if [ -L "$BUS_PROXY_WANTS" ] && [ ! -e "$BUS_PROXY_SOCKET_FILE" ]; then
		rm -f "${BUS_PROXY_WANTS:?}"
		say "removed $BUS_PROXY_WANTS"
	fi
	ub_wants=${BUS_PROXY_WANTS%/*}
	if [ -d "$ub_wants" ] && [ ! -L "$ub_wants" ] && rmdir "${ub_wants:?}" 2> /dev/null; then
		say "removed $ub_wants, empty"
	fi
	for ub_u in $(user_managers); do
		systemctl --user -M "$ub_u@" daemon-reload > /dev/null 2>&1
	done
}

# The proxy and its socket, stopped in every account where they run, which
# removes the socket; but for the accounts of LEFT, if given.
stop_bus_proxies() {
	for sb_u in $(user_managers); do
		! printf '%s\n' "${1:-}" | grep -q -x -F -- "$sb_u" || continue
		if systemctl --user -M "$sb_u@" stop "$BUS_PROXY_SOCKET_UNIT" "$BUS_PROXY_UNIT" > /dev/null 2>&1; then
			say "stopped the bus proxy for $sb_u"
		else
			say "could not stop the bus proxy for $sb_u; it ends once its program is removed"
		fi
	done
}

# Whether ACCOUNT is the one this installer made for Guard's forwarder of
# names: its comment is this installer's.
our_dns_account() {
	[ "$(getent passwd "$1" | cut -d: -f5)" = "$DNS_COMMENT" ]
}

# The account Guard's forwarder of names, guard-dns, runs as: made once, a
# system account no one logs in as, so that only its unit's
# AmbientCapabilities, never a session, gives it the right to bind a port
# below 1024.
make_dns_account() {
	if getent passwd "$DNS_ACCOUNT" > /dev/null; then
		our_dns_account "$DNS_ACCOUNT" || die "the account $DNS_ACCOUNT is here, but this installer did not make it; --network told or on cannot start its forwarder"
		say "unchanged account $DNS_ACCOUNT"
		return
	fi
	useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "$DNS_COMMENT" "$DNS_ACCOUNT" || die "cannot make the account $DNS_ACCOUNT"
	say "made the account $DNS_ACCOUNT, which no one logs in as, for Guard's forwarder of names"
}

# guard-dns's unit: run as its own account, with the right to bind a port
# below 1024 from its unit's AmbientCapabilities alone,
# and otherwise as narrowed as the SSH agent's and the bus proxy's
# own units are. It asks guardd-linux, on DNS_SOCKET, for its ports and
# lists at its start, and again whenever guardd-linux starts again with
# another table, which ends it, for this unit to start it again.
# dns_unit_text NETWORK: told or on, whether it refuses a script a name it
# may not ask, for a guardd-linux too old to say in its table, as an upgrade
# cut short leaves; anything but told is on, the stricter.
dns_unit_text() {
	du_network=on
	[ "${1:-}" != told ] || du_network=told
	cat << EOF
# $MARK_TEXT
# Guard's forwarder of sessions' names on this developer's machine: guard-dns,
# written by packaging/linux/guard-setup.sh, run as $DNS_ACCOUNT so that no
# session's process may reach its ports as root could, nor stop it. It asks
# guardd-linux, on $DNS_SOCKET, for its ports and lists.

[Unit]
Description=Guard: its forwarder of sessions' names (R-023)
After=$UNIT
StartLimitIntervalSec=0

[Service]
Type=simple
User=$DNS_ACCOUNT
Group=$DNS_ACCOUNT
ExecStart=$BIN/guard-dns --daemon-socket $DNS_SOCKET --network $du_network
Restart=always
RestartSec=1
UMask=0077
NoNewPrivileges=yes
# What guard-dns needs, and nothing more: a port below 1024 from its unit
# alone, never a session's; Unix sockets, to ask guardd-linux; and the
# Internet families, for the ports it binds and the upstream resolver it
# relays to.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
}

# Guard's forwarder of names, guard-dns, taken away: its unit stopped and
# disabled, its unit file gone, while it is this installer's, and its
# account removed once nothing runs as it. Its program is the caller's to
# remove, as guardd-linux's own is.
undo_dns() {
	ud_why=$(unsafe_file "$DNS_UNIT_FILE" yes)
	if [ -n "$ud_why" ]; then
		kept "$DNS_UNIT_FILE" "$ud_why"
	else
		if [ -e "$DNS_UNIT_FILE" ]; then
			systemctl disable --now "$DNS_UNIT" > /dev/null 2>&1
			say "stopped and disabled $DNS_UNIT"
			systemctl daemon-reload
		fi
		gone "$DNS_UNIT_FILE" yes
		# guardd-linux's end, which it leaves when it stops.
		[ ! -S "$DNS_SOCKET" ] || rm -f "$DNS_SOCKET"
	fi
	if our_dns_account "$DNS_ACCOUNT"; then
		if pgrep -u "$DNS_ACCOUNT" > /dev/null; then
			say "kept the account $DNS_ACCOUNT: a process still runs as it"
		elif userdel "$DNS_ACCOUNT" > /dev/null 2>&1; then
			getent group "$DNS_ACCOUNT" > /dev/null && groupdel "$DNS_ACCOUNT" > /dev/null 2>&1
			say "removed the account $DNS_ACCOUNT"
		else
			say "could not remove the account $DNS_ACCOUNT"
		fi
	fi
}

# analyse_model_ok NAME: yes for a model's name as this installer takes it,
# one to 200 letters, digits and . _ : / + @ -, which the analyser's own rule
# allows (no space or control character) and which needs no escape in the
# configuration's JSON.
analyse_model_ok() {
	case $1 in
	'' | *[!A-Za-z0-9._:/+@-]*) echo no ;;
	*) if [ "${#1}" -le 200 ]; then echo yes; else echo no; fi ;;
	esac
}

# analyse_account_ok NAME: yes for the name of an account that may run the
# model server: lower-case letters, digits, _ and -, at most 32, not beginning
# with a digit or a hyphen, and not root.
analyse_account_ok() {
	case $1 in
	'' | root | *[!a-z0-9_-]* | [0-9-]*) echo no ;;
	*) if [ "${#1}" -le 32 ]; then echo yes; else echo no; fi ;;
	esac
}

# analyse_sha256_ok VALUE: yes for 64 lower-case hexadecimal digits, which
# the analyser's configuration takes for the digest of the server's file.
analyse_sha256_ok() {
	case $1 in
	*[!0-9a-f]*) echo no ;;
	*) if [ "${#1}" -eq 64 ]; then echo yes; else echo no; fi ;;
	esac
}

# analyse_states [HELD [SET]]: each detector with its state, one to a line, hold
# for those of the space-separated HELD, its own for each DETECTOR=STATE of SET,
# and shadow for every other; the one of what runs outside sessions only where
# SET names it.
analyse_states() {
	for as_d in $ANALYSE_DETECTORS; do
		case " ${1:-} " in
		*" $as_d "*)
			echo "$as_d hold"
			continue
			;;
		esac
		case " ${2:-} " in
		*" $as_d=off "*) echo "$as_d off" ;;
		*" $as_d=told "*) echo "$as_d told" ;;
		*) echo "$as_d shadow" ;;
		esac
	done
	for as_d in ${2:-}; do
		case $as_d in "$OUTSIDE_DETECTOR"=off | "$OUTSIDE_DETECTOR"=shadow) echo "$OUTSIDE_DETECTOR ${as_d#*=}" ;; esac
	done
}

# analyse_set_problem ANALYSE HELD SET: nothing where the states SET gives may
# be written, else why not.
analyse_set_problem() {
	[ -n "${3:-}" ] || return 0
	if [ "${1:-off}" != on ]; then
		echo "--analyse-detector sets a detector of the analyser, which is off; give --analyse on too"
		return
	fi
	sp_seen=" "
	case $3 in
	*[!a-z_=\ ]*)
		echo "the detectors' states hold a character no detector or state has"
		return
		;;
	esac
	for sp_one in $3; do
		sp_d=${sp_one%%=*}
		case $sp_one in
		*=*=*)
			echo "--analyse-detector is DETECTOR=off, shadow or told, not $sp_one"
			return
			;;
		"$OUTSIDE_DETECTOR"=off | "$OUTSIDE_DETECTOR"=shadow) ;;
		"$OUTSIDE_DETECTOR"=*)
			echo "$OUTSIDE_DETECTOR watches what runs outside every session, so it is off or shadow, not ${sp_one#*=}"
			return
			;;
		*=off | *=shadow | *=told) ;;
		*=hold)
			echo "--analyser-hold puts a detector in hold, not --analyse-detector $sp_one"
			return
			;;
		*)
			echo "--analyse-detector is DETECTOR=off, shadow or told, not $sp_one"
			return
			;;
		esac
		if [ "$sp_d" != "$OUTSIDE_DETECTOR" ] && [ "$(analyser_detector_ok "$sp_d")" != yes ]; then
			echo "$sp_d is not a detector Guard has; they are $(printf '%s' "$ANALYSE_DETECTORS" | sed 's/ /, /g'), and $OUTSIDE_DETECTOR, which is off or shadow"
			return
		fi
		case $sp_seen in
		*" $sp_d "*)
			echo "the detector $sp_d is given two states"
			return
			;;
		esac
		sp_seen="$sp_seen$sp_d "
		case " ${2:-} " in
		*" $sp_d "*)
			echo "the detector $sp_d is held by --analyser-hold and given a state by --analyse-detector"
			return
			;;
		esac
	done
}

# analyse_in STATE SET: the detectors SET gives STATE, separated by spaces.
analyse_in() {
	for ai_one in ${2:-}; do
		[ "${ai_one#*=}" != "$1" ] || printf '%s ' "${ai_one%%=*}"
	done | sed 's/ $//'
}

# analyse_set_words SET: what the told and the off detectors of SET do, as a
# sentence's end, or nothing where SET has neither.
analyse_set_words() {
	sw_told=$(analyse_in told "${1:-}")
	sw_off=$(analyse_in off "${1:-}")
	[ -z "$sw_told" ] || printf '; told: %s, so what one of those finds is also sent to guardd-linux, which tells the session'"'"'s account under R-040 and stops nothing' "$(analyser_names "$sw_told")"
	[ -z "$sw_off" ] || printf '; off: %s, which write nothing' "$(analyser_names "$sw_off")"
}

# analyse_recorded: the analyser, its model, its pause and its detectors' states as
# setup.conf records them, each held to what install takes, since they are
# written into the configuration and the daemon's unit.
analyse_recorded() {
	# An install from before the analyser: off, and no model.
	analyse=$(conf_value analyse)
	case $analyse in on | off) ;; '') analyse=off ;; *) die "$CONF records $analyse for the analyser, neither on nor off" ;; esac
	analyse_model=$(conf_value analyse_model)
	analyse_server_user=$(conf_value analyse_server_user)
	analyse_server_sha256=$(conf_value analyse_server_sha256)
	analyse_server_file=""
	if [ "$analyse" = off ]; then
		[ -z "$analyse_model$analyse_server_user$analyse_server_sha256" ] || die "$CONF records a model for the analyser with the analyser off"
	elif [ -n "$analyse_model" ]; then
		[ "$(analyse_model_ok "$analyse_model")" = yes ] || die "$CONF records $analyse_model for the analyser's model, not a model's name"
		[ "$(analyse_account_ok "$analyse_server_user")" = yes ] || die "$CONF records $analyse_server_user for the model server's account, not an account's name"
		[ "$(analyse_sha256_ok "$analyse_server_sha256")" = yes ] || die "$CONF records $analyse_server_sha256 for the digest of the model server's file, not 64 hexadecimal digits"
	else
		[ -z "$analyse_server_user$analyse_server_sha256" ] || die "$CONF records a model server for the analyser with no model"
	fi
	# An install from before the analyser's pause: off, no detector held, 3 a
	# day.
	analyser_action=$(conf_value analyser_action)
	case $analyser_action in off | told | paused) ;; '') analyser_action=off ;; *) die "$CONF records $analyser_action for the analyser's action, neither off, told nor paused" ;; esac
	analyser_hold=$(conf_value analyser_hold)
	analyser_per_day=$(conf_value analyser_per_day)
	[ -n "$analyser_per_day" ] || analyser_per_day=3
	ar_why=$(analyser_problem "$analyser_action" "$analyser_hold" "$analyser_per_day")
	[ -z "$ar_why" ] || die "$CONF records a pause of the analyser's that guardd-linux would refuse: $ar_why"
	# An install from before a detector's state could be set: none set.
	analyse_detectors=$(conf_value analyse_detectors)
	[ "$analyse" = off ] || analyse_detectors=$(outside_kept "$analyse_detectors")
	ar_why=$(analyse_set_problem "$analyse" "$analyser_hold" "$analyse_detectors")
	[ -z "$ar_why" ] || die "$CONF records states for the analyser's detectors that install would refuse: $ar_why"
}

# outside_kept STATES [GIVEN]: STATES, with the detector of what runs outside
# sessions off where it is off here, by the record or by hand in the analyser's
# configuration, which install writes anew and which a recorded shadow does not
# overrule: only GIVEN, the states given on this run, naming it puts it on.
outside_kept() {
	ok_states=${1:-}
	case " ${2:-} " in
	*" $OUTSIDE_DETECTOR="*) ;;
	*)
		case " $ok_states $(conf_value analyse_detectors 2> /dev/null) " in
		*" $OUTSIDE_DETECTOR=off "*) ok_off=yes ;;
		*) ok_off=no ;;
		esac
		if [ "$ok_off" = yes ] || cat -- "$ANALYSE_CONF" 2> /dev/null | tr -s '[:space:]' ' ' | grep -Eq "\"$OUTSIDE_DETECTOR\" ?: ?\"off\""; then
			ok_states=$(analyse_merged "$ok_states" "$OUTSIDE_DETECTOR=off" "")
		fi
		;;
	esac
	echo "$ok_states"
}

# analyse_merged STATES GIVEN HELD: the detectors' states STATES with those GIVEN
# in place of each named in it, and none for a detector HELD, which is a state.
analyse_merged() {
	am_out=""
	for am_one in $1; do
		case " $2 " in *" ${am_one%%=*}="*) continue ;; esac
		case " $3 " in *" ${am_one%%=*} "*) continue ;; esac
		am_out="${am_out:+$am_out }$am_one"
	done
	echo "$am_out${2:+${am_out:+ }$2}"
}

# analyse_reads_files STATES HELD: yes where a detector told or held reads the
# files a session opens, as each but the burst of discovery does.
analyse_reads_files() {
	for af_one in $1; do
		case $af_one in discovery_burst=*) ;; *=told) echo yes; return ;; esac
	done
	for af_one in $2; do
		[ "$af_one" = discovery_burst ] || { echo yes; return; }
	done
	echo no
}

# analyse_config_text MODEL USER SHA256 [HELD [SET]]: the analyser's configuration,
# as crates/analyse/src/config.rs reads it: version 1; backend off with no
# model, else ollama, its url on loopback, its server by the account and the
# SHA-256 of the file it runs, and the model; the decision log and the
# findings log by their Linux paths, which its defaults do not name; and every
# detector in shadow, but those of the space-separated HELD, in hold, the
# state in which the analyser asks for a pause, and those SET gives another
# state; and, where at least one detector is written hold or told, "push":
# true, without which the analyser sends guardd-linux nothing, and no push key
# where none is.
analyse_config_text() {
	printf '{\n  "version": 1,\n'
	if [ -n "$1" ]; then
		printf '  "backend": "ollama",\n  "url": "%s",\n  "server": {"user": "%s", "sha256": "%s"},\n  "model": "%s",\n' "$ANALYSE_URL" "$2" "$3" "$1"
	else
		printf '  "backend": "off",\n'
	fi
	printf '  "decisions": "%s",\n  "findings": "%s",\n' "$DECISION_LOG" "$FINDINGS_LOG"
	ac_states=$(analyse_states "${4:-}" "${5:-}")
	case $ac_states in
	*" hold"* | *" told"*) printf '  "push": true,\n' ;;
	esac
	printf '  "detectors": {\n'
	printf '%s\n' "$ac_states" | awk '{ d[NR] = $1; s[NR] = $2 } END { for (i = 1; i <= NR; i++) printf "    \"%s\": \"%s\"%s\n", d[i], s[i], (i < NR ? "," : "") }'
	printf '  }\n}\n'
}

# analyse_digest FILE: sets analyse_server_sha256 to the SHA-256 of the model
# server's program, which the analyser's configuration pins, once the file is
# a regular file of root's with one name and every folder above it is root's
# alone; otherwise dies saying why, before anything changes.
analyse_digest() {
	an_file=$(readlink -e -- "$1") || die "--analyse-server-file $1 is not a file here"
	[ -f "$an_file" ] && [ -r "$an_file" ] || die "--analyse-server-file $1 is not a regular file that can be read"
	an_why=$(unsafe_folder "$(dirname -- "$an_file")")
	[ -n "$an_why" ] || an_why=$(unsafe_file "$an_file")
	[ -z "$an_why" ] || die "--analyse-server-file $1 is not root's alone down its path, which a digest recorded now would need: $an_why"
	analyse_server_sha256=$(sha256sum < "$an_file" | cut -d' ' -f1)
	[ "$(analyse_sha256_ok "$analyse_server_sha256")" = yes ] || die "no digest could be made of $an_file"
}

# check_analyse: with --analyse on and a model, its server's account must be
# here, be neither root's nor the developer's, and the digest of its file is
# taken; before anything changes. This installer makes no account for it.
check_analyse() {
	[ "${analyse:-off}" = on ] && [ -n "${analyse_model:-}" ] || return 0
	ca_line=$(getent passwd "$analyse_server_user") || die "the model server's account, $analyse_server_user, is not here: this installer makes none; name the account the server runs as with --analyse-server-user, or give no --analyse-model"
	[ "$(printf '%s\n' "$ca_line" | cut -d: -f3)" != 0 ] || die "the model server's account, $analyse_server_user, is root's: the server must run as an account no session runs as"
	for ca_d in "${developer:-}" "${SUDO_USER:-}"; do
		[ -z "$ca_d" ] || [ "$ca_d" != "$analyse_server_user" ] || die "the model server's account, $analyse_server_user, is the developer's: a session runs as the developer, so a copy of the server run in one could pass for it"
	done
	# A model kept from the record has its digest there, and names no file.
	[ -z "$analyse_server_file" ] || analyse_digest "$analyse_server_file"
}

# The analyser's own folder, made root's alone, mode 700, where there is none,
# and narrowed to 700 where there is one that is wider: the one place its unit
# lets it write.
analyse_findings_dir() {
	[ ! -L "$ANALYSE_DIR" ] || die "$ANALYSE_DIR is a symbolic link"
	if [ -d "$ANALYSE_DIR" ]; then
		if [ "$(stat -c %a -- "$ANALYSE_DIR")" = 700 ]; then
			say "unchanged $ANALYSE_DIR"
		else
			chmod 0700 "$ANALYSE_DIR" || die "cannot narrow $ANALYSE_DIR"
			say "narrowed $ANALYSE_DIR to root's alone, mode 700"
		fi
	else
		(umask 077 && mkdir -- "$ANALYSE_DIR") || die "cannot make $ANALYSE_DIR"
		say "made $ANALYSE_DIR, root's alone, mode 700, the one folder the analyser may write in"
	fi
}

# The analyser's findings file, made root's alone, mode 600, where there is
# none, and narrowed to 600 where there is one that is wider. The analyser
# makes and rotates it itself, mode 600, keeping two earlier files; made here
# first, status and uninstall can name it before it has written anything.
analyse_findings_file() {
	analyse_findings_dir
	[ ! -L "$FINDINGS_LOG" ] || die "$FINDINGS_LOG is a symbolic link"
	if [ -e "$FINDINGS_LOG" ]; then
		if [ "$(stat -c %a -- "$FINDINGS_LOG")" = 600 ]; then
			say "unchanged $FINDINGS_LOG"
		else
			chmod 0600 "$FINDINGS_LOG" || die "cannot narrow $FINDINGS_LOG"
			say "narrowed $FINDINGS_LOG to root's alone, mode 600"
		fi
	else
		(umask 077 && : > "$FINDINGS_LOG") || die "cannot make $FINDINGS_LOG"
		say "made $FINDINGS_LOG, root's alone, mode 600, for the analyser's findings"
	fi
}

# analyse_settled: whether the analyser's service stays running for two
# seconds, as one whose configuration the analyser refuses does not: it ends
# at once, and is started again only after RestartSec.
analyse_settled() {
	as_i=0
	while [ "$as_i" -lt 20 ]; do
		systemctl is-active --quiet "$ANALYSE_UNIT" || return 1
		sleep 0.1
		as_i=$((as_i + 1))
	done
}

# analyse_on_text MODEL USER SHA256 LEVEL [HELD [SET]]: what install says of the
# analyser once it is on: what it is, what it reads and writes, what it asks,
# which detectors are in hold, and, at the decision log's default level, how
# little it then sees.
analyse_on_text() {
	printf '%s' "the analyser: guard-analyse watch runs as root in its own service $ANALYSE_UNIT, narrowed as its unit says, reading $DECISION_LOG and writing findings to $FINDINGS_LOG, root's alone, with every detector in shadow"
	ot_set=$(analyse_set_words "${6:-}")
	[ -z "$ot_set" ] || [ -n "${5:-}" ] || printf '%s' " but as set here"
	if [ -n "${5:-}" ]; then
		printf '%s' " but $(analyser_names "$5"), in hold, so what one of those finds is written there with a request that the session be paused, which only guardd-linux decides, and what the others find is offered to no one; it blocks nothing itself, and guardd-linux never waits for it; $ANALYSE_CONF turns push on, so it sends each of those requests to guardd-linux"
	elif [ -n "$ot_set" ]; then
		printf '%s' ", so what one in shadow finds is written there and offered to no one; it blocks nothing, and guardd-linux never waits for it"
	else
		printf '%s' ", so what it finds is written there and offered to no one; it tells and blocks nothing, and guardd-linux never waits for it"
	fi
	printf '%s' "$ot_set"
	if [ -n "$1" ]; then
		printf '; it asks the model %s of the server at %s, only while that end is held by %s running a file with the SHA-256 %s' "$1" "$ANALYSE_URL" "$2" "$3"
	else
		printf '; with no model named it asks none, and runs the deterministic detectors alone'
	fi
	case ${4:-decisions} in
	decisions) printf '; at the decision log'"'"'s level decisions it sees little beyond the blocks, so give --log-level all for every detector to see what it reads' ;;
	sessions) printf '; at the decision log'"'"'s level sessions it sees each program a session runs and no open, create or move of a file, which ten of its twelve detectors read, so give --log-level all for them to see it' ;;
	esac
	printf '\n'
}

# analyse_pushes JSON: yes where the analyser's configuration, as the text
# JSON, sets push to true, else no.
analyse_pushes() {
	if printf '%s\n' "${1:-}" | grep -q -E '"push"[[:space:]]*:[[:space:]]*true([^[:alnum:]_]|$)'; then
		echo yes
	else
		echo no
	fi
}

# analyse_status RECORDED MODEL USER SHA256 THERE ACTIVE BYTES LEVEL [HELD
# [JSON [READ [SET]]]]: what status says of the analyser, from what setup.conf
# records (the first four, the level and the detectors in hold), whether its
# unit file is here and this installer's (THERE, yes or no), systemd's word for
# its state, the findings file's size in bytes, empty where there is none, and
# whether it sends alerts to guardd-linux, as the text JSON of its
# configuration says, which is not shown where READ is no, the file being
# root's alone and not readable by whoever ran status.
analyse_status() {
	case ${1:-off} in
	on)
		as_states="every detector in shadow, so what it finds is written there and offered to no one, and it blocks nothing"
		as_push=$(analyse_pushes "${10:-}")
		as_set=$(analyse_set_words "${12:-}")
		as_told=$(analyse_in told "${12:-}")
		[ -z "$as_set" ] || as_states="every detector in shadow but as set here, so what one in shadow finds is written there and offered to no one, and it blocks nothing"
		if [ -n "${9:-}" ]; then
			as_sends="it does not send alerts to guardd-linux"
			[ "$as_push" != yes ] || as_sends="it sends its hold alerts to guardd-linux"
			[ "${11:-yes}" = yes ] || as_sends="whether it sends alerts to guardd-linux is not shown, since $ANALYSE_CONF is root's alone: run status as root"
			as_states="every detector in shadow but $(analyser_names "$9"), in hold, so what one of those finds is written there with a request that the session be paused, which only guardd-linux decides, and what the others find is offered to no one; it blocks nothing itself, and $as_sends"
		fi
		echo "analyser: on, $ANALYSE_UNIT ${6:-not known to systemd}; guard-analyse watch reads $DECISION_LOG and writes findings to $FINDINGS_LOG${7:+, $7 bytes}, root's alone; $as_states$as_set"
		if [ -n "${2:-}" ]; then
			echo "analyser: asks the model $2 of the server at $ANALYSE_URL, only while that end is held by ${3:-no account} running a file with the SHA-256 ${4:-none}, as setup.conf records them"
		else
			echo "analyser: asks no model, so it runs the deterministic detectors alone"
		fi
		case ${8:-decisions} in
		decisions) echo "analyser: the decision log's level is decisions, so it sees little beyond the blocks; install with --log-level all for every detector to see what it reads" ;;
		sessions) echo "analyser: the decision log's level is sessions, so it sees each program a session runs and no open, create or move of a file, which ten of its twelve detectors read; install with --log-level all for them to see it" ;;
		esac
		[ "${5:-no}" = yes ] || echo "analyser: setup.conf records it on, but $ANALYSE_UNIT_FILE is not here, so an install or upgrade was cut short; run it again"
		[ -z "${9:-}" ] || [ "$as_push" = yes ] || [ "${11:-yes}" != yes ] || echo "analyser: setup.conf records $(analyser_names "$9") in hold, but $ANALYSE_CONF does not set push to true, so an install or upgrade was cut short; run it again"
		[ -z "$as_told" ] || [ "$as_push" = yes ] || [ "${11:-yes}" != yes ] || echo "analyser: setup.conf records $(analyser_names "$as_told") as told, but $ANALYSE_CONF does not set push to true, so an install or upgrade was cut short; run it again"
		case ${6:-} in
		active) ;;
		*) echo "analyser: $ANALYSE_UNIT is not running; journalctl -u $ANALYSE_UNIT says why, and a configuration it refuses ends it at once" ;;
		esac
		;;
	*)
		echo "analyser: off; install with --analyse on to run guard-analyse watch as root, reading the decision log and writing findings to $FINDINGS_LOG, telling and blocking nothing"
		[ -z "${7:-}" ] || echo "analyser: findings kept from when it was on: $FINDINGS_LOG, $7 bytes, root's alone, removed at uninstall"
		[ "${5:-no}" = no ] || echo "analyser: setup.conf records it off, but $ANALYSE_UNIT_FILE is here, so an install or upgrade was cut short; run it again"
		;;
	esac
}

# The analyser, put in place whenever --analyse is on: its program,
# its configuration, written from the choices recorded, its unit as the
# programs folder holds it (kept as installed where it holds none, as
# ssh-agent enable and disable give the installed copy), and its findings
# file, root's alone. Sets ia_analyse, on or off, and analyse_how, restart where
# a file it runs on has changed. Given up when it is off, its findings kept
# for uninstall, which removes no account, since none was made for it.
install_analyse() {
	ia_analyse=${analyse:-$(conf_value analyse 2> /dev/null)}
	analyse_how=start
	case $ia_analyse in
	on)
		put "$programs/guard-analyse" "$BIN/guard-analyse" 755
		[ "$put_changed" = no ] || analyse_how=restart
		ia_a_model=${analyse_model-$(conf_value analyse_model 2> /dev/null)}
		ia_a_user=${analyse_server_user-$(conf_value analyse_server_user 2> /dev/null)}
		ia_a_sha=${analyse_server_sha256-$(conf_value analyse_server_sha256 2> /dev/null)}
		ia_a_hold=${analyser_hold-$(conf_value analyser_hold 2> /dev/null)}
		ia_a_set=${analyse_detectors-$(conf_value analyse_detectors 2> /dev/null)}
		analyse_config_text "$ia_a_model" "$ia_a_user" "$ia_a_sha" "$ia_a_hold" "$ia_a_set" > "$work/analyse-conf"
		put "$work/analyse-conf" "$ANALYSE_CONF" 600
		[ "$put_changed" = no ] || analyse_how=restart
		if [ -f "$programs/guard-analyse.service" ]; then
			put "$programs/guard-analyse.service" "$ANALYSE_UNIT_FILE" 644
			[ "$put_changed" = no ] || analyse_how=restart
		fi
		analyse_findings_file
		;;
	*)
		if [ -e "$ANALYSE_UNIT_FILE" ] || [ -e "$ANALYSE_CONF" ] || [ -e "$BIN/guard-analyse" ]; then
			say "the analyser is off, so guard-analyse, its service and its configuration are removed, and its findings kept"
			undo_analyse
			gone "$BIN/guard-analyse"
		fi
		;;
	esac
}

# The analyser's service enabled and started, once guardd-linux runs. It is
# never critical to a session, so nothing here stops the install: what does
# not start is said.
start_analyse() {
	[ "${ia_analyse:-off}" = on ] || return 0
	if ! systemctl is-enabled --quiet "$ANALYSE_UNIT" 2> /dev/null; then
		if systemctl enable "$ANALYSE_UNIT" > /dev/null 2>&1; then
			say "enabled $ANALYSE_UNIT, so it starts at boot"
		else
			say "NOTE: cannot enable $ANALYSE_UNIT, so it does not start at boot"
		fi
	fi
	if [ "$analyse_how" = restart ] || ! systemctl is-active --quiet "$ANALYSE_UNIT"; then
		systemctl restart "$ANALYSE_UNIT" || say "NOTE: cannot start $ANALYSE_UNIT"
	fi
	if analyse_settled; then
		say "$(analyse_on_text "${analyse_model-$(conf_value analyse_model 2> /dev/null)}" "${analyse_server_user-$(conf_value analyse_server_user 2> /dev/null)}" "${analyse_server_sha256-$(conf_value analyse_server_sha256 2> /dev/null)}" "${log_level:-$(conf_value log_level 2> /dev/null)}" "${analyser_hold-$(conf_value analyser_hold 2> /dev/null)}" "${analyse_detectors-$(conf_value analyse_detectors 2> /dev/null)}")"
	else
		say "NOTE: $ANALYSE_UNIT did not stay running, which guard-analyse does when it refuses its configuration: journalctl -u $ANALYSE_UNIT says why, and status says what is installed"
	fi
}

# The analyser's service taken away: stopped and disabled, its unit file
# gone, while it is this installer's, and its configuration removed. Its
# program is the caller's to remove, as guardd-linux's is, and its findings
# are analyse_findings_gone's. This installer makes no account for it, so
# none is removed.
undo_analyse() {
	ua_had=no
	ua_why=$(unsafe_file "$ANALYSE_UNIT_FILE" yes)
	if [ -n "$ua_why" ]; then
		kept "$ANALYSE_UNIT_FILE" "$ua_why"
	else
		if [ -e "$ANALYSE_UNIT_FILE" ]; then
			ua_had=yes
			systemctl disable --now "$ANALYSE_UNIT" > /dev/null 2>&1
			say "stopped and disabled $ANALYSE_UNIT"
		fi
		gone "$ANALYSE_UNIT_FILE" yes
		[ "$ua_had" = no ] || systemctl daemon-reload
	fi
	gone "$ANALYSE_CONF"
}

# The analyser's findings file and its rotated files removed, once it has
# stopped, as the decision log's are: each by name, no link followed, and then
# its folder, if nothing else is in it.
analyse_findings_gone() {
	[ -d "$DECISION_DIR" ] && [ ! -L "$DECISION_DIR" ] || return 0
	[ -d "$ANALYSE_DIR" ] && [ ! -L "$ANALYSE_DIR" ] || return 0
	for fg_s in "" .1 .2 .3 .4 .5; do
		fg_f=$FINDINGS_LOG$fg_s
		[ -e "$fg_f" ] || [ -L "$fg_f" ] || continue
		rm -f -- "${fg_f:?}"
		say "removed $fg_f"
	done
	if rmdir -- "$ANALYSE_DIR" 2> /dev/null; then
		say "removed $ANALYSE_DIR"
	fi
}

# A value in setup.conf; nothing if it has none.
conf_value() { sed -n "s/^$1=//p" "$CONF" 2> /dev/null | head -n 1; }
# A value the git helper kept in HELPER_RESTORE.
helper_kept() { sed -n "s/^$1=//p" "$HELPER_RESTORE" 2> /dev/null | head -n 1; }
# Keep KEY=VALUE in HELPER_RESTORE, in place of any it held; nothing if it
# holds it already.
helper_set() {
	grep -q -x -F -- "$1=$2" "$HELPER_RESTORE" 2> /dev/null && return 0
	make_work
	{
		grep -v "^$1=" "$HELPER_RESTORE" 2> /dev/null
		echo "$1=$2"
	} > "$work/helper-restore"
	put "$work/helper-restore" "$HELPER_RESTORE" 600 > /dev/null
}

# Nothing if the helper's group is here and no account holds it: no
# member, the own group of no account, and not root's; otherwise why not.
# This is a check of tidiness, not of the boundary: holding the group gives
# no way into the helper, since the kernel lets a process attach only if
# one group of its equals all three of the helper's (ptrace(2)), and a
# set-group-ID file a member made would not be the helper recorded. It is
# made here, at install and in status, and not by guardd-linux, so a member
# added later, or a directory service's group of the same number, is seen
# only by the next run of either. The same holds of ssh's group, named by
# GROUP; the helper's unless given.
group_unheld() {
	gu_group=${1:-$HELPER_GROUP}
	gu_line=$(getent group "$gu_group") || {
		echo "there is no group $gu_group"
		return
	}
	gu_gid=$(printf '%s\n' "$gu_line" | cut -d: -f3)
	gu_members=$(printf '%s\n' "$gu_line" | cut -d: -f4)
	if [ "$gu_gid" = 0 ]; then
		echo "the group $gu_group is root's"
	elif [ -n "$gu_members" ]; then
		echo "the group $gu_group has members: $gu_members"
	else
		gu_own=$(getent passwd | awk -F: -v g="$gu_gid" '$4 == g { print $1 }' | tr '\n' ' ')
		[ -z "$gu_own" ] || echo "the group $gu_group is the own group of: $gu_own"
	fi
}

# Whether the helper may be recorded: root's alone down its path, one name,
# set-group-ID to its group, which no account holds, mode 2755, and its
# SHA-256 the one this installer put there. Sets helper_line, the consumer,
# or nothing, and helper_note, what was found.
check_helper() {
	helper_line=""
	helper_note=""
	ch_why=$(unsafe_folder "$BIN")
	[ -n "$ch_why" ] || ch_why=$(unsafe_file "$GIT_HELPER")
	if [ -n "$ch_why" ]; then
		helper_note="$GIT_HELPER is not root's alone down its path: $ch_why"
		return
	fi
	if [ ! -f "$GIT_HELPER" ]; then
		helper_note="$GIT_HELPER is not here"
		return
	fi
	ch_mode=$(stat -c '%a %G' -- "$GIT_HELPER")
	if [ "$ch_mode" != "2755 $HELPER_GROUP" ]; then
		helper_note="$GIT_HELPER is mode and group $ch_mode, not 2755 $HELPER_GROUP"
		return
	fi
	ch_why=$(group_unheld)
	if [ -n "$ch_why" ]; then
		helper_note=$ch_why
		return
	fi
	ch_sha=$(sha256sum < "$GIT_HELPER" | cut -d' ' -f1)
	ch_want=$(helper_kept sha256)
	if [ "$ch_sha" != "$ch_want" ]; then
		helper_note="$GIT_HELPER's SHA-256 is $ch_sha, not the one this installer put there (${ch_want:-none})"
		return
	fi
	helper_line="git:file:$GIT_HELPER:sha256:$ch_sha"
	helper_note="$GIT_HELPER, Guard's own, set-group-ID to $HELPER_GROUP, which no account holds; SHA-256 $ch_sha"
}

# Why the helper cannot bind now, a reason a line; nothing if it can.
helper_blocked() {
	hb_suid=$(proc_value "$SUID")
	[ "$hb_suid" = 0 ] || echo "fs.suid_dumpable is ${hb_suid:-unreadable}, not 0, so a core dump of the helper could be taken"
	grep -q "^git:file:$GIT_HELPER:sha256:" "$CONSUMERS" 2> /dev/null || echo "$GIT_HELPER is not recorded as a consumer"
	hb_why=$(group_unheld)
	[ -z "$hb_why" ] || echo "$hb_why"
	if findmnt -n -o OPTIONS -T "$BIN" 2> /dev/null | tr ',' '\n' | grep -q -x nosuid; then
		echo "$BIN is on a nosuid mount, where the set-group-ID bit is ignored"
	fi
}

# Each sysctl file applied after Guard's for the helper, by name, that sets
# fs.suid_dumpable: at boot the last one wins.
later_dump_files() {
	for ld_d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do
		for ld_f in "$ld_d"/*.conf; do
			[ -f "$ld_f" ] || continue
			ld_n=${ld_f##*/}
			[ "$ld_n" != "${DUMPS_SYSCTL##*/}" ] || continue
			[ "$(printf '%s\n%s\n' "$ld_n" "${DUMPS_SYSCTL##*/}" | LC_ALL=C sort | tail -n 1)" = "$ld_n" ] || continue
			grep -Eq '^[[:space:]]*-?fs[./]suid_dumpable[[:space:]]*=' "$ld_f" && echo "$ld_f"
		done
	done
}

# Run a program as the account NAME, its home HOME, in /, with no
# environment but HOME and PATH, so that nothing of root's or of sudo's
# caller chooses what it reads; and for git, no configuration but the file
# a call names: no system or global file, and no repository found from the
# folder install was run in. Each is ended after 20
# seconds, so that a FIFO put at a file's name holds the installer no longer.
as_developer() {
	ad_name=$1
	ad_home=$2
	shift 2
	(cd / && runuser -u "$ad_name" -- env -i HOME="$ad_home" PATH=/usr/bin:/bin LC_ALL=C \
		GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CEILING_DIRECTORIES=/ timeout 20 "$@")
}

# TEXT as it may be shown on root's terminal: each tab and line break a
# space, and every other byte that is not printable ASCII a ?, so that no
# text a session wrote into a configuration reaches it as it is.
printable() { printf '%s' "$1" | tr '\t\n' '  ' | LC_ALL=C tr -c ' -~' '?'; }

# The developer, whose git configuration names the helper: the account
# --developer names, or else the one that ran sudo, by SUDO_USER. Sets
# dev_name and dev_home, both empty if neither names an account other than
# root with a home folder it owns.
find_developer() {
	dev_name=${developer:-}
	[ -n "$dev_name" ] || dev_name=${SUDO_USER:-}
	dev_home=""
	if [ -z "$dev_name" ] || [ "$dev_name" = root ]; then
		dev_name=""
		return
	fi
	fd_line=$(getent passwd "$dev_name") || die "the developer's account, $dev_name, is not here"
	dev_home=$(printf '%s\n' "$fd_line" | cut -d: -f6)
	fd_uid=$(printf '%s\n' "$fd_line" | cut -d: -f3)
	case $dev_home in /?*) ;; *) die "the developer's account, $dev_name, has no home folder named by an absolute path" ;; esac
	if [ ! -d "$dev_home" ] || [ -L "$dev_home" ] || [ "$(stat -c %u -- "$dev_home")" != "$fd_uid" ]; then
		say "git configuration: $dev_home is not a folder $dev_name owns, so no configuration of $dev_name's is changed"
		dev_name=""
		dev_home=""
	fi
}

# helper_keys NAME HOME FILE VALUE: the keys whose value is exactly VALUE
# among credential.helper and each credential.URL.helper in the git
# configuration file FILE, read as the account NAME, a key a line; one
# holding a space, a tab, a control character or a byte beyond ASCII is left
# out, and so left as it is.
helper_keys() {
	as_developer "$1" "$2" git config --file "$3" --null --get-regexp '^credential\..*helper$' 2> /dev/null |
		tr '\000' '\001' |
		LC_ALL=C awk -v want="$4" 'BEGIN { RS = "\001" } { n = index($0, "\n"); if (n && substr($0, n + 1) == want) { k = substr($0, 1, n - 1); if (k !~ /[^!-~]/) print k } }'
}

# Replace each credential.helper=store, and each credential.URL.helper=store,
# in the developer's own git configuration, ~/.gitconfig and
# ~/.config/git/config, with the helper's full path, so that git runs the
# helper and not its own store beside it. Each file is read and changed as
# the developer, and only a regular file the developer owns, not a link; a
# copy of it as it was is kept, root's alone, in GITCONF_SAVED, and what
# changed in HELPER_RESTORE, for uninstall to put back. Done once: an
# install over one that changed a file leaves it as it is.
change_gitconfig() {
	if [ -n "$(helper_kept gitconfig_1_file)" ]; then
		say "git configuration: $(helper_kept gitconfig_1_file) was changed by an earlier install, and is left as it is; uninstall puts it back"
		return
	fi
	find_developer
	if [ -z "$dev_name" ]; then
		say "git configuration: no developer's account is known, by --developer or by sudo's SUDO_USER, so none is changed; to have git use the helper, run as yourself: git config --global credential.helper $GIT_HELPER"
		return
	fi
	if ! command -v git > /dev/null; then
		say "git configuration: git is not installed, so none of $dev_name's is changed"
		return
	fi
	cg_uid=$(id -u "$dev_name")
	cg_n=0
	cg_any=no
	for cg_f in "$dev_home/.gitconfig" "$dev_home/.config/git/config"; do
		[ -e "$cg_f" ] || [ -L "$cg_f" ] || continue
		if [ -L "$cg_f" ] || [ ! -f "$cg_f" ] || [ "$(stat -c %u -- "$cg_f")" != "$cg_uid" ]; then
			say "git configuration: $cg_f is a link, not a regular file, or not $dev_name's, so it is not changed"
			continue
		fi
		cg_keys=$(helper_keys "$dev_name" "$dev_home" "$cg_f" store | tr '\n' ' ')
		cg_keys=${cg_keys% }
		if [ -z "$cg_keys" ]; then
			say "git configuration: $cg_f names no credential.helper=store, so it is not changed"
			continue
		fi
		cg_n=$((cg_n + 1))
		if [ ! -d "$GITCONF_SAVED" ]; then
			install -d -m 0700 -o root -g root "$GITCONF_SAVED" || die "cannot make $GITCONF_SAVED"
		fi
		as_developer "$dev_name" "$dev_home" cat -- "$cg_f" > "$GITCONF_SAVED/$cg_n" || die "cannot read $cg_f as $dev_name"
		chmod 0600 "$GITCONF_SAVED/$cg_n"
		helper_set "gitconfig_${cg_n}_file" "$cg_f"
		helper_set "gitconfig_${cg_n}_user" "$dev_name"
		helper_set "gitconfig_${cg_n}_mode" "$(stat -c %a -- "$cg_f")"
		helper_set "gitconfig_${cg_n}_keys" "$cg_keys"
		# A key may hold a URL's * or ?, so no file name is expanded.
		set -f
		for cg_k in $cg_keys; do
			as_developer "$dev_name" "$dev_home" git config --file "$cg_f" --replace-all --fixed-value "$cg_k" "$GIT_HELPER" store ||
				die "cannot change $cg_k in $cg_f as $dev_name; uninstall puts back what changed"
		done
		set +f
		helper_set "gitconfig_${cg_n}_after" "$(as_developer "$dev_name" "$dev_home" cat -- "$cg_f" | sha256sum | cut -d' ' -f1)"
		say "git configuration: in $cg_f, $dev_name's own, replaced credential.helper=store with $GIT_HELPER, for $(printable "$cg_keys"); a copy of it as it was, holding whatever it held, is kept root's alone in $GITCONF_SAVED/$cg_n until uninstall puts it back"
		cg_any=yes
	done
	[ "$cg_any" = yes ] || say "git configuration: $dev_name's names no credential.helper=store, so git binds through the helper only once it names it: run as yourself, git config --global credential.helper $GIT_HELPER"
	# What is left of git's own store in the files Guard reads, and whether
	# either includes another, which Guard does not read, since a session
	# could have written the include.
	for cg_f in "$dev_home/.gitconfig" "$dev_home/.config/git/config"; do
		[ -f "$cg_f" ] && [ ! -L "$cg_f" ] || continue
		cg_left=$(as_developer "$dev_name" "$dev_home" git config --file "$cg_f" --get-regexp '^credential\..*helper$' 2> /dev/null | awk '$NF == "store"')
		[ -z "$cg_left" ] || say "warning: $cg_f still names git's own store, for a key Guard does not change: $(printable "$cg_left")"
		if as_developer "$dev_name" "$dev_home" git config --file "$cg_f" --get-regexp '^include(if\..*)?\.path$' > /dev/null 2>&1; then
			say "warning: $cg_f includes other files, which Guard does not read, since a session could have written the include: where one names credential.helper=store, git uses its own store there"
		fi
	done
	cg_left=$(cd / && env -i PATH=/usr/bin:/bin LC_ALL=C GIT_CONFIG_GLOBAL=/dev/null GIT_CEILING_DIRECTORIES=/ timeout 20 \
		git config --file /etc/gitconfig --get-regexp '^credential\..*helper$' 2> /dev/null | awk '$NF == "store"')
	[ -z "$cg_left" ] || say "warning: the system's git configuration, /etc/gitconfig, names git's own store too, which Guard does not change: $(printable "$cg_left")"
}

# A lock an earlier build of the helper left at the store's name, which
# held the whole store where the account's processes could read it,
# removed as the developer: the account an earlier
# install changed the configuration of, or the one found now. Only a
# regular file of the account's, never a link.
remove_old_lock() {
	rl_user=$(helper_kept gitconfig_1_user)
	[ -n "$rl_user" ] || rl_user=${dev_name:-}
	[ -n "$rl_user" ] || return 0
	rl_home=$(getent passwd "$rl_user" | cut -d: -f6)
	case $rl_home in /?*) ;; *) return 0 ;; esac
	rl_lock=$rl_home/.git-credentials.lock
	[ -e "$rl_lock" ] || [ -L "$rl_lock" ] || return 0
	if [ -L "$rl_lock" ] || [ ! -f "$rl_lock" ] || [ "$(stat -c %u -- "$rl_lock")" != "$(id -u "$rl_user")" ]; then
		say "warning: $rl_lock is a link, not a regular file, or not $rl_user's, so it is left; if it holds credentials, remove it"
		return 0
	fi
	if as_developer "$rl_user" "$rl_home" rm -f -- "$rl_lock"; then
		say "removed $rl_lock, which an earlier build of the helper may have left holding the whole store, where $rl_user's processes could read it"
	else
		say "warning: could not remove $rl_lock, which may hold the whole store; remove it"
	fi
}

# Each file Guard changed that names the helper still, a space before each:
# while there is one, the helper stays.
helper_named=""
# What the developer is to run, a line each, said on the last screen again.
git_todo=""
# tell_git NAME FILE EDIT WHY: WHY, and that NAME is to run sed's EDIT on
# FILE. It holds no text of the file's, which a session may have written.
tell_git() {
	tg_line="$2 $4: as $1, run sed -i --follow-symlinks '$3'$(as_typed "$2")"
	say "git configuration: $tg_line"
	git_todo=$git_todo$tg_line$NEWLINE
}

# Each of the developer's git configuration files that names the helper by a
# line Guard did not write, as install tells them to add: the command that
# takes it out.
tell_own_lines() {
	tl_user=$(helper_kept gitconfig_1_user)
	[ -n "$tl_user" ] || tl_user=$(recorded_developer)
	[ -n "$tl_user" ] || tl_user=${SUDO_USER:-}
	[ -n "$tl_user" ] || return 0
	tl_home=$(user_home "$tl_user")
	[ -n "$tl_home" ] || return 0
	for tl_f in "$tl_home/.gitconfig" "$tl_home/.config/git/config"; do
		case "$helper_named " in *" $tl_f "*) continue ;; esac
		[ -z "$(helper_keys "$tl_user" "$tl_home" "$tl_f" "$GIT_HELPER")" ] ||
			tell_git "$tl_user" "$tl_f" "\\|$GIT_HELPER|d" "names Guard's git helper, by a line Guard did not write, so git would look for a program that is gone"
	done
}

# Put back each git configuration file change_gitconfig changed: exactly as
# it was, as the developer, if it is still as Guard left it; otherwise only
# the lines Guard changed, back to credential.helper=store, saying so. One
# that is a link now is not written. False, and helper_named, if one names
# the helper still.
restore_gitconfig() {
	helper_named=""
	rg_ok=yes
	rg_n=1
	while :; do
		rg_f=$(helper_kept "gitconfig_${rg_n}_file")
		[ -n "$rg_f" ] || break
		# One a run cut short put back already is passed over.
		if [ "$(helper_kept "gitconfig_${rg_n}_done")" = yes ]; then
			rg_n=$((rg_n + 1))
			continue
		fi
		rg_user=$(helper_kept "gitconfig_${rg_n}_user")
		rg_mode=$(helper_kept "gitconfig_${rg_n}_mode")
		rg_after=$(helper_kept "gitconfig_${rg_n}_after")
		rg_keys=$(helper_kept "gitconfig_${rg_n}_keys")
		rg_saved=$GITCONF_SAVED/$rg_n
		rg_home=$(getent passwd "$rg_user" | cut -d: -f6)
		rg_this=yes
		if [ -z "$rg_home" ]; then
			say "git configuration: the account $rg_user is gone, so $rg_f is left as it is"
		elif [ -L "$rg_f" ] || [ ! -f "$rg_f" ]; then
			say "git configuration: $rg_f is no longer a regular file, so it is left as it is"
			[ -z "$(helper_keys "$rg_user" "$rg_home" "$rg_f" "$GIT_HELPER")" ] || rg_this=no
		elif [ "$(as_developer "$rg_user" "$rg_home" cat -- "$rg_f" | sha256sum | cut -d' ' -f1)" = "$rg_after" ] && [ -f "$rg_saved" ]; then
			as_developer "$rg_user" "$rg_home" sh -c 'umask 077 && cat > "$1" && chmod "$2" "$1" && mv -f "$1" "$3"' _ "$rg_f.guard-setup~" "$rg_mode" "$rg_f" < "$rg_saved"
			if as_developer "$rg_user" "$rg_home" cat -- "$rg_f" | cmp -s - "$rg_saved"; then
				say "git configuration: put $rg_f back exactly as it was"
			else
				say "git configuration: could not put $rg_f back as it was; its copy is kept in $rg_saved"
				rg_this=no
			fi
		else
			# Only where the helper's line is still there: given a value it
			# matches nowhere, git config would add a line. No file name is
			# expanded from a key.
			set -f
			for rg_k in $rg_keys; do
				as_developer "$rg_user" "$rg_home" git config --file "$rg_f" --get-all --fixed-value "$rg_k" "$GIT_HELPER" > /dev/null 2>&1 || continue
				as_developer "$rg_user" "$rg_home" git config --file "$rg_f" --replace-all --fixed-value "$rg_k" store "$GIT_HELPER" || rg_this=no
			done
			set +f
			if [ "$rg_this" = yes ]; then
				say "git configuration: $rg_f was changed since Guard changed it, so only the lines Guard changed are put back, to credential.helper=store, and the rest is left as it is now"
			else
				say "git configuration: $rg_f was changed since Guard changed it, and the lines Guard changed could not all be put back; its copy as it was is kept in $rg_saved"
			fi
		fi
		if [ "$rg_this" = yes ]; then
			rm -f "${rg_saved:?}"
			helper_set "gitconfig_${rg_n}_done" yes
		else
			rg_ok=no
			helper_named="$helper_named $rg_f"
			tell_git "$rg_user" "$rg_f" "s|$GIT_HELPER|store|" "still names Guard's git helper, so $GIT_HELPER is kept, and a copy of the file as it was in $rg_saved"
		fi
		rg_n=$((rg_n + 1))
	done
	[ "$rg_ok" = yes ]
}

# fs.suid_dumpable as found, kept once in HELPER_RESTORE, for WHO, the git
# helper or ssh's protection, whichever comes first: both need it 0, and
# share the record, the sysctl file and apport's drop-in, so that either may
# be turned off first and the other keeps them.
keep_dumps_found() {
	make_work
	if [ ! -f "$HELPER_RESTORE" ]; then
		kd_suid=$(proc_value "$SUID")
		# As found before --bind-tools changed it, when it has.
		[ ! -f "$RESTORE" ] || kd_suid=$(kept_value suid_dumpable)
		[ -n "$kd_suid" ] || die "fs.suid_dumpable cannot be read, so it cannot be kept to put back; nothing changed for $1"
		{
			echo "# $MARK_TEXT"
			echo "# What guard-setup.sh found of fs.suid_dumpable before the git helper or ssh's protection set it, and what it set; uninstall puts each back."
			echo "suid_dumpable=$kd_suid"
			echo "set_suid_dumpable=0"
		} > "$work/helper-restore"
		put "$work/helper-restore" "$HELPER_RESTORE" 600
		say "kept what $1 changes, as it is now, in $HELPER_RESTORE, root's alone to read, for uninstall to put back"
	fi
	# An earlier build left it readable by every account; it may name a
	# URL.
	if [ "$(stat -c %a -- "$HELPER_RESTORE")" != 600 ]; then
		chmod 0600 "$HELPER_RESTORE" || die "cannot make $HELPER_RESTORE root's alone to read"
		say "made $HELPER_RESTORE root's alone to read, mode 600"
	fi
}

# No set-ID core dumps, at boot and after apport's start, and now.
set_no_setid_dumps() {
	make_work
	{
		echo "# $MARK_TEXT"
		echo "# No core dump of a program that changes privilege on exec, Guard's git helper and ssh, where it protects"
		echo "# them, among them: Canonical's mitigation for CVE-2025-5054. Applied again after apport's start, which sets 2."
		echo "fs.suid_dumpable = 0"
	} > "$work/dumps"
	put "$work/dumps" "$DUMPS_SYSCTL" 644
	for sd_f in $(later_dump_files); do
		say "warning: $sd_f sets fs.suid_dumpable after $DUMPS_SYSCTL, so at the next boot it wins, and if it is not 0 the helper binds nothing and no session's ssh uses the agent"
	done
	if [ ! -d "$APPORT_DROPIN_DIR" ]; then
		install -d -m 0755 -o root -g root "$APPORT_DROPIN_DIR" || die "cannot make $APPORT_DROPIN_DIR"
		helper_set dropin_dir_made yes
		say "made $APPORT_DROPIN_DIR"
	fi
	{
		echo "# $MARK_TEXT"
		echo "# apport's start sets fs.suid_dumpable to 2; this applies Guard's file again after it, for 0."
		echo "[Service]"
		echo "ExecStartPost=$SYSTEMD_SYSCTL $DUMPS_SYSCTL"
	} > "$work/dropin"
	put "$work/dropin" "$APPORT_DROPIN" 644
	sd_now=$(proc_value "$SUID")
	if [ "$sd_now" != 0 ]; then
		echo 0 > "$SUID" || die "cannot set fs.suid_dumpable to 0"
		say "set fs.suid_dumpable from $sd_now to 0: no program that changes privilege on exec leaves a core dump, Guard's set-group-ID programs among them; your own programs' crashes, apport's reports of them, gdb and strace are unchanged"
	fi
}

# The git helper: its record of what it changes, first, once; its group;
# the helper, set-group-ID to it; no set-ID core dumps, at boot and after
# apport's start; and the developer's git configuration.
apply_git_helper() {
	make_work
	[ -x "$SYSTEMD_SYSCTL" ] || die "$SYSTEMD_SYSCTL is not here, to apply Guard's sysctl file after apport's start; install with --no-git-helper to go without the helper"
	keep_dumps_found "the git helper"
	if getent group "$HELPER_GROUP" > /dev/null; then
		[ "$(helper_kept group_made)" = yes ] || die "a group $HELPER_GROUP is here that this installer did not make; remove it, or install with --no-git-helper"
	else
		groupadd --system "$HELPER_GROUP" || die "cannot make the group $HELPER_GROUP"
		helper_set group_made yes
		say "made the group $HELPER_GROUP, gid $(getent group "$HELPER_GROUP" | cut -d: -f3), which no account holds"
	fi
	ag_why=$(group_unheld)
	[ -z "$ag_why" ] || die "$ag_why, so the helper's group would not keep the developer's processes out of it"
	put "$programs/git-credential-guard" "$GIT_HELPER" 2755 "$HELPER_GROUP"
	ag_put=$put_changed
	helper_set sha256 "$(sha256sum < "$GIT_HELPER" | cut -d' ' -f1)"
	[ "$ag_put" = no ] || say "$GIT_HELPER is set-group-ID to $HELPER_GROUP: git starts it with that group, which keeps your other processes out of it, whatever ptrace_scope"
	set_no_setid_dumps
	# guard set changes the developer's git settings for git-login alone.
	[ "${setting:-no}" = yes ] && [ "$cs_key" != git_helper ] || change_gitconfig
	remove_old_lock
}

# The git helper's files put back first, before --bind-tools' settings: the
# developer's git configuration, apport's drop-in and the sysctl file, so
# that apport's start, if --bind-tools starts it again, writes its own
# value. With keep_dumps yes, as while ssh's protection stays, the drop-in
# and the sysctl file are kept. False if something could not be put back.
undo_git_helper_files() {
	uf_ok=yes
	restore_gitconfig || uf_ok=no
	tell_own_lines
	if [ "${keep_dumps:-no}" = yes ]; then
		[ "$uf_ok" = yes ]
		return
	fi
	gone "$APPORT_DROPIN" yes
	if [ "$(helper_kept dropin_dir_made)" = yes ] && [ -d "$APPORT_DROPIN_DIR" ] && [ ! -L "$APPORT_DROPIN_DIR" ]; then
		if rmdir "${APPORT_DROPIN_DIR:?}" 2> /dev/null; then
			say "removed $APPORT_DROPIN_DIR"
		else
			say "kept $APPORT_DROPIN_DIR, which holds more than Guard put there"
		fi
	fi
	gone "$DUMPS_SYSCTL" yes
	systemctl daemon-reload
	[ "$uf_ok" = yes ]
}

# The rest of the git helper put back, after --bind-tools' settings:
# fs.suid_dumpable while it is still as Guard set it and --bind-tools does
# not keep apport stopped; the helper; its group, if Guard made it; and
# its record. With keep_dumps yes, fs.suid_dumpable is left at 0 and the
# record keeps only what was found of it, for ssh's protection. False if
# something is left.
undo_git_helper_rest() {
	ur_ok=yes
	if [ -f "$HELPER_RESTORE" ] && [ "${keep_dumps:-no}" = no ]; then
		ur_was=$(helper_kept suid_dumpable)
		ur_now=$(proc_value "$SUID")
		if [ -f "$RESTORE" ]; then
			say "left fs.suid_dumpable at $ur_now, since --bind-tools keeps apport stopped"
		elif [ "$ur_now" = "$ur_was" ]; then
			:
		elif [ "$ur_now" = "$(helper_kept set_suid_dumpable)" ]; then
			if printf '%s\n' "$ur_was" > "$SUID" 2> /dev/null; then
				say "put fs.suid_dumpable back to $ur_was; it was $ur_now"
			else
				say "could not put fs.suid_dumpable back to $ur_was: it is $ur_now"
				ur_ok=no
			fi
		else
			say "left fs.suid_dumpable at $ur_now, as root set it since Guard set 0; it was $ur_was"
		fi
	fi
	if [ -n "$helper_named" ]; then
		say "kept $GIT_HELPER, and its group, while this names it:$helper_named"
		ur_ok=no
	elif [ -f "$HELPER_RESTORE" ] || [ -f "$CONF" ]; then
		gone "$GIT_HELPER"
		[ ! -e "$GIT_HELPER" ] || ur_ok=no
	fi
	if [ -z "$helper_named" ] && [ "$(helper_kept group_made)" = yes ] && getent group "$HELPER_GROUP" > /dev/null; then
		if groupdel "$HELPER_GROUP"; then
			say "removed the group $HELPER_GROUP"
		else
			say "could not remove the group $HELPER_GROUP"
			ur_ok=no
		fi
	fi
	if [ -d "$GITCONF_SAVED" ] && [ ! -L "$GITCONF_SAVED" ]; then
		if rmdir "${GITCONF_SAVED:?}" 2> /dev/null; then
			say "removed $GITCONF_SAVED"
		else
			say "kept $GITCONF_SAVED, which still holds a copy of a git configuration that could not be put back"
			ur_ok=no
		fi
	fi
	if [ "$ur_ok" = yes ] && [ -f "$HELPER_RESTORE" ] && [ "${keep_dumps:-no}" = yes ]; then
		make_work
		{
			echo "# $MARK_TEXT"
			echo "# What guard-setup.sh found of fs.suid_dumpable before it set 0, for ssh's protection now; uninstall puts it back."
			grep -E '^(suid_dumpable|set_suid_dumpable|dropin_dir_made)=' "$HELPER_RESTORE"
		} > "$work/helper-restore"
		put "$work/helper-restore" "$HELPER_RESTORE" 600 > /dev/null
		say "kept in $HELPER_RESTORE only what was found of fs.suid_dumpable, which ssh's protection keeps at 0"
	elif [ "$ur_ok" = yes ] && [ -f "$HELPER_RESTORE" ]; then
		rm -f "${HELPER_RESTORE:?}"
		say "removed $HELPER_RESTORE"
	fi
	[ "$ur_ok" = yes ]
}

# A value ssh's protection kept in SSH_RESTORE.
ssh_kept() { sed -n "s/^$1=//p" "$SSH_RESTORE" 2> /dev/null | head -n 1; }
# Keep KEY=VALUE in SSH_RESTORE, in place of any it held.
ssh_set() {
	grep -q -x -F -- "$1=$2" "$SSH_RESTORE" 2> /dev/null && return 0
	make_work
	{
		grep -v "^$1=" "$SSH_RESTORE" 2> /dev/null
		echo "$1=$2"
	} > "$work/ssh-restore"
	put "$work/ssh-restore" "$SSH_RESTORE" 600 > /dev/null
}

# dpkg's override of ssh, OWNER GROUP MODE PATH, as dpkg-statoverride
# lists it; nothing if it has none.
ssh_override() { dpkg-statoverride --list "$SSH_CLIENT" 2> /dev/null; }

# Whether ssh's protection is to be made: chosen, and Guard's SSH agent
# made, since with no agent no session's ssh uses a key.
ssh_protected_now() { [ "${ssh_protection:-no}" = yes ] && agent_on "$ssh_agent"; }

# ssh's protection, as install and upgrade say it.
ssh_protection_text() {
	if [ "${ssh_protection:-no}" = no ]; then
		echo off
	elif agent_on "$ssh_agent"; then
		echo on
	else
		echo "on, made once Guard's SSH agent is"
	fi
}

# Why a session's ssh cannot use the agent now that ssh's protection is on,
# a reason a line; nothing if it can.
ssh_blocked() {
	sb_suid=$(proc_value "$SUID")
	[ "$sb_suid" = 0 ] || echo "fs.suid_dumpable is ${sb_suid:-unreadable}, not 0, so guardd-linux refuses every session's ssh the agent"
	sb_over=$(ssh_override)
	[ "$sb_over" = "$SSH_OVERRIDE" ] || echo "dpkg's override of $SSH_CLIENT is ${sb_over:-none}, not $SSH_OVERRIDE"
	sb_mode=$(stat -c '%U %G %a' -- "$SSH_CLIENT" 2> /dev/null)
	[ "$sb_mode" = "root $SSH_GROUP 2755" ] || echo "$SSH_CLIENT is ${sb_mode:-not here}, not root $SSH_GROUP 2755, so guardd-linux refuses every session's ssh the agent"
	sb_why=$(group_unheld "$SSH_GROUP")
	[ -z "$sb_why" ] || echo "$sb_why"
	if findmnt -n -o OPTIONS -T "$SSH_CLIENT" 2> /dev/null | tr ',' '\n' | grep -q -x nosuid; then
		echo "$SSH_CLIENT is on a nosuid mount, where the set-group-ID bit is ignored"
	fi
}

# ssh's protection: its record, first, once, refusing an override dpkg
# keeps already that Guard did not make; its group; dpkg's override, which
# makes ssh root's, set-group-ID to the group, mode 2755, its content
# unchanged; and no set-ID core dumps, shared with the git helper.
apply_ssh_protection() {
	make_work
	command -v dpkg-statoverride > /dev/null || die "dpkg-statoverride is not here, to protect ssh; install with --no-ssh-protection to go without it"
	[ -x "$SYSTEMD_SYSCTL" ] || die "$SYSTEMD_SYSCTL is not here, to apply Guard's sysctl file after apport's start; install with --no-ssh-protection to go without ssh's protection"
	as_why=$(unsafe_folder "${SSH_CLIENT%/*}")
	[ -n "$as_why" ] || as_why=$(unsafe_file "$SSH_CLIENT")
	[ -z "$as_why" ] || die "$SSH_CLIENT is not root's alone down its path: $as_why; install with --no-ssh-protection to go without ssh's protection"
	[ -f "$SSH_CLIENT" ] || die "$SSH_CLIENT is not here; install with --no-ssh-protection to go without ssh's protection"
	[ "$(owner_package "$SSH_CLIENT")" = openssh-client ] || die "$SSH_CLIENT is not openssh-client's by dpkg's record, so dpkg could not keep its override; install with --no-ssh-protection to go without ssh's protection"
	as_over=$(ssh_override)
	if [ ! -f "$SSH_RESTORE" ]; then
		[ -z "$as_over" ] || die "dpkg keeps an override of $SSH_CLIENT already, $as_over, that this installer did not make; remove it with dpkg-statoverride --remove $SSH_CLIENT, or install with --no-ssh-protection"
		as_found=$(stat -c '%U %G %a' -- "$SSH_CLIENT")
		{
			echo "# $MARK_TEXT"
			echo "# What guard-setup.sh found of ssh before it protected it, and what it made; uninstall puts each back."
			echo "found=$as_found"
		} > "$work/ssh-restore"
		put "$work/ssh-restore" "$SSH_RESTORE" 600
		say "kept $SSH_CLIENT's owner, group and mode as found, $as_found, in $SSH_RESTORE, for uninstall to put back"
	fi
	# The group is never removed once made (undo_ssh_protection), so one
	# here is taken as an earlier install's, once no account holds it.
	if getent group "$SSH_GROUP" > /dev/null; then
		[ "$(ssh_kept group_seen)" = yes ] || say "using the group $SSH_GROUP, gid $(getent group "$SSH_GROUP" | cut -d: -f3), kept from an earlier install"
	else
		groupadd --system "$SSH_GROUP" || die "cannot make the group $SSH_GROUP"
		say "made the group $SSH_GROUP, gid $(getent group "$SSH_GROUP" | cut -d: -f3), which no account holds, and which Guard keeps from now on"
	fi
	ssh_set group_seen yes
	as_why=$(group_unheld "$SSH_GROUP")
	[ -z "$as_why" ] || die "$as_why, so ssh's group would not keep the developer's processes out of it"
	if [ "$as_over" != "$SSH_OVERRIDE" ]; then
		[ -z "$as_over" ] || die "dpkg's override of $SSH_CLIENT is $as_over, not $SSH_OVERRIDE as this installer made it: root changed it since; remove it with dpkg-statoverride --remove $SSH_CLIENT, or install with --no-ssh-protection"
		dpkg-statoverride --add --update root "$SSH_GROUP" 2755 "$SSH_CLIENT" || die "dpkg-statoverride could not make $SSH_CLIENT set-group-ID to $SSH_GROUP"
		ssh_set override_made yes
		say "made $SSH_CLIENT root's, set-group-ID to $SSH_GROUP, mode 2755, by dpkg-statoverride, which dpkg applies again at each upgrade of openssh-client; no byte of it changed, its SHA-256 $(sha256sum < "$SSH_CLIENT" | cut -d' ' -f1): a session's ssh is kept from your other processes, whatever ptrace_scope"
	elif [ "$(stat -c '%U %G %a' -- "$SSH_CLIENT")" != "root $SSH_GROUP 2755" ]; then
		# Group first, since a change of group clears the set-group-ID bit.
		chown "root:$SSH_GROUP" "$SSH_CLIENT" && chmod 2755 "$SSH_CLIENT" || die "cannot set $SSH_CLIENT to root $SSH_GROUP 2755, as dpkg's override records"
		say "set $SSH_CLIENT back to root $SSH_GROUP 2755, as dpkg's override records"
	fi
	keep_dumps_found "ssh's protection"
	set_no_setid_dumps
}

# Put back what ssh's protection changed: dpkg's override, while it is
# still the one Guard made; and ssh's owner, group and mode as found, while
# they are still as Guard left them. What root changed since is left, and
# said. The group is kept: a program ssh runs that does not drop it, as zsh
# and busybox sh do not, or one SHELL names, can make a file set-group-ID
# to it, and once the group were removed its number could be given to the
# next group made, which that file would then grant. fs.suid_dumpable is
# the git helper's undoing, which shares it. False if something is left.
undo_ssh_protection() {
	[ -f "$SSH_RESTORE" ] || return 0
	us_ok=yes
	us_over=$(ssh_override)
	if [ "$(ssh_kept override_made)" = yes ] && [ "$us_over" = "$SSH_OVERRIDE" ]; then
		if dpkg-statoverride --remove "$SSH_CLIENT"; then
			say "removed dpkg's override of $SSH_CLIENT"
		else
			say "could not remove dpkg's override of $SSH_CLIENT"
			us_ok=no
		fi
	elif [ -n "$us_over" ]; then
		say "left dpkg's override of $SSH_CLIENT, $us_over, as root set it since Guard made $SSH_OVERRIDE"
	fi
	us_found=$(ssh_kept found)
	us_now=$(stat -c '%U %G %a' -- "$SSH_CLIENT" 2> /dev/null)
	if [ -n "$(ssh_override)" ]; then
		:
	elif [ "$us_now" = "root $SSH_GROUP 2755" ] && [ -n "$us_found" ] && [ -f "$SSH_CLIENT" ] && [ ! -L "$SSH_CLIENT" ]; then
		# Owner and group first, which clears the set-group-ID bit, then the mode.
		# shellcheck disable=SC2086
		set -- $us_found
		if chown "$1:$2" "$SSH_CLIENT" && chmod "0$3" "$SSH_CLIENT"; then
			say "put $SSH_CLIENT back to $us_found, as found; it was root $SSH_GROUP 2755"
		else
			say "could not put $SSH_CLIENT back to $us_found: it is $(stat -c '%U %G %a' -- "$SSH_CLIENT")"
			us_ok=no
		fi
	elif [ -n "$us_now" ] && [ "$us_now" != "$us_found" ]; then
		say "left $SSH_CLIENT $us_now, as root set it since; it was $us_found"
	fi
	if getent group "$SSH_GROUP" > /dev/null; then
		say "kept the group $SSH_GROUP, gid $(getent group "$SSH_GROUP" | cut -d: -f3), which no account holds: a file made set-group-ID to it while ssh was would grant whichever group took its number next, were it removed"
	fi
	if [ "$us_ok" = yes ]; then
		rm -f "${SSH_RESTORE:?}"
		say "removed $SSH_RESTORE"
	fi
	[ "$us_ok" = yes ]
}

preflight() {
	[ "$(uname -s)" = Linux ] || die "Linux only; on macOS, Guard's installer is packaging/guard-setup.sh"
	[ "$(id -u)" = 0 ] || die "run as root, through sudo"
}

# machine_look: what this machine has of what Guard needs, a line for each
# with its state before the first colon: ok; stop, which install and upgrade
# refuse; dead, without which guardd-linux is not expected to run; less,
# without which it runs and does less, said there; and ask, which could not be
# read. It changes nothing and needs no root.
machine_look() {
	# shellcheck disable=SC1090
	ml_os=$(ID="" VERSION_ID="" && . "$OS_RELEASE" 2> /dev/null && echo "${ID:-an unnamed system}${VERSION_ID:+ $VERSION_ID}")
	if [ "$ml_os" = "ubuntu 24.04" ]; then
		echo "ok:Ubuntu 24.04"
	else
		echo "stop:this is ${ml_os:-an unknown system}; Ubuntu 24.04 is the only distribution Guard claims on Linux so far. To try Guard, use Ubuntu 24.04 in a virtual machine"
	fi
	if [ "$(cat "$FIRST_PROCESS" 2> /dev/null)" = systemd ]; then
		echo "ok:systemd is the first process"
	else
		echo "stop:the first process is not systemd, which runs Guard's services, as in most containers; use the machine itself or a virtual machine"
	fi
	ml_tools=yes
	for ml_t in dpkg-query md5sum sha256sum systemctl journalctl apt-config getent runuser groupadd groupdel findmnt; do
		command -v "$ml_t" > /dev/null && continue
		ml_tools=no
		echo "stop:$ml_t is not here; install the package that holds it"
	done
	[ "$ml_tools" = no ] || echo "ok:every tool the install uses"

	ml_arch=$(uname -m)
	case $ml_arch in
	x86_64 | aarch64)
		if [ "$(getconf LONG_BIT 2> /dev/null)" = 32 ]; then
			echo "dead:this is a 32-bit system on a $ml_arch kernel; Guard's programs are 64-bit, and need a 64-bit system"
		else
			echo "ok:$ml_arch"
		fi
		;;
	*) echo "dead:this is $ml_arch; Guard is made for x86_64 and aarch64 alone" ;;
	esac
	ml_in=$(systemd-detect-virt --container 2> /dev/null)
	case $ml_in in
	'' | none) ;;
	wsl) echo "ask:this is WSL, Windows' own Linux, with a kernel of Microsoft's, where Guard has never been tried" ;;
	*) echo "dead:this is a container ($ml_in), and the kernel tells no container of the machine's processes, which Guard has to see start; use the machine itself or a virtual machine" ;;
	esac
	kernel_needs CONFIG_FANOTIFY_ACCESS_PERMISSIONS "to hold a file's opening while Guard judges it"
	kernel_needs CONFIG_PROC_EVENTS "to tell Guard of each process as it starts"

	ml_rel=$(uname -r)
	ml_bpf=""
	kernel_from "$ml_rel" 6 8 || ml_bpf=", and the kernel is $ml_rel, older than 6.8"
	[ -r "$KERNEL_TYPES" ] || ml_bpf="$ml_bpf, and $KERNEL_TYPES is not here"
	grep -q "^[^ ]* $BPF_FS bpf " "$MOUNTS" 2> /dev/null || ml_bpf="$ml_bpf, and no BPF file system is mounted at $BPF_FS"
	if [ -n "$ml_bpf" ]; then
		echo "less:Guard's own programs cannot run in this kernel: ${ml_bpf#, and }. Your credential files and the places code is planted are still kept from an agent; but it can have another program of yours, such as tmux, start something outside its session, and files deleted in bulk are not counted. guard coverage says the rest once Guard is installed"
		return 0
	fi
	echo "ok:kernel $ml_rel, with what Guard's own programs in it need"
	if [ ! -r "$KERNEL_LSMS" ]; then
		echo "ask:whether BPF is among the kernel's security modules: $KERNEL_LSMS cannot be read"
	elif ! tr ',' '\n' < "$KERNEL_LSMS" | grep -q -x bpf; then
		echo "less:BPF is not among this kernel's security modules, so Guard's programs run as tracing programs, whose runs the kernel can skip now and then under load; guard status counts each skipped"
	else
		echo "ok:BPF is among the kernel's security modules"
	fi
}

# kernel_needs SETTING WHAT: machine_look's line for a setting this kernel was
# built with or without, WHAT it is for.
kernel_needs() {
	case $(kernel_setting "$1") in
	yes) echo "ok:the kernel can be asked $2" ;;
	no) echo "dead:this kernel was built without $1, which is needed $2; one of Ubuntu's own kernels has it" ;;
	*) echo "ask:whether this kernel was built with $1, needed $2: its settings are not here to read; Ubuntu's own kernels have it" ;;
	esac
}

# Whether the running kernel was built with SETTING: yes, no, or nothing where
# its settings are nowhere to be read.
kernel_setting() {
	ks_rel=$(uname -r)
	for ks_f in "$KERNEL_BOOT/config-$ks_rel" "$KERNEL_MODULES/$ks_rel/config"; do
		[ -r "$ks_f" ] || continue
		if grep -q "^$1=[ym]\$" "$ks_f"; then echo yes; else echo no; fi
		return
	done
}

# kernel_from RELEASE MAJOR MINOR: whether RELEASE, as uname -r gives it, is
# that version or a later one.
kernel_from() {
	kf_major=${1%%.*}
	kf_rest=${1#*.}
	kf_minor=${kf_rest%%[!0-9]*}
	case $kf_major:$kf_minor in *[!0-9:]* | :* | *:) return 1 ;; esac
	[ "$kf_major" -gt "$2" ] || { [ "$kf_major" -eq "$2" ] && [ "$kf_minor" -ge "$3" ]; }
}

# machine_lines LOOK STATE: what machine_look, LOOK, says with STATE.
machine_lines() { printf '%s\n' "$1" | sed -n "s/^$2://p"; }

# Ubuntu 24.04, systemd, dpkg and apt: what install and upgrade need, every
# one that is missing said at once.
preflight_install() {
	pf_look=$(machine_look)
	pf_stop=$(machine_lines "$pf_look" stop)
	[ -n "$pf_stop" ] || return 0
	printf '%s\n' "$pf_stop" | sed 's/^/guard-setup: /' >&2
	die "nothing was changed"
}

# What else this machine lacks, said by install and upgrade before anything is
# changed, preflight_install having found nothing they refuse.
say_lacks() {
	for sl_state in less ask dead; do
		machine_lines "$pf_look" "$sl_state" | while IFS= read -r sl_line; do say "NOTE: $sl_line"; done
	done
	[ -z "$(machine_lines "$pf_look" dead)" ] ||
		say "NOTE: so guardd-linux is not expected to start on this machine; if it does not, this ends by saying so, and the uninstall takes away what was put in place"
}

# What Guard's SSH agent needs here, which an install makes unless told not
# to, in lines as machine_look gives them.
agent_look() {
	al_all=yes
	for al_p in useradd userdel "$SSH_AGENT_BIN"; do
		case $al_p in
		/*) [ ! -x "$al_p" ] || continue ;;
		*) ! command -v "$al_p" > /dev/null || continue ;;
		esac
		al_all=no
		echo "part:$al_p is not here, which Guard's SSH agent needs; install the package that holds it, or install Guard with --no-ssh-agent"
	done
	[ "$al_all" = no ] || echo "ok:what Guard's SSH agent needs"
}

# How to see what only root may: with a copy of this script that is root's
# alone, since root is not to run one that another account can write.
see_unseen() {
	for su_f in "$BIN/guard-setup" "$PACKAGE_SETUP"; do
		[ -f "$su_f" ] || continue
		echo "sudo sh $su_f check looks there too"
		return
	done
	echo "an install looks there before it changes anything"
}

# The coding agents installed here, and whether guardd-linux will hold each:
# the commands and places guard status looks in, and those of guardd-linux's
# own roots that name an agent. A test of guard's holds each list to its own.
AGENT_COMMANDS="claude_code:claude codex:codex gemini_cli:gemini cursor_agent:cursor-agent copilot_cli:copilot opencode:opencode aider:aider kiro_cli:kiro-cli kiro_cli:qchat cline:cline openclaw:openclaw amp:amp goose:goose"
AGENT_FOLDERS="~/.local/bin ~/bin ~/.claude/local/node_modules/.bin ~/.npm-global/bin ~/.nvm/versions/node/*/bin ~/.local/share/fnm/node-versions/*/installation/bin ~/.fnm/node-versions/*/installation/bin ~/.asdf/installs/nodejs/*/bin ~/.local/share/mise/installs/node/*/bin ~/.bun/bin ~/.yarn/bin ~/.local/share/pnpm ~/.local/share/pnpm/bin ~/.opencode/bin ~/.openclaw/bin ~/.amp/bin ~/.linuxbrew/bin /home/linuxbrew/.linuxbrew/bin /usr/local/bin /usr/bin"
AGENT_PLACES="claude_code:~/.volta/tools/image/packages/@anthropic-ai/claude-code/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.local/share/pnpm/global/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.local/share/pnpm/global/*/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.npm/_npx/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.*/extensions/anthropic.claude-code-*/resources/native-binary/claude claude_code:~/.config/Claude/claude-code/*/claude codex:~/.volta/tools/image/packages/@openai/codex/lib/node_modules/@openai/codex/bin/codex.js codex:~/.local/share/pnpm/global/*/node_modules/@openai/codex/bin/codex.js codex:~/.local/share/pnpm/global/*/*/node_modules/@openai/codex/bin/codex.js codex:~/.*/extensions/openai.chatgpt-*/bin/*/codex gemini_cli:~/.volta/tools/image/packages/@google/gemini-cli/lib/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.local/share/pnpm/global/*/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.local/share/pnpm/global/*/*/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.npm/_npx/*/node_modules/@google/gemini-cli/bundle/gemini.js cursor_agent:~/.local/share/cursor-agent/versions/*/index.js cursor_agent:/home/linuxbrew/.linuxbrew/Caskroom/cursor-cli/*/dist-package/index.js openclaw:~/.openclaw/tools/*/lib/node_modules/openclaw/dist/entry.js"
# The folders of a home whose extensions no session may write.
AGENT_EDITORS=".vscode .vscode-insiders .vscode-oss .vscode-server .vscode-server-insiders .vscodium-server .cursor .cursor-server .windsurf .windsurf-server"
AGENT_ROOTS="claude_code:path:/**/claude/versions/* claude_code:file:claude claude_code:file:claude.exe claude_code:script:/node_modules/@anthropic-ai/claude-code/cli.js codex:script:/node_modules/@openai/codex/bin/codex.js codex:file:codex codex:file:codex-* gemini_cli:script:/gemini-cli/bundle/gemini.js gemini_cli:script:/node_modules/@google/gemini-cli/dist/index.js gemini_cli:script:/node_modules/@google/gemini-cli-a2a-server/dist/a2a-server.mjs gemini_cli:file:gemini copilot_cli:script:/node_modules/@github/copilot/npm-loader.js copilot_cli:path:/**/node_modules/@github/*/copilot copilot_cli:path:/**/.local/bin/copilot copilot_cli:path:/**/Caskroom/copilot-cli/*/copilot opencode:file:opencode opencode:file:opencode.exe cursor_agent:script:/.local/share/cursor-agent/versions/*/cursor-agent cursor_agent:script:/.local/share/cursor-agent/versions/*/index.js cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/cursor-agent cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/index.js aider:script:/bin/aider kiro_cli:file:kiro-cli kiro_cli:file:kiro-cli-chat kiro_cli:file:qchat cline:script:/node_modules/cline/bin/cline cline:script:/node_modules/cline/dist/cli.mjs cline:path:/**/node_modules/cline/bin/* cline:path:/**/node_modules/@cline/*/bin/cline openclaw:script:/node_modules/openclaw/openclaw.mjs openclaw:script:/node_modules/openclaw/dist/index.js openclaw:script:/node_modules/openclaw/dist/entry.js"

# agent_files HOME: each agent's KIND:FILE that is there, a line for each. A
# pattern is expanded with only a line's end between words, as a home's name
# may hold a space, and no name with a line's end in it is given.
agent_files() (
	af_home=$1
	{
		printf '%s\n' "$AGENT_COMMANDS" | tr ' ' '\n' | while IFS=: read -r af_kind af_name; do
			printf '%s\n' "$AGENT_FOLDERS" | tr ' ' '\n' | sed "s|^|$af_kind:|; s|\$|/$af_name|"
		done
		printf '%s\n' "$AGENT_PLACES" | tr ' ' '\n'
	} | while IFS= read -r af_line; do
		af_place=${af_line#*:}
		case $af_place in '~'*) af_place=$af_home${af_place#'~'} ;; esac
		IFS=$NEWLINE
		for af_f in $af_place; do
			case $af_f in *"$NEWLINE"*) continue ;; esac
			[ ! -f "$af_f" ] || printf '%s:%s\n' "${af_line%%:*}" "$af_f"
		done
	done
)

# root_takes HOW RULE FILE REAL: whether a root's RULE takes the agent, a line.
# A rule's own * is the pattern's.
root_takes() {
	# shellcheck disable=SC2254
	case $1 in
	file:path) case $4 in $2) echo yes && return ;; esac ;;
	file:file) case ${4##*/} in $2) echo yes && return ;; esac ;;
	script:script)
		case $3 in *$2) echo yes && return ;; esac
		case $4 in *$2) echo yes && return ;; esac
		;;
	esac
	echo named
}

# agent_starts FILE: its first line, of its first 128 bytes. Root reads a
# developer's file here, and a pipe put there after the look at it would hold
# an open that waits.
agent_starts() { dd "if=$1" bs=128 count=1 iflag=nonblock 2> /dev/null | tr -d '\000' | head -n 1; }

# agent_held KIND FILE REAL: how guardd-linux takes the agent at FILE, whose
# file is REAL: yes; login, held but refused its own saved login too, since
# programs other than root's may change it (guardd-linux's why_not_own); no; or
# shim, where a script or a version manager's program stands for the command.
agent_held() {
	ah_line=$(agent_starts "$3")
	case $ah_line in
	'#!'*node* | '#!'*bun* | '#!'*deno* | '#!'*python*) ah_as=script ;;
	'#!'*) ah_as=shim ;;
	# A launcher gives Node.js a script that need name no interpreter.
	*) case $3 in *.js) ah_as=script ;; *) ah_as=file ;; esac ;;
	esac
	case ${3##*/} in volta-shim | mise | asdf | snap) ah_as=shim ;; esac
	ah_got=$(printf '%s\n' "$AGENT_ROOTS" | tr ' ' '\n' | while IFS=: read -r ah_kind ah_how ah_rule; do
		[ "$ah_kind" != "$1" ] || root_takes "$ah_as:$ah_how" "$ah_rule" "$2" "$3"
	done)
	case $ah_got in
	*yes*) ;;
	*named*) [ "$ah_as" = shim ] && echo shim || echo no; return ;;
	*) echo no; return ;;
	esac
	case $1:$ah_as:$3 in
	gemini_cli:script:* | cursor_agent:script:* | aider:script:* | openclaw:script:* | claude_code:*:*/.local/share/claude/versions/* | claude_code:*:*/lib/node_modules/@anthropic-ai/claude-code/* | codex:*:*/lib/node_modules/@openai/codex/*) echo yes ;;
	claude_code:*:*/.npm/_npx/*/node_modules/@anthropic-ai/claude-code/* | codex:*:*/.npm/_npx/*/node_modules/@openai/codex/* | codex:*:*/.codex/packages/standalone/*) echo yes ;;
	claude_code:*:*/.linuxbrew/Caskroom/claude-code/* | claude_code:*:*/.linuxbrew/Caskroom/claude-code@* | codex:*:*/.linuxbrew/Caskroom/codex/* | codex:*:*/.linuxbrew/Caskroom/codex@*) echo yes ;;
	copilot_cli:*:*/lib/node_modules/@github/copilot/* | opencode:*:*/lib/node_modules/opencode-ai/* | opencode:*:*/lib/node_modules/@opencode/cli/* | cline:*:*/lib/node_modules/cline/*) echo yes ;;
	copilot_cli:*:*/.linuxbrew/Caskroom/copilot-cli/* | opencode:*:*/.linuxbrew/Cellar/opencode/*) echo yes ;;
	copilot_cli:*:*/.local/bin/copilot | opencode:*:*/.opencode/bin/opencode | kiro_cli:*:*/.local/bin/*) echo yes ;;
	claude_code:*:*/extensions/anthropic.claude-code-* | codex:*:*/extensions/openai.chatgpt-*)
		ah_editor=${3%%/extensions/*}
		case " $AGENT_EDITORS " in *" ${ah_editor##*/} "*) echo yes ;; *) echo login ;; esac ;;
	*/pnpm/* | */.pnpm/*) echo pnpm ;;
	*/.bun/*) echo bun ;;
	*) [ -z "$(unsafe_folder "$(dirname "$3")")$(unsafe_file "$3")" ] && echo yes || echo login ;;
	esac
}

agent_name() {
	case $1 in
	claude_code) echo "Claude Code" ;;
	codex) echo Codex ;;
	gemini_cli) echo "Gemini CLI" ;;
	cursor_agent) echo "Cursor's agent" ;;
	copilot_cli) echo "Copilot CLI" ;;
	opencode) echo OpenCode ;;
	aider) echo Aider ;;
	kiro_cli) echo "Kiro CLI" ;;
	cline) echo Cline ;;
	openclaw) echo OpenClaw ;;
	amp) echo Amp ;;
	goose) echo Goose ;;
	esac
}

# agents_look HOME: a line for each agent found and each way Guard takes it,
# ok:, less: or ask: as machine_look's, naming one file of that agent's. The
# first 64 files are looked at, so that a home of many cannot hold an install
# up. Cline's, Amp's and Goose's names are other programs' too, so each is taken
# for the agent only where its own files are.
agents_look() {
	[ -n "$1" ] || return 0
	agent_files "$1" | awk '!said[$0]++' | head -n 64 | while IFS= read -r al_line; do
		al_kind=${al_line%%:*}
		al_file=${al_line#*:}
		al_real=$(readlink -e -- "$al_file") || continue
		case $al_kind:$al_real in
		amp:*/.amp/* | amp:*/@ampcode/* | amp:*/@sourcegraph/amp/* | goose:*/block-goose-cli/*) ;;
		cline:*/node_modules/cline/* | cline:*/node_modules/@cline/*) ;;
		amp:* | cline:*) continue ;;
		goose:*) [ -d "$1/.config/goose" ] || continue ;;
		esac
		printf '%s %s %s\n' "$al_kind" "$(agent_held "$al_kind" "$al_file" "$al_real")" "$(printf '%s' "$al_file" | tr -d '[:cntrl:]')"
	done | awk '
		{ k = $1 " " $2; if (k in at) next; at[k] = 1; line[++n] = $0; kind[n] = $1; how[n] = $2; if ($2 != "shim") told[$1] = 1 }
		END { for (i = 1; i <= n; i++) if (how[i] != "shim" || !(kind[i] in told)) print line[i] }
	' | while read -r al_kind al_how al_file; do
		al_name=$(agent_name "$al_kind")
		case $al_how in
		yes) echo "ok:$al_name, at $al_file, is held" ;;
		login | pnpm | bun)
			case $al_how in
			pnpm) al_why="pnpm keeps its files in a store that every session's installs write to" ;;
			bun) al_why="Bun keeps its files in a store that every session's installs write to" ;;
			*) al_why="other programs can change it where it is installed" ;;
			esac
			echo "less:$al_name, at $al_file, is held, but refused its own saved login too: $al_why; to give it its login back, install it with its own installer or npm install -g" ;;
		no) echo "less:$al_name, at $al_file, is NOT held: Guard refuses it nothing, so it can read your credentials as you can" ;;
		shim) echo "ask:$al_name, at $al_file, is started by a script or a version manager's program, so whether Guard holds it is not told from here" ;;
		esac
	done
}

# What this machine has for Guard, for a reader who has not installed it: each
# finding, then whether an install would go on. It changes nothing, needs no
# root, and fails where an install would not end with Guard running.
cmd_check() {
	[ $# -eq 0 ] || usage "check takes no argument"
	[ "$(uname -s)" = Linux ] || die "Linux only; on macOS, Guard's installer is packaging/guard-setup.sh"
	cc_look=$(machine_look)$NEWLINE
	if [ "$(conf_agent)" = no ]; then
		cc_look="${cc_look}ok:Guard's SSH agent is off in the install here, so nothing is needed for it"
	else
		cc_look=$cc_look$(agent_look)
	fi
	# As sudo would run the install from here.
	cc_ssh=$([ "$(id -u)" = 0 ] || SUDO_UID=$(id -u); from_ssh_why)
	cc_from=no
	[ -z "$cc_ssh" ] || cc_from=yes
	cc_why=$(remote_refusal "$(conf_value remote)" "$cc_from" no "$cc_ssh" upgrade)
	[ -z "$cc_why" ] || cc_look="$cc_look${NEWLINE}stop:${cc_why%; nothing was changed}"
	# As an install by this account would choose, whose SSH agent it makes.
	ssh_agent=${SUDO_UID:-$(id -u)}
	cc_places=$(place_faults) || cc_places="the places Guard is kept in could not be looked over"
	cc_unseen=$(places_unseen | tr '\n' ' ')
	if [ -n "$cc_places" ]; then
		cc_look="$cc_look$NEWLINE$(printf '%s\n' "$cc_places" | awk '!said[$0]++ { print "stop:" $0 }')"
	elif [ -z "$cc_unseen" ]; then
		cc_look="$cc_look${NEWLINE}ok:nothing of another's where Guard is kept"
	fi
	[ -z "$cc_unseen" ] || cc_look="$cc_look${NEWLINE}ask:what is in ${cc_unseen% }, which only root may read; $(see_unseen)"
	cc_who=${SUDO_USER:-$(id -un)}
	cc_groups=$(root_groups "$cc_who")
	[ -z "$cc_groups" ] || cc_look="$cc_look
less:$cc_who is in $cc_groups, which makes an account as good as root, so an agent can become root through it, which Guard does not refuse unless asked to; $(leave_groups "$cc_who" "$cc_groups")"
	cc_agents=$(agents_look "$(user_home "$cc_who")")
	[ -z "$cc_agents" ] || cc_look=$cc_look$NEWLINE$cc_agents
	echo "What this machine has for Guard. This changes nothing."
	echo
	printf '%s\n' "$cc_look" | sed -e 's/^ok:/  yes   /' -e 's/^stop:/  NO    /' -e 's/^part:/  NO    /' -e 's/^dead:/  NO    /' -e 's/^less:/  less  /' -e 's/^ask:/  ?     /'
	echo
	if [ -n "$(machine_lines "$cc_look" stop)" ]; then
		echo "Guard cannot be installed here: an install stops, having changed nothing, at what says NO."
		return 1
	elif [ -n "$(machine_lines "$cc_look" part)" ]; then
		echo "An install stops here, having changed nothing, unless it is given --no-ssh-agent."
		return 1
	elif [ -n "$(machine_lines "$cc_look" dead)" ]; then
		echo "Guard is not expected to run here, for what says NO, though an install would not stop at it."
		return 1
	elif [ -n "$(machine_lines "$cc_look" less)$(machine_lines "$cc_look" ask)" ]; then
		echo "Guard can be installed here. Each line above that does not say yes says what to expect of it."
	else
		echo "Guard can be installed here, and nothing it needs is missing."
	fi
}

# --programs: root's alone down its path, holding guardd-linux and this
# very script, each root's alone; the guardd-linux there takes a consumers
# file.
check_programs() {
	[ -n "$programs" ] || usage "--programs is needed"
	[ "$programs" != "$BIN" ] || { check_programs_installed && return; }
	[ -d "$programs" ] && [ "$(realpath -e -- "$programs")" = "$programs" ] || die "--programs $programs is not a folder named by its real path"
	cp_why=$(unsafe_folder "$programs")
	[ -z "$cp_why" ] || die "--programs $programs is not in folders root's alone: $cp_why"
	for cp_f in guardd-linux guard guard-setup.sh; do
		[ -f "$programs/$cp_f" ] || die "no $cp_f in $programs: guardd-linux is built with cargo build --release -p linux-client, guard with cargo build --release -p guard, and guard-setup.sh is packaging/linux/guard-setup.sh"
		cp_why=$(unsafe_file "$programs/$cp_f")
		[ -z "$cp_why" ] || die "$cp_why"
	done
	[ -x "$programs/guardd-linux" ] || die "$programs/guardd-linux cannot be run"
	[ -x "$programs/guard" ] || die "$programs/guard cannot be run"
	if [ "$git_helper" = yes ]; then
		[ -f "$programs/git-credential-guard" ] || die "no git-credential-guard in $programs: it is built with cargo build --release -p git-credential-guard; or install with --no-git-helper"
		cp_why=$(unsafe_file "$programs/git-credential-guard")
		[ -z "$cp_why" ] || die "$cp_why"
	fi
	cmp -s -- "$0" "$programs/guard-setup.sh" || die "this script is not $programs/guard-setup.sh; run that one, so that the apt hook installed is the script running"
	"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--report-socket' || die "$programs/guardd-linux takes no --report-socket: build it from this tree"
	"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--decision-log' || die "$programs/guardd-linux takes no --decision-log: build it from this tree"
	"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--starts-file' || die "$programs/guardd-linux takes no --starts-file: build it from this tree"
	"$programs/guard" help 2> /dev/null | grep -q 'guard notify runs the notifier' || die "$programs/guard is not the Linux guard from this tree"
	"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--consumers-file' || die "$programs/guardd-linux takes no --consumers-file: build it from this tree"
	if [ "$git_helper" = yes ]; then
		"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--git-helper' || die "$programs/guardd-linux takes no --git-helper: build it from this tree"
	fi
	if ssh_protected_now; then
		"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--agent-client-setgid' || die "$programs/guardd-linux takes no --agent-client-setgid, which ssh's protection needs: build it from this tree, or install with --no-ssh-protection"
	fi
	# Checked whenever it is there, since install copies it whenever it is
	# given, for a later ssh-agent enable.
	if [ -e "$programs/guard-ssh-agent" ] || [ -L "$programs/guard-ssh-agent" ]; then
		cp_why=$(unsafe_file "$programs/guard-ssh-agent")
		[ -z "$cp_why" ] || die "$cp_why"
		[ -f "$programs/guard-ssh-agent" ] && [ -x "$programs/guard-ssh-agent" ] || die "$programs/guard-ssh-agent cannot be run"
	fi
	# The bus proxy, installed whenever it is given, as cargo build --release
	# -p linux-client builds it beside guardd-linux.
	if [ -e "$programs/guard-bus-proxy" ] || [ -L "$programs/guard-bus-proxy" ]; then
		cp_why=$(unsafe_file "$programs/guard-bus-proxy")
		[ -z "$cp_why" ] || die "$cp_why"
		[ -f "$programs/guard-bus-proxy" ] && [ -x "$programs/guard-bus-proxy" ] || die "$programs/guard-bus-proxy cannot be run"
		"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--bus-socket' || die "$programs/guardd-linux takes no --bus-socket, which the bus proxy needs: build it from this tree"
	fi
	# guard-dns, Guard's forwarder of names, needed only while --network is
	# told or on: without it here, guardd-linux's own --network-dns-account
	# names an account whose forwarder never starts.
	case ${network:-off} in
	told | on)
		[ -f "$programs/guard-dns" ] || die "no guard-dns in $programs, which --network told or on needs, and told is the default: it is built with cargo build --release -p linux-client; or give --network off"
		cp_why=$(unsafe_file "$programs/guard-dns")
		[ -z "$cp_why" ] || die "$cp_why"
		[ -x "$programs/guard-dns" ] || die "$programs/guard-dns cannot be run"
		"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--network-dns-socket' || die "$programs/guardd-linux takes no --network-dns-socket, which --network told or on needs, and told is the default: build it from this tree, or give --network off"
		"$programs/guard-dns" --help 2> /dev/null | grep -q -- '--network told|on' || die "$programs/guard-dns takes no --network, which its unit gives it, so with --network told it would refuse a script's lookups: build it from this tree, or give --network off"
		;;
	esac
	# guard-analyse and its unit, needed only while --analyse is on.
	case ${analyse:-off} in
	on)
		for cp_f in guard-analyse guard-analyse.service; do
			[ -f "$programs/$cp_f" ] || die "no $cp_f in $programs, which --analyse on needs: guard-analyse is built with cargo build --release -p analyse, and the unit is packaging/linux/guard-analyse.service; or run install with --analyse off"
			cp_why=$(unsafe_file "$programs/$cp_f")
			[ -z "$cp_why" ] || die "$cp_why; or run install with --analyse off"
		done
		[ -x "$programs/guard-analyse" ] || die "$programs/guard-analyse cannot be run; or run install with --analyse off"
		"$programs/guard-analyse" 2>&1 | grep -q 'guard-analyse watch' || die "$programs/guard-analyse is not the analyser from this tree: build it from this tree, or run install with --analyse off"
		;;
	esac
	[ "$ssh_agent" != no ] || return 0
	[ -f "$programs/guard-ssh-agent" ] || die "no guard-ssh-agent in $programs, which Guard's SSH agent needs: it is built with cargo build --release -p linux-client; or give --no-ssh-agent"
	"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--agent-socket' || die "$programs/guardd-linux takes no --agent-socket, which Guard's SSH agent needs: build it from this tree"
	command -v useradd > /dev/null && command -v userdel > /dev/null || die "useradd and userdel, which Guard's SSH agent needs, are not here; or give --no-ssh-agent"
	[ -x "$SSH_AGENT_BIN" ] || die "$SSH_AGENT_BIN, OpenSSH's agent, which Guard's SSH agent starts, is not here; or give --no-ssh-agent"
}

# What is wrong in every folder written into and every file written, a line
# each: folders are to be root's alone and no link, files guard-setup's or
# absent. It changes nothing.
place_faults() {
	for cl_d in /opt /opt/guard "$BIN" /etc "$ETC" /etc/systemd/system "$USER_UNITS" /etc/apt/apt.conf.d /etc/sysctl.d /etc/profile.d /usr/local/bin /var/lib "$DECISION_DIR" "$APPORT_DROPIN_DIR" "$GITCONF_SAVED"; do
		unsafe_folder "$cl_d"
	done
	for cl_f in "$BIN/guardd-linux" "$BIN/guard" "$BIN/guard-setup" "$BIN/guard-ssh-agent" "$BIN/guard-analyse" "$BUS_PROXY" "$GIT_HELPER" "$CONF" "$ANALYSE_CONF" "$FINDINGS_LOG" "$CONSUMERS" "$AGENT_CLIENTS" "$HOOK_FOLDERS" "$SECRET_ITEMS" "$RESTORE" "$HELPER_RESTORE" "$SSH_RESTORE"; do
		unsafe_file "$cl_f"
	done
	[ ! -d "$POLKIT_RULES" ] || unsafe_folder "$POLKIT_RULES"
	cl_agent=""
	! agent_on "$ssh_agent" || cl_agent=$(agent_unit_file_of "$ssh_agent")
	for cl_f in "$UNIT_FILE" "$ANALYSE_UNIT_FILE" "$NOTIFY_FILE" "$BUS_PROXY_FILE" "$BUS_PROXY_SOCKET_FILE" "$APT_HOOK" "$POLKIT_RULE" "$SYSCTL" "$OLD_SYSCTL" "$DUMPS_SYSCTL" "$APPORT_DROPIN" "$PROFILE" $cl_agent; do
		# Whose it is says its first line, which only root may be able to read.
		if [ "$(id -u)" != 0 ] && [ -f "$cl_f" ] && [ ! -r "$cl_f" ]; then continue; fi
		cl_why=$(unsafe_file "$cl_f" yes)
		[ -z "$cl_why" ] || echo "$cl_why: another install of guardd-linux, such as a self-hosted runner's, may be here; remove it first"
	done
	if [ -e "$GUARD_LINK" ] || [ -L "$GUARD_LINK" ]; then
		[ -L "$GUARD_LINK" ] && [ "$(readlink -- "$GUARD_LINK")" = "$BIN/guard" ] || echo "$GUARD_LINK is another program, not a link to $BIN/guard; remove it first"
	fi
	# An account that may not look in $ETC cannot tell: places_unseen says so.
	# An uninstall that kept the git helper left its record, and no setup.conf.
	if [ -e /opt/guard ] && [ ! -f "$CONF" ] && [ ! -f "$HELPER_RESTORE" ] && { [ ! -d "$ETC" ] || [ -x "$ETC" ]; }; then
		echo "/opt/guard is here, but not from this installer, as a self-hosted runner's would be; remove it first"
	fi
	return 0
}

# No install where place_faults finds anything, before anything changes.
check_places() {
	cl_why=$(place_faults) || die "the places Guard is kept in could not be looked over; nothing was changed"
	[ -n "$cl_why" ] || return 0
	printf '%s\n' "$cl_why" | awk '!said[$0]++ { print "guard-setup: " $0 }' >&2
	die "nothing was changed"
}

# The places place_faults could not see into, for an account other than root.
places_unseen() {
	[ "$(id -u)" != 0 ] || return 0
	for pu_d in /opt/guard "$BIN" "$ETC" /etc/systemd/system "$USER_UNITS" /etc/apt/apt.conf.d /etc/sysctl.d /etc/profile.d /usr/local/bin "$DECISION_DIR" "$APPORT_DROPIN_DIR" "$GITCONF_SAVED" "$POLKIT_RULES"; do
		[ ! -d "$pu_d" ] || [ -x "$pu_d" ] || echo "$pu_d"
	done
	for pu_f in "$UNIT_FILE" "$ANALYSE_UNIT_FILE" "$NOTIFY_FILE" "$BUS_PROXY_FILE" "$BUS_PROXY_SOCKET_FILE" "$APT_HOOK" "$POLKIT_RULE" "$SYSCTL" "$OLD_SYSCTL" "$DUMPS_SYSCTL" "$APPORT_DROPIN" "$PROFILE"; do
		[ ! -f "$pu_f" ] || [ -r "$pu_f" ] || echo "$pu_f"
	done
}

# A user's home, from the password database; nothing if not found.
user_home() { getent passwd "$1" | cut -d: -f6; }

# Every Node.js found for the user whose home is HOME, one a line: the
# system's, and nvm's, fnm's, Volta's and asdf's in the home.
node_installs() {
	for ni_n in /usr/bin/node /usr/local/bin/node /snap/bin/node \
		"$1"/.nvm/versions/node/*/bin/node \
		"$1"/.local/share/fnm/node-versions/*/installation/bin/node \
		"$1"/.fnm/node-versions/*/installation/bin/node \
		"$1"/.volta/tools/image/node/*/bin/node \
		"$1"/.asdf/installs/nodejs/*/bin/node; do
		[ -f "$ni_n" ] && [ -x "$ni_n" ] && printf '%s\n' "$ni_n"
	done
}

# Whether the Node.js NODE accepts --disable-sigusr1, run as USER, home
# HOME, with the environment cleared: on its command line, and through
# NODE_OPTIONS, as the setting gives it.
node_accepts() {
	timeout 20 runuser -u "$1" -- env -i HOME="$2" PATH=/usr/bin:/bin "$3" --disable-sigusr1 -e 0 > /dev/null 2>&1 &&
		timeout 20 runuser -u "$1" -- env -i HOME="$2" PATH=/usr/bin:/bin NODE_OPTIONS=--disable-sigusr1 "$3" -e 0 > /dev/null 2>&1
}

# The Node.js found for USER, home HOME, that do not accept the flag, one a
# line.
node_refusing() {
	nr_list=$(node_installs "$2")
	[ -n "$nr_list" ] || return 0
	printf '%s\n' "$nr_list" | while IFS= read -r nr_n; do
		node_accepts "$1" "$2" "$nr_n" || printf '%s\n' "$nr_n"
	done
}

# The setting's file, as node-flag writes it: libuv's io_uring off always,
# and NODE_OPTIONS too if FLAG is yes.
node_conf_text() {
	echo "# $MARK_TEXT"
	echo "# So that libuv opens files with no io_uring thread, whose opens Guard cannot tell from writes, and Node.js may read its own installed code under Guard."
	echo "UV_USE_IO_URING=0"
	if [ "$1" = yes ]; then
		echo "# So that Node.js opens no inspector on SIGUSR1, and an agent installed by npm may read its own login under Guard. Every Node.js guard-setup.sh found for you accepted it."
		echo "NODE_OPTIONS=--disable-sigusr1"
	fi
}

# Take node-flag's setting away as its record names it: the file goes only
# while it is as node-flag wrote it, and as its user, so no link is followed
# as root.
node_flag_remove() {
	[ -f "$NODE_RECORD" ] || return 0
	nx_user=$(sed -n 's/^user=//p' "$NODE_RECORD" | head -n 1)
	nx_file=$(sed -n 's/^file=//p' "$NODE_RECORD" | head -n 1)
	if [ -n "$nx_user" ] && [ -n "$nx_file" ]; then
		nx_now=$(runuser -u "$nx_user" -- cat "$nx_file" 2> /dev/null)
		if [ "$nx_now" = "$(node_conf_text yes)" ] || [ "$nx_now" = "$(node_conf_text no)" ]; then
			if runuser -u "$nx_user" -- rm -f "$nx_file"; then
				say "removed $nx_file, Guard's settings for Node.js for $nx_user"
			else
				say "could not remove $nx_file"
				return 1
			fi
		elif [ -e "$nx_file" ]; then
			say "kept $nx_file, which was changed since guard-setup.sh wrote it: remove it yourself if it is not wanted"
		fi
		# The folders node-flag made for it, as the developer, once empty.
		nx_home=$(user_home "$nx_user")
		[ -z "$nx_home" ] || node_unmake "$nx_home" "$(sed -n 's/^made=//p' "$NODE_RECORD" | head -n 1)" runuser -u "$nx_user" --
	fi
	gone "$NODE_RECORD"
}

# The folders node-flag needs for its file in the home HOME that are not
# there, relative to it, outer first: ~/.config and ~/.config/environment.d.
node_missing_folders() {
	nm_out=""
	for nm_d in .config .config/environment.d; do
		[ -e "$1/$nm_d" ] || [ -L "$1/$nm_d" ] || nm_out="$nm_out $nm_d"
	done
	echo "${nm_out# }"
}

# The folders node-flag made, by an earlier run, OLD, and by this one, NEW,
# each once, outer first.
node_made_union() {
	nu_out=""
	for nu_d in .config .config/environment.d; do
		case " $1 $2 " in *" $nu_d "*) nu_out="$nu_out $nu_d" ;; esac
	done
	echo "${nu_out# }"
}

# Remove from the home HOME the folders MADE that node-flag made, innermost
# first, each only while it is a folder, no link, and empty, run by
# RUNNER..., the developer in the product (runuser -u NAME --), so that no
# link is followed as root.
node_unmake() {
	nk_home=$1
	nk_made=$2
	shift 2
	for nk_d in .config/environment.d .config; do
		case " $nk_made " in *" $nk_d "*) ;; *) continue ;; esac
		nk_p=$nk_home/$nk_d
		[ -d "$nk_p" ] && [ ! -L "$nk_p" ] || continue
		if "$@" rmdir -- "$nk_p" 2> /dev/null; then
			say "removed $nk_p, which node-flag made"
		else
			say "kept $nk_p, which node-flag made but which holds more now"
		fi
	done
}

# Set Guard's settings for Node.js for the developer USER, written as them,
# where any Node.js is found for them: UV_USE_IO_URING=0 always, and
# NODE_OPTIONS=--disable-sigusr1 where every Node.js found accepts it; and
# say which, and why. Needs the work folder.
node_flag() {
	nf_user=$1
	nf_home=""
	[ -z "$nf_user" ] || [ "$nf_user" = root ] || nf_home=$(user_home "$nf_user")
	if [ -z "$nf_home" ] || [ ! -d "$nf_home" ]; then
		say "Node.js's settings: no developer to set them for, so none is set; run guard-setup.sh through sudo as the developer. Until they are set, an agent installed by npm is refused its own login; its native build is not"
		return 0
	fi
	nf_file=$nf_home/.config/environment.d/$NODE_CONF_NAME
	nf_bad=$(node_refusing "$nf_user" "$nf_home")
	nf_found=$(node_installs "$nf_home" | wc -l)
	if [ "$nf_found" -eq 0 ]; then
		say "Node.js's settings: no Node.js found for $nf_user, so none is set"
		node_flag_remove
		return 0
	fi
	nf_flag=yes
	[ -z "$nf_bad" ] || nf_flag=no
	# A file of another version of this installer, or the developer's, is
	# taken away or kept as node_flag_remove says, before the new one.
	if [ -f "$NODE_RECORD" ]; then
		nf_now=$(runuser -u "$nf_user" -- cat "$nf_file" 2> /dev/null)
		[ "$nf_now" = "$(node_conf_text "$nf_flag")" ] || node_flag_remove
	fi
	if [ -e "$nf_file" ] && [ ! -f "$NODE_RECORD" ]; then
		say "Node.js's settings: $nf_file is there, not as guard-setup.sh wrote it, so it is kept and none is set; remove it, then run sudo guard-setup.sh node-flag"
		return 0
	fi
	# The folders it makes for the file, beside those an earlier run made
	# for this developer, kept in the record so that uninstall removes them,
	# and only them, once empty.
	nf_made_before=""
	[ ! -f "$NODE_RECORD" ] || [ "$(sed -n 's/^user=//p' "$NODE_RECORD" | head -n 1)" != "$nf_user" ] ||
		nf_made_before=$(sed -n 's/^made=//p' "$NODE_RECORD" | head -n 1)
	nf_made=$(node_made_union "$nf_made_before" "$(node_missing_folders "$nf_home")")
	if ! node_conf_text "$nf_flag" | runuser -u "$nf_user" -- sh -c 'mkdir -p "$1" && cat > "$2.new" && mv -f "$2.new" "$2"' sh "$nf_home/.config/environment.d" "$nf_file"; then
		say "Node.js's settings: could not write $nf_file as $nf_user"
		return 1
	fi
	[ -d "$ETC" ] || install -d -m 0755 -o root -g root "$ETC" || die "cannot make $ETC"
	{
		echo "# $MARK_TEXT"
		echo "user=$nf_user"
		echo "file=$nf_file"
		echo "flag=$nf_flag"
		echo "made=$nf_made"
	} > "$work/node-options"
	put "$work/node-options" "$NODE_RECORD" 644
	say "set UV_USE_IO_URING=0 for $nf_user in $nf_file: libuv, which Node.js runs on, then opens files with no io_uring thread, whose opens Guard cannot tell from writes, so Node.js may read its own installed code"
	if [ "$nf_flag" = yes ]; then
		say "set NODE_OPTIONS=--disable-sigusr1 there too, which every Node.js found for $nf_user, $nf_found, accepts"
		say "a Node.js older than 22.14 installed later will not start with it: guard-setup.sh status warns, and sudo guard-setup.sh node-flag takes it away"
	else
		say "NODE_OPTIONS not set for $nf_user, since these do not accept --disable-sigusr1, which came in Node.js 22.14, and would not start with it: $(printf '%s' "$nf_bad" | tr '\n' ' ')"
		say "so an agent installed by npm is refused its own login under Guard, run by any Node.js: use its native build, or Node.js 22.14 or later in place of these"
	fi
	say "from $nf_user's next login, what the user's service manager starts gets these, GNOME's terminal among them; an SSH or console login does not read them"
}

# What status says of node-flag's settings, loudly where a Node.js found
# would not start with them.
node_flag_status() {
	if [ ! -f "$NODE_RECORD" ]; then
		echo "Node.js's settings: not set, so an agent installed by npm is refused its own login unless its Node.js is started with --disable-sigusr1, and a Node.js on libuv 1.45 to 1.48 its own installed code unless started with UV_USE_IO_URING=0; sudo guard-setup.sh node-flag sets them"
		return
	fi
	ns_user=$(sed -n 's/^user=//p' "$NODE_RECORD" | head -n 1)
	ns_file=$(sed -n 's/^file=//p' "$NODE_RECORD" | head -n 1)
	ns_flag=$(sed -n 's/^flag=//p' "$NODE_RECORD" | head -n 1)
	if [ ! -e "$ns_file" ]; then
		echo "Node.js's settings: recorded for $ns_user, but $ns_file is gone, so an agent installed by npm is refused its own login; sudo guard-setup.sh node-flag sets them again"
		return
	fi
	echo "Node.js's settings: UV_USE_IO_URING=0 set for $ns_user in $ns_file"
	ns_bad=$(node_refusing "$ns_user" "$(user_home "$ns_user")")
	if [ "$ns_flag" = yes ]; then
		echo "Node.js's flag: NODE_OPTIONS=--disable-sigusr1 set for $ns_user in $ns_file"
		if [ -n "$ns_bad" ]; then
			echo "WARNING: these Node.js for $ns_user do not accept --disable-sigusr1, so with Guard's NODE_OPTIONS they will not start: $(printf '%s' "$ns_bad" | tr '\n' ' '); run sudo guard-setup.sh node-flag, which takes the flag away, or use Node.js 22.14 or later"
		fi
	else
		echo "Node.js's flag: NODE_OPTIONS not set for $ns_user, since a Node.js found did not accept --disable-sigusr1, so an agent installed by npm is refused its own login: $(printf '%s' "$ns_bad" | tr '\n' ' ')"
	fi
}

cmd_node_flag() {
	preflight
	make_work
	case ${1:-} in
	"") node_flag "${SUDO_USER:-}" ;;
	--remove)
		[ $# -eq 1 ] || usage "node-flag --remove takes nothing more"
		node_flag_remove
		;;
	*) usage "unknown argument $1" ;;
	esac
}

# setup.conf, saying the choices BIND for --bind-tools, AGENT for Guard's
# SSH agent: a developer's user ID, no, or unnamed, and HELPER for the git
# helper; and whether this installer made the decision log's folder, which
# uninstall then removes once empty; one it found is left, since other
# parts of Guard may keep their files there.
write_conf() {
	# The session bus's choice as install or upgrade set it, else as recorded.
	wc_bus=${session_bus:-$(conf_value session_bus 2> /dev/null)}
	# ssh's protection's choice once install has made or put back what it
	# chose, else as recorded, so that the file never names a choice the
	# machine is not set for.
	wc_ssh=${ssh_protection_rec:-$(conf_value ssh_protection 2> /dev/null)}
	# And the remote switch's: the choice, recorded at once, while the unit
	# gives it only from install's last step.
	wc_remote=${remote:-$(conf_value remote 2> /dev/null)}
	# And the exposed switch's, with the listing's interval.
	wc_exposed=${exposed:-$(conf_value exposed 2> /dev/null)}
	wc_interval=${listing_interval:-$(conf_value listing_interval_s 2> /dev/null)}
	# And the sockets as good as root's.
	wc_root=${root_sockets:-$(conf_value root_sockets 2> /dev/null)}
	# And the content switch's, with its handlers' lines.
	wc_content=${content:-$(conf_value content 2> /dev/null)}
	wc_handlers=${handlers-$(conf_value handlers 2> /dev/null)}
	# And the probing tripwire's, with its threshold and window.
	wc_trip=${tripwire:-$(conf_value tripwire 2> /dev/null)}
	wc_trip_n=${tripwire_threshold:-$(conf_value tripwire_threshold 2> /dev/null)}
	wc_trip_s=${tripwire_window:-$(conf_value tripwire_window_s 2> /dev/null)}
	# And the look-alike rule's, a file named like Guard's command put on the PATH.
	wc_lookalike=${path_lookalike:-$(conf_value path_lookalike 2> /dev/null)}
	# And the decision log's level.
	wc_level=${log_level:-$(conf_value log_level 2> /dev/null)}
	# And the analyser's, with its model and its server: a model left empty
	# is a choice of none, so no colon, as the handlers' and the hosts'.
	wc_analyse=${analyse:-$(conf_value analyse 2> /dev/null)}
	wc_a_model=${analyse_model-$(conf_value analyse_model 2> /dev/null)}
	wc_a_user=${analyse_server_user-$(conf_value analyse_server_user 2> /dev/null)}
	wc_a_sha=${analyse_server_sha256-$(conf_value analyse_server_sha256 2> /dev/null)}
	wc_a_set=${analyse_detectors-$(conf_value analyse_detectors 2> /dev/null)}
	# And the analyser's pause: its action, the detectors held, which may be
	# none, so no colon, and its number a day.
	wc_h_action=${analyser_action:-$(conf_value analyser_action 2> /dev/null)}
	wc_h_hold=${analyser_hold-$(conf_value analyser_hold 2> /dev/null)}
	wc_h_per_day=${analyser_per_day:-$(conf_value analyser_per_day 2> /dev/null)}
	# And the records of what happened's (R-044).
	wc_traces=${traces:-$(conf_value traces 2> /dev/null)}
	# And the setting for disguised names and programs.
	wc_disguise=${disguise:-$(conf_value disguise 2> /dev/null)}
	# And the network layer's: what an install or upgrade settled (told for
	# a fresh install, off read from an install before the choice), agents'
	# other destinations and a remote login's told, unless given; its hosts added
	# by network add and remove, which set network_hosts themselves, even to
	# nothing once the last is removed, so no colon here (as handlers').
	wc_network=${network:-$(conf_value network 2> /dev/null)}
	wc_net_agents=${network_agents:-$(conf_value network_agents 2> /dev/null)}
	wc_net_remote=${network_remote:-$(conf_value network_remote 2> /dev/null)}
	wc_net_hosts=${network_hosts-$(conf_value network_hosts 2> /dev/null)}
	# And the display, audio and accessibility servers', told unless given.
	wc_input=${input:-$(conf_value input 2> /dev/null)}
	# And the history writes', told unless given.
	wc_history=${history:-$(conf_value history 2> /dev/null)}
	# And the programs a session runs', told unless given.
	wc_tools=${session_tools:-$(conf_value session_tools 2> /dev/null)}
	# And the devices', capture told and raw refused unless given.
	wc_dev_capture=${device_capture:-$(conf_value device_capture 2> /dev/null)}
	wc_dev_raw=${device_raw:-$(conf_value device_raw 2> /dev/null)}
	# And the volumes': off unless given, their lists kept as recorded where
	# none is given, and cleared by an empty one, so no colon here.
	wc_volumes=${volumes:-$(conf_value volumes 2> /dev/null)}
	wc_volume_list=${volume_list-$(conf_value volume_list 2> /dev/null)}
	wc_volume_own=${volume_own-$(conf_value volume_own 2> /dev/null)}
	# And the machine's own secrets': refused unless given.
	wc_system=${system_secrets:-$(conf_value system_secrets 2> /dev/null)}
	{
		echo "# $MARK_TEXT"
		echo "bind_tools=$1"
		echo "ssh_agent=$2"
		echo "git_helper=$3"
		echo "ssh_protection=${wc_ssh}"
		echo "session_bus=${wc_bus:-told}"
		echo "remote=${wc_remote:-off}"
		echo "exposed=${wc_exposed:-off}"
		echo "root_sockets=${wc_root:-$ROOT_SOCKETS_DEFAULT}"
		echo "listing_interval_s=${wc_interval:-60}"
		echo "content=${wc_content:-off}"
		echo "handlers=${wc_handlers:-}"
		echo "tripwire=${wc_trip:-told}"
		echo "tripwire_threshold=${wc_trip_n:-5}"
		echo "tripwire_window_s=${wc_trip_s:-600}"
		echo "path_lookalike=${wc_lookalike:-refused}"
		echo "log_level=${wc_level:-decisions}"
		echo "analyse=${wc_analyse:-off}"
		echo "analyse_model=${wc_a_model:-}"
		echo "analyse_server_user=${wc_a_user:-}"
		echo "analyse_server_sha256=${wc_a_sha:-}"
		echo "analyse_detectors=${wc_a_set:-}"
		echo "analyser_action=${wc_h_action:-off}"
		echo "analyser_hold=${wc_h_hold:-}"
		echo "analyser_per_day=${wc_h_per_day:-3}"
		echo "traces=${wc_traces:-refused}"
		echo "disguise=${wc_disguise:-told}"
		echo "network=${wc_network:-off}"
		echo "network_agents=${wc_net_agents:-told}"
		echo "network_remote=${wc_net_remote:-told}"
		echo "network_hosts=${wc_net_hosts:-}"
		echo "input=${wc_input:-told}"
		echo "history=${wc_history:-told}"
		echo "session_tools=${wc_tools:-told}"
		echo "device_capture=${wc_dev_capture:-told}"
		echo "device_raw=${wc_dev_raw:-refused}"
		echo "volumes=${wc_volumes:-off}"
		echo "volume_list=${wc_volume_list:-}"
		echo "volume_own=${wc_volume_own:-}"
		for wc_n in $BPF_ASKED; do
			echo "$(bpf_var "$wc_n")=$(bpf_value "$wc_n")"
		done
		echo "system_secrets=${wc_system:-refused}"
		echo "decision_dir_made=${decision_dir_made:-no}"
		echo "bus_account=${bus_account:-}"
	} > "$work/setup.conf"
	put "$work/setup.conf" "$CONF" 644
}

# outside_flags CHOICE [PROXY]: what guardd-linux's unit gives it for the
# session bus: for the choice, --session-bus refused, or nothing for told,
# the default where Guard's bus proxy is not installed;
# and with PROXY yes, the proxy installed, its socket in each account's
# runtime folder, to which the BPF programs then send a session's
# connection to its bus, the real bus refused to sessions whatever the
# choice.
outside_flags() {
	[ "$1" != refused ] || printf ' --session-bus refused'
	[ "${2:-no}" != yes ] || printf ' --bus-proxy %s' "$BUS_PROXY_AT"
}

# remote_flags CHOICE: the remote switch as guardd-linux's unit gives it:
# --remote-sessions told or refused;
# nothing for off, nor for an install from before the choice,
# so that with it off the unit is as before.
remote_flags() {
	case ${1:-off} in told | refused) printf ' --remote-sessions %s' "$1" ;; esac
}

# exposed_flags CHOICE INTERVAL: the exposed switch as guardd-linux's unit
# gives it: --exposed-sessions told or
# refused, with the listing's interval, a minute where none is recorded;
# nothing for off, nor for an install from before the choice,
# so that with it off the unit is as before.
exposed_flags() {
	case ${1:-off} in told | refused) printf ' --exposed-sessions %s --listing-interval-s %s' "$1" "${2:-60}" ;; esac
}

# tripwire_flags SETTING THRESHOLD WINDOW: the probing tripwire as
# guardd-linux's unit gives it: nothing for told
# past 5 different refusals within 600 s, its default, so that the unit
# is as before; --tripwire off alone; else the setting with its threshold
# and window.
tripwire_flags() {
	case ${1:-told}:${2:-5}:${3:-600} in
	told:5:600) ;;
	off:*) printf ' --tripwire off' ;;
	*) printf ' --tripwire %s --tripwire-threshold %s --tripwire-window-s %s' "${1:-told}" "${2:-5}" "${3:-600}" ;;
	esac
}

# log_level_flags LEVEL: the decision log's level as guardd-linux's unit
# gives it: nothing for decisions, its default, so that the unit is as
# before; else the level.
log_level_flags() {
	case ${1:-decisions} in
	decisions) ;;
	*) printf ' --log-level %s' "$1" ;;
	esac
}

# log_level_status UNIT_TEXT RECORDED: the decision log's level as status
# says it, as guardd-linux's unit gives it, decisions where it gives none;
# and where setup.conf records another, that an install or upgrade was cut
# short.
log_level_status() {
	ls_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --log-level \([a-z]*\).*/\1/p' | head -n 1)
	ls_now=${ls_now:-decisions}
	case $ls_now in
	decisions) echo "decision log: decisions, each rule's decision and each session's start; what a session runs and opens is not recorded" ;;
	sessions) echo "decision log: sessions, which adds each program a session runs; the log grows with what sessions do, which has not been measured on Linux" ;;
	*) echo "decision log: $ls_now, which adds each program a session runs, each file it opens under a home folder or in a listed system place, and each file it creates outside build folders; the log grows with what sessions do, which has not been measured on Linux" ;;
	esac
	[ "${2:-decisions}" = "$ls_now" ] || echo "decision log: setup.conf records ${2:-decisions}, but guardd-linux's unit gives $ls_now, so an install or upgrade was cut short; run it again"
}

# analyser_detector_ok NAME: yes for one of the twelve detectors, the reason
# ids guardd-linux takes for --analyser-hold, else no.
analyser_detector_ok() {
	for ad_d in $ANALYSE_DETECTORS; do
		if [ "$ad_d" = "${1:-}" ]; then
			echo yes
			return
		fi
	done
	echo no
}

# analyser_per_day_ok N: yes for a whole number of pauses a day from 1 to 24,
# as guardd-linux takes --analyser-per-day, else no; a leading zero is not
# one this installer takes.
analyser_per_day_ok() {
	case ${1:-} in
	'' | *[!0-9]* | 0*) echo no ;;
	*) if [ "${#1}" -le 2 ] && [ "$1" -le 24 ]; then echo yes; else echo no; fi ;;
	esac
}

# analyser_problem ACTION HOLD PER_DAY: nothing where guardd-linux takes the
# analyser's pause as these give it, ACTION being off, told or paused, else
# why not, by its own checks: each detector one it has and named once; 1 to 24
# a day; and a list where the action is told or paused and none where it is
# off.
analyser_problem() {
	ap_seen=" "
	for ap_d in ${2:-}; do
		if [ "$ap_d" = "$OUTSIDE_DETECTOR" ]; then
			echo "$ap_d watches what runs outside every session, so no session can be paused for it; it is off or shadow, by --analyse-detector"
			return
		fi
		if [ "$(analyser_detector_ok "$ap_d")" != yes ]; then
			echo "$ap_d is not a detector Guard has; they are $(printf '%s' "$ANALYSE_DETECTORS" | sed 's/ /, /g')"
			return
		fi
		case $ap_seen in
		*" $ap_d "*)
			echo "the detector $ap_d is named twice"
			return
			;;
		esac
		ap_seen="$ap_seen$ap_d "
	done
	if [ "$(analyser_per_day_ok "${3-}")" != yes ]; then
		echo "the analyser's pauses a day are a whole number from 1 to 24, not ${3-}"
		return
	fi
	case $1:${2:-} in
	off:) ;;
	off:*) echo "with the analyser's action off no detector is held" ;;
	*:) echo "with the analyser's action $1 at least one detector must be held" ;;
	esac
}

# analyser_names LIST: the detectors of a space-separated LIST as prose,
# a, b and c.
analyser_names() {
	printf '%s\n' "${1:-}" | awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i == 1 ? "" : (i == NF ? " and " : ", ")), $i }'
}

# analyser_pause_words ACTION HOLD PER_DAY: the analyser's pause in a few
# words, off, or the action with its detectors and its budget.
analyser_pause_words() {
	case ${1:-off} in
	off) printf off ;;
	*) printf '%s for %s, at most %s a day and %s in an hour' "$1" "$(analyser_names "${2:-}")" "${3:-3}" "$ANALYSER_PER_HOUR" ;;
	esac
}

# analyser_flags ACTION HOLD PER_DAY: the analyser's pause as guardd-linux's
# unit gives it: nothing for off, its default, so that the unit is as before;
# else the action, each detector held in the order given, and the number a
# day.
analyser_flags() {
	case ${1:-off} in
	told | paused)
		printf ' --analyser-action %s' "$1"
		for af_d in ${2:-}; do printf ' --analyser-hold %s' "$af_d"; done
		printf ' --analyser-per-day %s' "${3:-3}"
		;;
	esac
}

# analyser_hold_on_text ACTION HOLD PER_DAY ANALYSE: what install says of the
# analyser's pause once it is told or paused, and whether the analyser, which
# asks for it, is installed.
analyser_hold_on_text() {
	printf 'the analyser'"'"'s pause: %s' "$(analyser_pause_words "$1" "$2" "$3")"
	case $1 in
	told) printf ': guardd-linux answers a request of the analyser'"'"'s for one of them as one that would have paused, says so in its own line, and stops nothing' ;;
	paused) printf ': guardd-linux pauses the one session such a request names, as the probing tripwire does, never ends one, and sudo guard tripwire resume SESSION, outside every session, continues it' ;;
	esac
	[ "${4:-off}" = on ] || printf '; the analyser is not installed here, so a request can come only from one made by hand'
	printf '\n'
}

# analyser_hold_status UNIT_TEXT ACTION HOLD PER_DAY ANALYSE: the analyser's
# pause as status says it, as guardd-linux's unit gives it, off where it
# gives none, and whether the analyser is installed, as setup.conf records it
# (ANALYSE, on or off); and where setup.conf records another pause, that an
# install or upgrade was cut short.
analyser_hold_status() {
	ah_line=$(printf '%s\n' "$1" | sed -n 's/^ExecStart=//p' | head -n 1)
	ah_now=$(printf '%s\n' "$ah_line" | sed -n 's/.* --analyser-action \([^ ]*\).*/\1/p')
	ah_now=${ah_now:-off}
	ah_list=$(printf '%s\n' "$ah_line" | grep -o -e '--analyser-hold [a-z_]*' | sed 's/^--analyser-hold //' | tr '\n' ' ' | sed 's/ $//')
	ah_per=$(printf '%s\n' "$ah_line" | sed -n 's/.* --analyser-per-day \([0-9]*\).*/\1/p')
	ah_per=${ah_per:-3}
	ah_there=installed
	[ "${5:-off}" = on ] || ah_there="not installed, so a request can come only from one made by hand"
	case $ah_now in
	off) echo "analyser hold: off, so guardd-linux refuses a request of the analyser's that a session be paused; the analyser is $ah_there" ;;
	told) echo "analyser hold: $(analyser_pause_words told "$ah_list" "$ah_per"): a request of the analyser's for one of them is answered as one that would have paused, and nothing is stopped; the analyser is $ah_there" ;;
	paused) echo "analyser hold: $(analyser_pause_words paused "$ah_list" "$ah_per"): a request of the analyser's for one of them pauses the session, as the probing tripwire does, and sudo guard tripwire resume SESSION continues it; the analyser is $ah_there" ;;
	*) echo "analyser hold: NOTE: guardd-linux's unit gives the action $ah_now, which is not off, told or paused; install again with --analyser-action" ;;
	esac
	if [ "${2:-off}" != "$ah_now" ] || { [ "$ah_now" != off ] && { [ "${3:-}" != "$ah_list" ] || [ "${4:-3}" != "$ah_per" ]; }; }; then
		echo "analyser hold: setup.conf records $(analyser_pause_words "${2:-off}" "${3:-}" "${4:-3}"), but guardd-linux's unit gives $(analyser_pause_words "$ah_now" "$ah_list" "$ah_per"), so an install or upgrade was cut short; run it again"
	fi
}

# tripwire_threshold_ok N: yes for a whole number of refusals from 1 to 64,
# as guardd-linux takes --tripwire-threshold, else no.
tripwire_threshold_ok() {
	case ${1:-} in
	'' | *[!0-9]*) echo no ;;
	*) if [ "${#1}" -le 2 ] && [ "$1" -ge 1 ] && [ "$1" -le 64 ]; then echo yes; else echo no; fi ;;
	esac
}

# input_flags CHOICE: R-035's setting as guardd-linux's unit gives it:
# --input off or refused; nothing for told, its default, nor for an install
# from before the choice, so that with it told the unit is as before.
input_flags() {
	case ${1:-told} in off | refused) printf ' --input %s' "$1" ;; esac
}

# input_status UNIT_TEXT RECORDED: R-035's setting as status says it, as
# guardd-linux's unit gives it, told where it gives none; and where
# setup.conf records another, that an install or upgrade was cut short.
input_status() {
	is_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --input \([a-z]*\).*/\1/p' | head -n 1)
	is_now=${is_now:-told}
	case $is_now in
	off) echo "input: off, so a session's connection to a display, audio or accessibility server is not judged" ;;
	told) echo "input: told, so a session's connection to a display, audio or accessibility server is let through and told" ;;
	*) echo "input: $is_now, so a session's connection to a display, audio or accessibility server is refused" ;;
	esac
	[ "${2:-told}" = "$is_now" ] || echo "input: setup.conf records ${2:-told}, but guardd-linux's unit gives $is_now, so an install or upgrade was cut short; run it again"
}

# history_flags CHOICE: R-100's setting as guardd-linux's unit gives it:
# --history off; nothing for told, its default, nor for an install from
# before the choice, so that with it told the unit is as before.
history_flags() {
	case ${1:-told} in off) printf ' --history off' ;; esac
}

# history_status UNIT_TEXT RECORDED: R-100's setting as status says it, as
# guardd-linux's unit gives it, told where it gives none; and where
# setup.conf records another, that an install or upgrade was cut short. The
# records of what happened (R-044) judge a history in /home or /root first,
# whatever the unit's --traces, off aside, so with it refused or told the
# tell for each file is made only for a history in another home.
history_status() {
	hs_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --history \([a-z]*\).*/\1/p' | head -n 1)
	hs_now=${hs_now:-told}
	hs_traces=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --traces \([a-z]*\).*/\1/p' | head -n 1)
	hs_traces=${hs_traces:-refused}
	case $hs_now in
	off) echo "history: off, so a session's write to the history a shell or a command keeps is not told" ;;
	*) case $hs_traces in
		off) echo "history: $hs_now, so a session's write to the history a shell or a command keeps is let through and told once for each file" ;;
		told) echo "history: $hs_now, but traces (R-044) is told, so a session's write to the history a shell or a command keeps in /home or /root is let through and told by it, and this tell is made only for a history in another home" ;;
		*) echo "history: $hs_now, but traces (R-044) is $hs_traces, so a session's write to the history a shell or a command keeps in /home or /root is refused by it, and this tell is made only for a history in another home" ;;
		esac ;;
	esac
	[ "${2:-told}" = "$hs_now" ] || echo "history: setup.conf records ${2:-told}, but guardd-linux's unit gives $hs_now, so an install or upgrade was cut short; run it again"
}

# system_secrets_flags CHOICE: R-101's setting as guardd-linux's unit gives
# it: --system-secrets off or told; nothing for refused, its default, nor
# for an install from before the choice, so that with it refused the unit is
# as before.
system_secrets_flags() {
	case ${1:-refused} in off | told) printf ' --system-secrets %s' "$1" ;; esac
}

# system_secrets_status UNIT_TEXT RECORDED: R-101's setting as status says
# it, as guardd-linux's unit gives it, refused where it gives none; and
# where setup.conf records another, that an install or upgrade was cut
# short.
system_secrets_status() {
	ss_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --system-secrets \([a-z]*\).*/\1/p' | head -n 1)
	ss_now=${ss_now:-refused}
	case $ss_now in
	off) echo "system secrets: off, so a session's open of a file that holds the machine's own secrets is not judged" ;;
	told) echo "system secrets: told, so a session's open of a file that holds the machine's own secrets is let through and told" ;;
	*) echo "system secrets: $ss_now, so a session's open of a key the machine keeps is refused, and of a password file told" ;;
	esac
	[ "${2:-refused}" = "$ss_now" ] || echo "system secrets: setup.conf records ${2:-refused}, but guardd-linux's unit gives $ss_now, so an install or upgrade was cut short; run it again"
}

# tools_flags CHOICE: R-103's setting as guardd-linux's unit gives it:
# --session-tools off; nothing for told, its default, nor for an install
# from before the choice, so that with it told the unit is as before.
tools_flags() {
	case ${1:-told} in off) printf ' --session-tools off' ;; esac
}

# devices_flags CAPTURE RAW: R-102's two settings as guardd-linux's unit gives
# them, each only where it is not the daemon's own default, capture told and
# raw refused, so that with both as they are the unit is as before.
devices_flags() {
	case ${1:-told} in off | refused) printf ' --device-capture %s' "$1" ;; esac
	case ${2:-refused} in off | told) printf ' --device-raw %s' "$2" ;; esac
}

# devices_status UNIT_TEXT CAPTURE RAW: R-102's two settings as status says
# them, as guardd-linux's unit gives them, the defaults where it gives none;
# and where setup.conf records another, that an install or upgrade was cut
# short.
devices_status() {
	ds_cap=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --device-capture \([a-z]*\).*/\1/p' | head -n 1)
	ds_raw=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --device-raw \([a-z]*\).*/\1/p' | head -n 1)
	ds_cap=${ds_cap:-told}
	ds_raw=${ds_raw:-refused}
	echo "devices: a session's open of an input, video, sound or framebuffer device is $ds_cap, and of a disk device or kernel memory $ds_raw (a write refused and a read told where refused)"
	[ "${2:-told}" = "$ds_cap" ] || echo "devices: setup.conf records ${2:-told} for capture, but guardd-linux's unit gives $ds_cap, so an install or upgrade was cut short; run it again"
	[ "${3:-refused}" = "$ds_raw" ] || echo "devices: setup.conf records ${3:-refused} for raw, but guardd-linux's unit gives $ds_raw, so an install or upgrade was cut short; run it again"
}

# tools_status UNIT_TEXT RECORDED: R-103's setting as status says it, as
# guardd-linux's unit gives it, told where it gives none; and where
# setup.conf records another, that an install or upgrade was cut short.
tools_status() {
	ts_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --session-tools \([a-z]*\).*/\1/p' | head -n 1)
	ts_now=${ts_now:-told}
	case $ts_now in
	off) echo "session-tools: off, so a session's run of a program named by its file is not told" ;;
	*) echo "session-tools: $ts_now, so a session's first run of each program of a named kind is let through and told, never refused" ;;
	esac
	[ "${2:-told}" = "$ts_now" ] || echo "session-tools: setup.conf records ${2:-told}, but guardd-linux's unit gives $ts_now, so an install or upgrade was cut short; run it again"
}

# volume_mount_ok PATH: yes where PATH is a mount point guardd-linux's
# --volume and --volume-own take and neither a unit's command line nor
# setup.conf would read otherwise: absolute, of letters, digits and . _ + -
# @ : , = / alone, no trailing / and no empty, . or .. folder, and at most
# 4095 bytes; else no. A mount point with a space or another character is
# named by a drop-in of the unit, which this installer never writes.
volume_mount_ok() {
	case ${1:-} in
	'' | *[!A-Za-z0-9._+@:,=/-]*) echo no; return ;;
	/*) ;;
	*) echo no; return ;;
	esac
	case $1 in
	/ | */ | *//* | */./* | */../* | */. | */..) echo no; return ;;
	esac
	if [ "${#1}" -le 4095 ]; then echo yes; else echo no; fi
}

# volume_list_ok LIST: yes where LIST, mount points a space between each,
# holds at most 64, each one volume_mount_ok takes, none twice; else no.
volume_list_ok() {
	vl_n=0
	for vl_p in ${1:-}; do
		[ "$(volume_mount_ok "$vl_p")" = yes ] || { echo no; return; }
		vl_n=$((vl_n + 1))
	done
	[ "$vl_n" -le 64 ] || { echo no; return; }
	if [ -n "$(printf '%s\n' ${1:-} | sort | uniq -d)" ]; then echo no; else echo yes; fi
}

# volume_overlap LIST OWN: the first mount point both lists name, if any.
volume_overlap() {
	for vo_p in ${1:-}; do
		case " ${2:-} " in *" $vo_p "*) echo "$vo_p"; return ;; esac
	done
}

# home_volume HOME: the mount point of the file system HOME is on, or nothing
# if that is the root's, HOME is not there, or the point is no path a list
# can hold.
home_volume() {
	[ -n "$1" ] && hv_p=$(stat -L -c %m -- "$1" 2> /dev/null) && [ "$(volume_mount_ok "$hv_p")" = yes ] || return 0
	echo "$hv_p"
}

# volumes_flags SETTING LIST OWN: R-036's setting as guardd-linux's unit
# gives it: --volumes told, with --volume and --volume-own for each mount
# point of the lists, or --volumes off, which must be said, since the
# daemon's own default is told; off for any word that is none of them, never
# a flag the daemon would refuse.
volumes_flags() {
	case ${1:-off} in
	told)
		printf ' --volumes told'
		for vf_p in ${2:-}; do printf ' --volume %s' "$vf_p"; done
		for vf_p in ${3:-}; do printf ' --volume-own %s' "$vf_p"; done
		;;
	*) printf ' --volumes off' ;;
	esac
}

# volumes_status UNIT_TEXT RECORDED: R-036's setting as status says it, as
# guardd-linux's unit gives it, with the mount points it names; a unit that
# gives none as the daemon's own default, told, which an upgrade makes off;
# and where setup.conf records another, that an install or upgrade was cut
# short.
volumes_status() {
	vs_exec=$(printf '%s
' "$1" | grep '^ExecStart=' | head -n 1)
	vs_flag=$(printf '%s\n' "$vs_exec" | sed -n 's/^ExecStart=.* --volumes \([a-z]*\).*/\1/p' | head -n 1)
	vs_list=$(printf '%s\n' "$vs_exec" | tr ' ' '\n' | sed -n '/^--volume$/{n;p;}' | tr '\n' ' ')
	vs_own=$(printf '%s\n' "$vs_exec" | tr ' ' '\n' | sed -n '/^--volume-own$/{n;p;}' | tr '\n' ' ')
	vs_named=""
	[ -z "$vs_list" ] || vs_named="$vs_named; named removable: ${vs_list% }"
	[ -z "$vs_own" ] || vs_named="$vs_named; named as the developer's own, never judged: ${vs_own% }"
	case $vs_flag in
	off) echo "volumes: off, so a session's use of a removable disk or a share is not judged; guard-setup.sh install --volumes told tells it" ;;
	told) echo "volumes: told, so a session's first write to, and first open of a file on, a removable disk or a share outside its project is let through and told, never refused$vs_named" ;;
	'') echo "volumes: told, guardd-linux's own default, since this unit gives no --volumes (an install from before the choice); upgrade writes off" ;;
	*) echo "volumes: $vs_flag, which guardd-linux does not take" ;;
	esac
	if [ -n "$vs_flag" ] && [ "${2:-off}" != "$vs_flag" ]; then
		echo "volumes: setup.conf records ${2:-off}, but guardd-linux's unit gives $vs_flag, so an install or upgrade was cut short; run it again"
	elif [ -z "$vs_flag" ] && [ -n "${2:-}" ]; then
		echo "volumes: setup.conf records $2, but guardd-linux's unit gives none, so an install or upgrade was cut short; run it again"
	fi
}

# The BPF programs of Guard's that load only when asked for, each off by
# default, as guardd-linux's option of the same name, written once here and
# applied to each name: BPF_ASKED lists them, each kept as a variable
# bpf_NAME (a hyphen a low line) that install or upgrade settles and a line
# bpf_NAME=WORD of setup.conf, and given to guardd-linux's unit as --NAME WORD
# only when it is not off.
BPF_ASKED="attach signals guard-files guard-signals exec-by-fd hidden-attributes trace-programs"

# bpf_words NAME: the words NAME takes, as guardd-linux takes them: a program
# that only tells is never offered refused.
bpf_words() {
	case $1 in
	hidden-attributes) echo "off told" ;;
	*) echo "off told refused" ;;
	esac
}

# bpf_words_said NAME: the same as a message gives them.
bpf_words_said() {
	case $1 in
	hidden-attributes) echo "off or told" ;;
	*) echo "off, told or refused" ;;
	esac
}

# bpf_var NAME: the variable, and the record's key, for NAME.
bpf_var() { printf 'bpf_%s' "$(printf '%s' "$1" | tr - _)"; }

# bpf_value NAME: what install or upgrade has settled for NAME, else what
# setup.conf records, else off.
bpf_value() {
	bv_k=$(bpf_var "$1")
	eval "bv_v=\${$bv_k:-}"
	[ -n "$bv_v" ] || bv_v=$(conf_value "$bv_k" 2> /dev/null)
	printf '%s' "${bv_v:-off}"
}

# bpf_set NAME WORD: NAME settled to WORD, which must be one NAME takes.
bpf_set() {
	case " $(bpf_words "$1") " in *" $2 "*) ;; *) return 1 ;; esac
	eval "$(bpf_var "$1")=\$2"
}

# bpf_init: no program given yet.
bpf_init() {
	for bi_n in $BPF_ASKED; do eval "$(bpf_var "$bi_n")="; done
}

# bpf_settle: each program as given, else as recorded, else off, the recorded
# word checked as an option would be.
bpf_settle() {
	for bs_n in $BPF_ASKED; do
		bs_k=$(bpf_var "$bs_n")
		eval "bs_v=\${$bs_k:-}"
		[ -n "$bs_v" ] || bs_v=$(conf_value "$bs_k" 2> /dev/null)
		bs_v=${bs_v:-off}
		bpf_set "$bs_n" "$bs_v" || die "$CONF records $bs_v for --$bs_n, which takes $(bpf_words_said "$bs_n")"
	done
}

# RULE_SETTINGS: each rule's setting an install keeps as recorded, as
# NAME:DEFAULT:WORD,WORD..., NAME being the variable and, with its _ made -,
# the option, DEFAULT what it is where none is given or recorded and the words
# the setting takes.
RULE_SETTINGS="traces:refused:off,told,refused disguise:told:off,told input:told:off,told,refused history:told:off,told session_tools:told:off,told device_capture:told:off,told,refused device_raw:refused:off,told,refused system_secrets:refused:off,told,refused path_lookalike:refused:off,told,refused"

# SWITCH_SETTINGS: the same of each other setting that is one word.
SWITCH_SETTINGS="bind_tools:no:yes,no ssh_protection:yes:yes,no git_helper:yes:yes,no session_bus:told:told,refused tripwire:told:off,told,paused,stopped network_agents:told:told,refused network_remote:told:off,told,refused"

# on_or_off NAME WORD: NAME, which an option and its --no- opposite set, set to
# WORD, yes or no.
on_or_off() {
	eval "oo_had=\$$1"
	oo_opt=$(printf '%s' "$1" | tr _ -)
	case $oo_had in '' | "$2") ;; *) usage "--$oo_opt and --no-$oo_opt ask for opposite things" ;; esac
	eval "$1=\$2"
}

# rules_settle: each of both lists as given, else as recorded, else its
# default; a recorded word the setting does not take is refused, as an upgrade
# refuses it.
rules_settle() {
	for rs_item in $RULE_SETTINGS $SWITCH_SETTINGS; do
		rs_name=${rs_item%%:*}
		rs_rest=${rs_item#*:}
		rs_default=${rs_rest%%:*}
		rs_words=$(printf '%s' "${rs_rest#*:}" | tr ',' ' ')
		eval "rs_v=\${$rs_name:-}"
		[ -n "$rs_v" ] || rs_v=$(conf_value "$rs_name" 2> /dev/null)
		rs_v=${rs_v:-$rs_default}
		case " $rs_words " in
		*" $rs_v "*) ;;
		*) die "$CONF records $rs_v for --$(printf '%s' "$rs_name" | tr _ -), which takes $rs_words" ;;
		esac
		eval "$rs_name=\$rs_v"
	done
}

# unusual_settings: each setting setup.conf records that a first install from
# these programs would not make, as the option that gives it, a line each.
unusual_settings() {
	[ -f "$CONF" ] || return 0
	us_analyse=off
	[ ! -f "$programs/guard-analyse" ] || us_analyse=on
	us_level=decisions
	us_detectors=""
	[ "$(conf_value analyse)" != on ] || us_level=sessions us_detectors=discovery_burst=told
	us_own=$(home_volume "$(user_home "${developer:-${SUDO_USER:-}}")")
	for us_item in $RULE_SETTINGS $SWITCH_SETTINGS ssh_agent:: remote:$REMOTE_DEFAULT: exposed:$EXPOSED_DEFAULT: listing_interval_s:60: root_sockets:$ROOT_SOCKETS_DEFAULT: content:off: handlers:: \
		tripwire_threshold:5: tripwire_window_s:600: network:told: volumes:told: volume_list:: "volume_own:$us_own:" log_level:$us_level: \
		analyse:$us_analyse: analyse_model:: analyse_detectors:$us_detectors: analyser_action:off: analyser_hold:: analyser_per_day:3: \
		$(for us_n in $BPF_ASKED; do echo "$(bpf_var "$us_n"):off:"; done); do
		us_k=${us_item%%:*}
		us_rest=${us_item#*:}
		us_v=$(conf_value "$us_k")
		[ -n "$us_v" ] && [ "$us_v" != "${us_rest%%:*}" ] || continue
		case $us_k in
		ssh_agent) [ "$us_v" = no ] || continue ;;
		remote | exposed | content) us_k=$us_k-sessions ;;
		handlers) us_k=handler ;;
		volume_list) us_k=volume ;;
		analyse_detectors) us_k=analyse-detector ;;
		bpf_*) us_k=${us_k#bpf_} ;;
		esac
		us_k=$(printf '%s' "$us_k" | tr _ -)
		case $us_v in
		yes) echo "--$us_k" ;;
		no) echo "--no-$us_k" ;;
		*) for us_one in $us_v; do echo "--$us_k $us_one"; done ;;
		esac
	done
	for us_one in $(conf_value network_hosts); do echo "network add $us_one"; done
	! grep -q '^  "on": true' "$REGISTER" 2> /dev/null || echo "--canaries"
}

# unusual_kept BEFORE: what an install or upgrade says at its end of those
# BEFORE holds, from unusual_settings, that are so still.
unusual_kept() {
	uk_all=$(unusual_settings | while IFS= read -r uk_line; do
		! printf '%s\n' "$1" | grep -q -x -F -e "$uk_line" || printf '%s, ' "$uk_line"
	done)
	[ -n "$uk_all" ] || return 0
	echo "Kept from before, and not the usual setting: ${uk_all%, }."
	echo "For the usual settings throughout, take Guard off, which deletes its logs and exceptions, then install it again."
}

# bpf_flags: guardd-linux's unit's flag for each program that is on, nothing
# for one that is off, which the daemon's own default is.
bpf_flags() {
	for bf_n in $BPF_ASKED; do
		bf_v=$(bpf_value "$bf_n")
		[ "$bf_v" = off ] || printf ' --%s %s' "$bf_n" "$bf_v"
	done
}

# bpf_what NAME: what the program judges, in words that follow "a session's".
bpf_what() {
	case $1 in
	attach) echo "attach to a process outside it, by ptrace, /proc/PID/mem, process_vm_readv, process_vm_writev and pidfd_getfd (R-033)" ;;
	signals) echo "signal that makes a process outside it dump its memory (R-033)" ;;
	guard-files) echo "rename, removal and change of mode, owner or size of Guard's own files (R-008)" ;;
	guard-signals) echo "signal to one of Guard's own programs (R-008)" ;;
	exec-by-fd) echo "run of a program from an open file (R-046)" ;;
	hidden-attributes) echo "set of a user. file attribute of 256 bytes or more (R-046)" ;;
	trace-programs) echo "change to a record of what happened, its times named, its mode, owner or size (R-044)" ;;
	esac
}

# bpf_text NAME WORD: what WORD makes of the program, for the install's last
# word and for status.
bpf_text() {
	case $2 in
	off) echo "a session's $(bpf_what "$1") is not judged by Guard's BPF program; off, as by default, until the program has run in a test machine" ;;
	told) echo "a session's $(bpf_what "$1") is let through and told, not refused" ;;
	refused) echo "a session's $(bpf_what "$1") is refused" ;;
	*) echo "$2, which guardd-linux does not take" ;;
	esac
}

# bpf_say: the install's last word on each program that is on.
bpf_say() {
	for bsa_n in $BPF_ASKED; do
		bsa_v=$(bpf_value "$bsa_n")
		[ "$bsa_v" = off ] || say "BPF program --$bsa_n $bsa_v: $(bpf_text "$bsa_n" "$bsa_v")"
	done
}

# bpf_status UNIT_TEXT: each program as status says it, as guardd-linux's unit
# gives it, and where setup.conf records another word, that an install or
# upgrade was cut short.
bpf_status() {
	bst_exec=$(printf '%s\n' "$1" | grep '^ExecStart=' | head -n 1)
	for bst_n in $BPF_ASKED; do
		bst_now=$(printf '%s\n' "$bst_exec" | sed -n "s/^ExecStart=.* --$bst_n \([a-z]*\).*/\1/p" | head -n 1)
		bst_now=${bst_now:-off}
		bst_rec=$(conf_value "$(bpf_var "$bst_n")" 2> /dev/null)
		echo "BPF program --$bst_n: $bst_now: $(bpf_text "$bst_n" "$bst_now")"
		[ "${bst_rec:-off}" = "$bst_now" ] || echo "BPF program --$bst_n: setup.conf records ${bst_rec:-off}, but guardd-linux's unit gives $bst_now, so an install or upgrade was cut short; run it again"
	done
}

# tripwire_status UNIT_TEXT RECORDED: the probing tripwire as status says
# it, as guardd-linux's unit gives it, told past 5 within 600 s where it
# gives none; and where setup.conf records another setting, that an
# install or upgrade was cut short.
tripwire_status() {
	ts_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --tripwire \([a-z]*\).*/\1/p' | head -n 1)
	ts_now=${ts_now:-told}
	ts_n=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --tripwire-threshold \([0-9]*\).*/\1/p' | head -n 1)
	ts_s=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --tripwire-window-s \([0-9]*\).*/\1/p' | head -n 1)
	case $ts_now in
	off) echo "tripwire: off, so no session's refusals are counted" ;;
	told) echo "tripwire: told, past ${ts_n:-5} different refusals of a session within ${ts_s:-600} s, in the journal, the decision log and to guard; guard tripwire lists the sessions tripped" ;;
	*) echo "tripwire: $ts_now, past ${ts_n:-5} different refusals of a session within ${ts_s:-600} s, its processes $ts_now and the developer told; sudo guard tripwire resume SESSION continues one paused" ;;
	esac
	[ "${2:-told}" = "$ts_now" ] || echo "tripwire: setup.conf records ${2:-told}, but guardd-linux's unit gives $ts_now, so an install or upgrade was cut short; run it again"
}

# lookalike_flags SETTING: the look-alike rule as guardd-linux's unit gives
# it: nothing for refused, its default and the setting of an install from
# before the choice, so that with it the unit is as before; else
# --path-lookalike told or off.
lookalike_flags() {
	case "${1:-refused}" in
	refused) ;;
	*) printf ' --path-lookalike %s' "$1" ;;
	esac
}

# path_lookalike_status UNIT_TEXT RECORDED: the look-alike rule as status
# says it, as guardd-linux's unit gives it, refused where it gives none; and
# where setup.conf records another setting, that an install or upgrade was
# cut short.
path_lookalike_status() {
	pl_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --path-lookalike \([a-z]*\).*/\1/p' | head -n 1)
	pl_now=${pl_now:-refused}
	case $pl_now in
	off) echo "path lookalike: off, so a file named guard put in a folder on the PATH is left to R-013 alone" ;;
	told) echo "path lookalike: told, so a file named guard put in a folder on the PATH is let through and told once for each session and folder where R-013 does not refuse it" ;;
	*) echo "path lookalike: refused, so a file named guard put in a folder on the PATH that R-013 names is refused to a session of any kind" ;;
	esac
	[ "${2:-refused}" = "$pl_now" ] || echo "path lookalike: setup.conf records ${2:-refused}, but guardd-linux's unit gives $pl_now, so an install or upgrade was cut short; run it again"
}

# traces_flags SETTING: the records of what happened (R-044) as guardd-linux's
# unit gives them: nothing for refused, its default, nor for an install from
# before the choice, so that the unit is as before; else the setting.
traces_flags() {
	case ${1:-refused} in told | off) printf ' --traces %s' "$1" ;; esac
}

# traces_status UNIT_TEXT RECORDED: R-044 as status says it, as guardd-linux's
# unit gives it, refused where it gives none; and where setup.conf records
# another setting, that an install or upgrade was cut short.
traces_status() {
	tr_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --traces \([a-z]*\).*/\1/p' | head -n 1)
	tr_now=${tr_now:-refused}
	case $tr_now in
	off) echo "traces: off, so a session's write of a record of what happened, a history, a log or a mail store, is not refused, nor its removal told" ;;
	told) echo "traces: told, so a session's write of a record of what happened is let through and told, and its removal is told" ;;
	*) echo "traces: $tr_now, so a session's write of a record of what happened, a history, a log or a mail store, is refused, and its removal is told" ;;
	esac
	[ "${2:-refused}" = "$tr_now" ] || echo "traces: setup.conf records ${2:-refused}, but guardd-linux's unit gives $tr_now, so an install or upgrade was cut short; run it again"
}

# disguise_flags SETTING: the disguised-name setting as guardd-linux's unit
# gives it: nothing for told, its default and an install from before it, so
# that the unit is as before; --disguise off for off.
disguise_flags() {
	case ${1:-told} in
	off) printf ' --disguise off' ;;
	esac
}

# disguise_status UNIT_TEXT RECORDED: the setting as status says it, as
# guardd-linux's unit gives it, told where it gives none; and where
# setup.conf records another, that an install or upgrade was cut short.
disguise_status() {
	ds_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --disguise \([a-z]*\).*/\1/p' | head -n 1)
	ds_now=${ds_now:-told}
	case $ds_now in
	off) echo "disguise: off, so no disguised name or program is told" ;;
	*) echo "disguise: told, never refused: a session's name or program made to look like something else is let through and recorded" ;;
	esac
	[ "${2:-told}" = "$ds_now" ] || echo "disguise: setup.conf records ${2:-told}, but guardd-linux's unit gives $ds_now, so an install or upgrade was cut short; run it again"
}

# listing_interval_ok N: yes for a whole number of seconds from 1 to 86400,
# as guardd-linux takes --listing-interval-s, else no.
listing_interval_ok() {
	case ${1:-} in
	'' | *[!0-9]*) echo no ;;
	*) if [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 86400 ]; then echo yes; else echo no; fi ;;
	esac
}

# exposed_listing_alone: guardd-linux's own word, in its journal since its
# last start, that listeners are marked by the listing alone, as it says
# where its BPF programs, or the exposed one, do not run; nothing if it
# said none.
exposed_listing_alone() {
	el_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	[ -n "$el_inv" ] || return 0
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$el_inv" 2> /dev/null | grep -F "LISTENERS ARE MARKED BY THE LISTING ALONE" | head -n 1
}

# exposed_on_text CHOICE INTERVAL: what the switch on at CHOICE makes of
# what listens, for the install's last word.
exposed_on_text() {
	eo_told=""
	[ "$1" != told ] || eo_told="; told: a refusal there is let through and told, but those of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038, which stay refusals"
	echo "listeners' children: $1: what a process listening beyond loopback starts that is not its own code is a session of its own now, each listener marked as it listens and by a listing every ${2:-60} s; a development server's shells and compilers, a notebook's kernels and a terminal a server beyond loopback serves are sessions, where sudo, polkit's requests and any change to Guard are refused$eo_told"
}

# exposed_status UNIT_TEXT RECORDED [WORD]: the exposed switch as status says
# it, as guardd-linux's unit gives it, or, where guardd-linux's start said
# WORD (exposed_listing_alone), that listeners are marked by the listing
# alone and why; and where setup.conf records another choice, that an
# install or upgrade was cut short.
exposed_status() {
	es_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --exposed-sessions \([a-z]*\).*/\1/p' | head -n 1)
	es_now=${es_now:-off}
	es_every=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --listing-interval-s \([0-9]*\).*/\1/p' | head -n 1)
	es_default=""
	[ "$es_now" != "$EXPOSED_DEFAULT" ] || es_default=", the default"
	case $es_now in
	off) echo "listeners' children: off, so what a process listening beyond loopback starts is the developer's, in no session; install's default is $EXPOSED_DEFAULT" ;;
	*)
		if [ -n "${3:-}" ]; then
			echo "listeners' children: $es_now, but guardd-linux says $3"
		else
			echo "listeners' children: $es_now$es_default, each listener marked as it listens and by a listing every ${es_every:-60} s, so what one starts that is not its own code is a session of its own, refused sudo, polkit's requests and any change to Guard"
		fi
		;;
	esac
	[ "${2:-off}" = "$es_now" ] || echo "listeners' children: setup.conf records ${2:-off}, but guardd-linux's unit gives $es_now, so an install or upgrade was cut short; run it again"
}

# root_sockets_flags CHOICE: --root-sockets as guardd-linux's unit gives it:
# scripts or all; nothing for told, the default, nor for an install from
# before the choice, so that with it told the unit is as before.
root_sockets_flags() {
	case ${1:-told} in scripts | all) printf ' --root-sockets %s' "$1" ;; esac
}

# root_sockets_text CHOICE: what CHOICE makes of a session's connection to a
# socket as good as root, for the install's last word and for status.
root_sockets_text() {
	case ${1:-told} in
	scripts) echo "sockets as good as root: scripts: a connection to one is refused to an install or build script's session, wherever it runs, and to an exposed or a content session where those are on; it is told, not refused, to every other, a coding agent's among them, so one of those can become root through it; --root-sockets all refuses it to every session" ;;
	all) echo "sockets as good as root: all: a connection to one, and to a container engine's own socket, is refused to every session, a coding agent's among them, which loses docker, podman, lxc and incus until this is changed; you, and whatever runs outside every session, are never refused" ;;
	*) echo "sockets as good as root: told, the default: a connection to one is refused to an exposed or a content session where those are on, and told, not refused, to every other, so a session can become root through it; --root-sockets scripts refuses it to an install or build script's session, and all to every session" ;;
	esac
}

# root_sockets_status UNIT_TEXT RECORDED: the setting as status says it, as
# guardd-linux's unit gives it; and where setup.conf records another choice,
# that an install or upgrade was cut short.
root_sockets_status() {
	rss_now=$(printf '%s
' "$1" | sed -n 's/^ExecStart=.* --root-sockets \([a-z]*\).*/\1/p' | head -n 1)
	rss_now=${rss_now:-$ROOT_SOCKETS_DEFAULT}
	root_sockets_text "$rss_now"
	[ "${2:-$ROOT_SOCKETS_DEFAULT}" = "$rss_now" ] || echo "sockets as good as root: setup.conf records ${2:-$ROOT_SOCKETS_DEFAULT}, but guardd-linux's unit gives $rss_now, so an install or upgrade was cut short; run it again"
}

# content_flags CHOICE LINES: the content switch as guardd-linux's unit
# gives it: --content-sessions told or
# refused, with --handler for each of LINES, a space between each; nothing
# for off, the default, nor for an install from before the choice, so that
# with it off the unit is as before.
content_flags() {
	case ${1:-off} in
	told | refused)
		printf ' --content-sessions %s' "$1"
		for cf_line in $2; do printf ' --handler %s' "$cf_line"; done
		;;
	esac
}

# handler_line_ok LINE: yes where LINE has --handler's form,
# NAME=own:PATH, NAME=child:PATH or NAME=mediator:PATH, of the characters
# guardd-linux takes, none a unit's command line or setup.conf would read
# otherwise; else no. guardd-linux --check-handler judges the rest.
handler_line_ok() {
	case ${1:-} in
	*[!A-Za-z0-9._+=:/-]*) echo no ;;
	[A-Za-z0-9._-]*=own:/* | [A-Za-z0-9._-]*=child:/* | [A-Za-z0-9._-]*=mediator:/*)
		hl_name=${1%%=*}
		hl_path=${1#*:}
		case $hl_name$hl_path in
		*=* | *:*) echo no ;;
		*) case $hl_name in *[!A-Za-z0-9._-]*) echo no ;; *) echo yes ;; esac ;;
		esac
		;;
	*) echo no ;;
	esac
}

# package_md5 PACKAGE FILE: the MD5 dpkg recorded for FILE in PACKAGE, as
# dpkg-query --control-show gives it, by the native architecture's name too.
package_md5() {
	pm_sums=$(dpkg-query --control-show "$1" md5sums 2> /dev/null) ||
		pm_sums=$(dpkg-query --control-show "$1:$(dpkg --print-architecture)" md5sums 2> /dev/null) ||
		pm_sums=""
	printf '%s\n' "$pm_sums" | awk -v p="${2#/}" '$2 == p { print $1; exit }'
}

# merged_paths FILE: FILE, then the path a package may list it by under
# the merged /usr, /bin/X for /usr/bin/X and so for sbin, lib and lib64,
# as guardd-linux reads dpkg's lists (listing::package_paths).
merged_paths() {
	echo "$1"
	case $1 in
	/usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/lib64/*) echo "${1#/usr}" ;;
	esac
}

# handler_md5 FILE: nothing where FILE's MD5 is the one recorded by the one
# package that owns it, by its path or the one under the merged /usr
# (merged_paths), as for a credential's own tool (check_tool); else why
# not.
handler_md5() {
	hm_pkg=""
	for hm_listed in $(merged_paths "$1"); do
		hm_pkg=$(owner_package "$hm_listed")
		[ -z "$hm_pkg" ] || break
	done
	if [ -z "$hm_pkg" ]; then
		echo "$1 is owned by no one package, so there is no record to check it against"
		return 0
	fi
	hm_want=$(package_md5 "$hm_pkg" "$hm_listed")
	hm_md5=$(md5sum < "$1" | cut -d' ' -f1)
	[ -n "$hm_want" ] && [ "$hm_want" = "$hm_md5" ] || echo "$1's MD5 is $hm_md5, not the one package $hm_pkg records (${hm_want:-none})"
}

# handler_refusal PROGRAMS LINE [FILE]: nothing where the guardd-linux in
# PROGRAMS takes LINE, its file among it, and that file's MD5 is the one its
# package recorded; else why not, in guardd-linux's words or dpkg's, after
# "file: " where the file now at its path fails (--check-handler's exit 1,
# or the MD5), which guardd-linux keeps unconfirmed, marking by the path
# alone; or after "line: " where the line or its program is refused
# whatever the file (its exit 3, or any other failure), so guardd-linux
# would not start with it. FILE stands for the line's path in the host's
# tests.
handler_refusal() {
	hr_rc=0
	hr_said=$("$1/guardd-linux" --check-handler "$2" 2>&1) || hr_rc=$?
	if [ "$hr_rc" -ne 0 ]; then
		hr_kind=line
		[ "$hr_rc" -ne 1 ] || hr_kind=file
		printf '%s: %s\n' "$hr_kind" "$(printf '%s\n' "$hr_said" | sed 's/^guardd-linux: //' | head -n 3)"
		return 0
	fi
	hr_md5=$(handler_md5 "${3:-${2#*:}}")
	[ -z "$hr_md5" ] || printf 'file: %s\n' "$hr_md5"
}

# mediator_shared LINES: the first mediator's line whose path another line
# names too, under any name, as guardd-linux refuses it; nothing if none.
mediator_shared() {
	# shellcheck disable=SC2086 # the lines split at spaces, none holding one.
	printf '%s\n' $1 | awk -F: '
		{ n = index($0, ":"); path[NR] = substr($0, n + 1); line[NR] = $0; count[substr($0, n + 1)]++ }
		END { for (i = 1; i <= NR; i++) if (line[i] ~ /^[^=]*=mediator:/ && count[path[i]] > 1) { print line[i]; exit } }'
}

# check_handlers PROGRAMS LINES [upgrade]: each line refused unless taken
# (handler_refusal), before anything changes, with every line's reason;
# but on an upgrade a line whose file fails is kept and said, as
# guardd-linux keeps it, so that Guard's own upgrade never waits on a
# handler's package.
check_handlers() {
	ch_shared=$(mediator_shared "$2")
	[ -z "$ch_shared" ] || die "a handler cannot be named, so nothing was changed: --handler $ch_shared is a mediator's image, which no other --handler line may name"
	ch_bad=""
	ch_kept=""
	for ch_line in $2; do
		ch_why=$(handler_refusal "$1" "$ch_line")
		case $ch_why in
		"") ;;
		file:*)
			if [ "${3:-}" = upgrade ]; then
				ch_kept="$ch_kept
  --handler $ch_line: ${ch_why#file: }"
			else
				ch_bad="$ch_bad
  --handler $ch_line: ${ch_why#file: }"
			fi
			;;
		*) ch_bad="$ch_bad
  --handler $ch_line: ${ch_why#line: }" ;;
		esac
	done
	[ -z "$ch_bad" ] || die "a handler cannot be named, so nothing was changed:$ch_bad"
	[ -z "$ch_kept" ] || say "a handler's file is not confirmed, so guardd-linux keeps its line but marks by its path alone: what the handler starts, its own helpers among them, is a content session's until the file passes again:$ch_kept"
}

# content_left_out: guardd-linux's own first word, in its journal since its
# last start, of what of the content kind it could not confirm: an image,
# a whole handler, or every one; nothing if it said none.
content_left_out() {
	cl_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	[ -n "$cl_inv" ] || return 0
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$cl_inv" 2> /dev/null | grep -E "^content: --handler .* is not confirmed|CONTENT HANDLER" | head -n 1
}

# content_names LINES: the handlers' names, each once, in order, a comma
# and a space between.
content_names() {
	# shellcheck disable=SC2086 # the lines split at spaces, none holding one.
	printf '%s\n' $1 | sed 's/=.*//' | awk '!seen[$0]++' | paste -s -d ',' - | sed 's/,/, /g'
}

# content_on_text CHOICE LINES: what the switch on at CHOICE makes of what
# the handlers start, for the install's last word.
content_on_text() {
	co_told=""
	[ "$1" != told ] || co_told="; told: a refusal there is let through and told, but those of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038, which stay refusals"
	echo "content handlers' children: $1: what the handlers $(content_names "$2") start that is not their own code is a session of its own now, each handler known by its packaged files; such a session is refused what scripts read, an agent's start and the sockets as good as root, sudo, polkit's requests and any change to Guard, and its every block is told$co_told"
}

# content_status UNIT_TEXT RECORDED RECORDED_LINES [WORD]: the content
# switch as status says it, as guardd-linux's unit gives it, with its
# handlers' names, or, where guardd-linux's start said WORD
# (content_left_out), what it left out; and where setup.conf records
# another choice or other handlers, that an install or upgrade was cut
# short.
content_status() {
	cs_line=$(printf '%s
' "$1" | grep '^ExecStart=' | head -n 1)
	cs_now=$(printf '%s
' "$cs_line" | sed -n 's/^ExecStart=.* --content-sessions \([a-z]*\).*/\1/p')
	cs_now=${cs_now:-off}
	cs_lines=$(printf '%s
' "$cs_line" | tr ' ' '\n' | awk 'h { print; h = 0; next } $0 == "--handler" { h = 1 }' | paste -s -d ' ' -)
	case $cs_now in
	off) echo "content handlers' children: off, the default, so what a browser, a mail client or a viewer starts is the developer's, in no session" ;;
	*)
		if [ -n "${4:-}" ]; then
			echo "content handlers' children: $cs_now, by the handlers $(content_names "$cs_lines"), but guardd-linux says ${4}"
		else
			echo "content handlers' children: $cs_now, by the handlers $(content_names "$cs_lines"), each known by its packaged files, so what one starts that is not its own code is a session of its own, refused sudo, polkit's requests and any change to Guard"
		fi
		;;
	esac
	if [ "${2:-off}" != "$cs_now" ] || { [ "$cs_now" != off ] && [ "${3:-}" != "$cs_lines" ]; }; then
		echo "content handlers' children: setup.conf records ${2:-off}${3:+ with $3}, but guardd-linux's unit gives $cs_now${cs_lines:+ with $cs_lines}, so an install or upgrade was cut short; run it again"
	fi
}

# network_host_canonical ENTRY: ENTRY, LIST=HOST, with HOST as guardd-linux
# itself takes it (policy::net::canonical, crates/linux-client/src/config.rs'
# parse_host): lower-cased, with a trailing dot or more taken off, so
# "pypi=PyPI.Org." and "pypi=pypi.org" name the same host to network add and
# remove, as they do to guardd-linux, rather than being read as two. ENTRY
# must already hold an "=", checked by its own caller.
network_host_canonical() {
	nc_list=${1%%=*}
	nc_host=${1#*=}
	while [ "${nc_host%.}" != "$nc_host" ]; do nc_host=${nc_host%.}; done
	nc_host=$(printf '%s' "$nc_host" | tr 'A-Z' 'a-z')
	printf '%s=%s' "$nc_list" "$nc_host"
}

# network_host_ok ENTRY: yes where ENTRY has --network-host's shape, LIST=HOST,
# LIST one of anthropic, npm, pypi or crates and HOST a name of letters,
# digits, hyphens and dots, no label empty or over 63 characters, the whole
# no more than 253 (as parse_host, crates/linux-client/src/config.rs, takes
# it); else no, before guardd-linux is ever asked.
network_host_ok() {
	case ${1:-} in
	anthropic=* | npm=* | pypi=* | crates=*) ;;
	*) echo no; return ;;
	esac
	nh_host=${1#*=}
	case $nh_host in
	'' | *[!A-Za-z0-9.-]* | *..* | .* | *.) echo no; return ;;
	esac
	if [ "${#nh_host}" -gt 253 ]; then
		echo no
		return
	fi
	nh_ok=yes
	nh_save_ifs=$IFS
	IFS=.
	for nh_label in $nh_host; do
		[ -n "$nh_label" ] && [ "${#nh_label}" -le 63 ] || nh_ok=no
	done
	IFS=$nh_save_ifs
	echo "$nh_ok"
}

# network_flags CHOICE AGENTS REMOTE HOSTS: the network layer's switches as
# guardd-linux's unit gives them: --network told or
# on, with --network-agents refused where given, --network-remote off or
# refused where given (told, like the choice itself, is the default a
# session not given it reads), --network-host LIST=HOST for each of
# HOSTS, a space between each, and --network-dns-port, --network-dns-socket
# and --network-dns-account, so that guardd-linux looks up guard-dns's own
# account, port and socket, each from this installer's own constants rather
# than DEFAULT_DNS_*, so that daemon_unit_text and dns_unit_text always name
# the one account, port and socket between them; nothing for off, the
# default, nor for an install from before the choice, so that with it off
# the unit is as before.
network_flags() {
	case ${1:-off} in
	told | on)
		printf ' --network %s' "$1"
		[ "${2:-told}" != refused ] || printf ' --network-agents refused'
		case ${3:-told} in off | refused) printf ' --network-remote %s' "$3" ;; esac
		for nf_h in ${4:-}; do printf ' --network-host %s' "$nf_h"; done
		printf ' --network-dns-port %s --network-dns-socket %s --network-dns-account %s' "$DNS_PORT" "$DNS_SOCKET" "$DNS_ACCOUNT"
		;;
	esac
}

# network_status UNIT_TEXT RECORDED RECORDED_HOSTS [WORD]: the network
# layer's switches as status says them, as guardd-linux's unit gives
# them, or, where guardd-linux's start said WORD (network_forwarder_down),
# that its forwarder of names does not answer, which an install's own
# account and unit for guard-dns should never leave true; and where
# setup.conf records other choices, that an install or upgrade was cut
# short.
network_status() {
	ns_line=$(printf '%s
' "$1" | grep '^ExecStart=' | head -n 1)
	ns_now=$(printf '%s
' "$ns_line" | sed -n 's/^ExecStart=.* --network \([a-z]*\).*/\1/p')
	ns_now=${ns_now:-off}
	case $ns_now in
	off) echo "the network layer: off, so every session's connections and sends are unjudged" ;;
	*)
		ns_agents=told
		case $ns_line in *" --network-agents refused"*) ns_agents=refused ;; esac
		ns_remote=$(printf '%s
' "$ns_line" | sed -n 's/^ExecStart=.* --network-remote \([a-z]*\).*/\1/p')
		ns_remote=${ns_remote:-told}
		ns_hosts=$(printf '%s
' "$ns_line" | tr ' ' '\n' | awk 'h { print; h = 0; next } $0 == "--network-host" { h = 1 }' | paste -s -d ' ' -)
		if [ -n "${4:-}" ]; then
			echo "the network layer: $ns_now, agents' other destinations $ns_agents, a remote login's $ns_remote, hosts added: ${ns_hosts:-none}, but guardd-linux says $4"
		else
			echo "the network layer: $ns_now, agents' other destinations $ns_agents, a remote login's $ns_remote, hosts added: ${ns_hosts:-none}"
		fi
		;;
	esac
	if [ "${2:-off}" != "$ns_now" ] || { [ "$ns_now" != off ] && [ "${3:-}" != "$ns_hosts" ]; }; then
		echo "the network layer: setup.conf records ${2:-off}${3:+ with $3}, but guardd-linux's unit gives $ns_now${ns_hosts:+ with $ns_hosts}, so an install or upgrade was cut short; run it again"
	fi
}

# network_forwarder_down: guardd-linux's own word, in its journal since its
# last start, that Guard's forwarder of names, guard-dns, does not answer:
# nothing if it said none, which is
# what an install's own account and unit for guard-dns (make_dns_account,
# dns_unit_text) mean to make the ordinary case.
network_forwarder_down() {
	nfd_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	[ -n "$nfd_inv" ] || return 0
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$nfd_inv" 2> /dev/null | grep -F "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER" | head -n 1
}

# from_ssh [PID]: whether PID, this run by default, has one of sshd's files
# among its own ancestors, each read by its /proc/PID/exe, which the kernel
# keeps, never by the SSH_ variables, which any process sets or clears, nor
# by a program's name; a file replaced since its process started still
# counts. At most 64 parents up, and none past a loop.
from_ssh() {
	fs_pid=${1:-$$}
	fs_n=0
	while [ "$fs_n" -lt 64 ]; do
		case $fs_pid in '' | 0 | *[!0-9]*) return 1 ;; esac
		fs_exe=$(readlink "$PROC/$fs_pid/exe" 2> /dev/null)
		fs_exe=${fs_exe% (deleted)}
		for fs_f in $SSHD_FILES; do
			[ "$fs_exe" != "$fs_f" ] || return 0
		done
		[ "$fs_pid" != 1 ] || return 1
		fs_next=$(sed -n 's/^PPid:[[:space:]]*//p' "$PROC/$fs_pid/status" 2> /dev/null)
		[ "$fs_next" != "$fs_pid" ] || return 1
		fs_pid=$fs_next
		fs_n=$((fs_n + 1))
	done
	return 1
}

# from_ssh_why [PID]: why this run counts as made from an SSH login, or
# nothing: sshd's file among its own ancestors; its
# own login session a remote one, as logind says, by its cgroup in the
# unified hierarchy, which a multiplexer's server started from a login
# keeps; or a remote login of the account that ran sudo, SUDO_UID, open now,
# active or online, since one that has ended lingers as closing while a
# process it left runs.
from_ssh_why() {
	fw_pid=${1:-$$}
	if from_ssh "$fw_pid"; then
		echo "sshd's file is among this run's own ancestors"
		return 0
	fi
	fw_session=$(sed -n 's|^0::.*/session-\([0-9A-Za-z]*\)\.scope$|\1|p' "$PROC/$fw_pid/cgroup" 2> /dev/null | head -n 1)
	if [ -n "$fw_session" ] && [ "$(loginctl show-session "$fw_session" -p Remote --value 2> /dev/null)" = yes ]; then
		echo "this run's own login session, $fw_session, is a remote login, as logind says"
		return 0
	fi
	case ${SUDO_UID:-} in '' | *[!0-9]*) return 0 ;; esac
	loginctl list-sessions --no-legend 2> /dev/null | while read -r fw_s fw_uid fw_rest; do
		[ "$fw_uid" = "$SUDO_UID" ] || continue
		case $(loginctl show-session "$fw_s" -p State --value 2> /dev/null) in active | online) ;; *) continue ;; esac
		if [ "$(loginctl show-session "$fw_s" -p Remote --value 2> /dev/null)" = yes ]; then
			echo "a remote login of uid $SUDO_UID, logind's session $fw_s, is open"
			break
		fi
	done
}

# remote_refusal CHOICE FROM_SSH OVER_SSH [WHY [upgrade]]: why the remote
# switch may not be turned on, or kept on by an upgrade, by this run,
# which comes from an SSH login where FROM_SSH is yes, for the reason WHY,
# unless OVER_SSH, --remote-over-ssh, is yes; nothing if it may.
remote_refusal() {
	case ${1:-off} in told | refused) ;; *) return 0 ;; esac
	[ "$2" = yes ] || return 0
	[ "$3" != yes ] || return 0
	rr_why=${4:-}
	[ -n "$rr_why" ] || rr_why="sshd's file is among this run's own ancestors"
	if [ "${5:-}" = upgrade ]; then
		echo "this runs from an SSH login ($rr_why), and an upgrade keeps --remote-sessions $1, recorded on, under which every SSH login is a session, refused sudo, polkit's requests and any change to Guard; to upgrade from here all the same, give --remote-over-ssh, or upgrade at the console, or from a login as root with guardd-linux stopped first; nothing was changed"
	else
		echo "this runs from an SSH login ($rr_why), and with --remote-sessions $1 every SSH login is a session, which is refused sudo, polkit's requests and any change to Guard: this machine would then be administered only at its console, or from a login as root with guardd-linux stopped first, since a session that is root is refused Guard's files too; to turn it on from here all the same, give --remote-over-ssh, or log out of the login named; nothing was changed"
	fi
}

# remote_first UNIT_TEXT CHOICE: the switch as the first write of
# guardd-linux's unit gives it: where the unit there
# gives it on already, as at an upgrade or an install again, its setting
# kept from the first write, whichever CHOICE is, told or refused, so no
# login made meanwhile is outside every session, the new one written last;
# nothing where this run turns it on, which writes
# it last, or off.
remote_first() {
	case ${2:-off} in told | refused) ;; *) return 0 ;; esac
	rf_now=$(printf '%s\n' "$1" | sed -n 's/^ExecStart=.* --remote-sessions \([a-z]*\).*/\1/p' | head -n 1)
	case $rf_now in told | refused) remote_flags "$rf_now" ;; esac
}

# remote_not_sessions: guardd-linux's own word, in its journal since its
# last start, that remote logins are not sessions on this machine, as it
# says where it reads no sshd account, sshd gives a login no login user ID
# or the kernel keeps none; nothing if it said none.
remote_not_sessions() {
	rn_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	[ -n "$rn_inv" ] || return 0
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$rn_inv" 2> /dev/null | grep -F "REMOTE LOGINS ARE NOT SESSIONS" | head -n 1
}

# remote_on_text CHOICE WORD: what the switch on at CHOICE makes of SSH
# logins, for the install's last word: every one a session, or, where
# guardd-linux's start said WORD, that none is on this machine, and why.
remote_on_text() {
	if [ -n "${2:-}" ]; then
		echo "remote logins: $1 is set, but guardd-linux says they are NOT sessions on this machine, so what an SSH login runs is the developer's, in no session: $2"
	else
		echo "remote logins: $1: every SSH login is a session of its own now, its root sshd's process for the login; your own work over SSH meets every session rule, so sudo, polkit's requests, systemctl --user and any change to Guard are refused there, and this machine is administered only at its console, or from a login as root with guardd-linux stopped first, since a session that is root is refused Guard's files too"
	fi
}

# remote_over_text WHY: what --remote-over-ssh made of the login this run
# counts as made from, by WHY, the test that fired.
remote_over_text() {
	echo "--remote-over-ssh: this run counts as from an SSH login, since $1, and that login is a session now, so sudo is refused in it from here on"
}

# sshd_forwarding_text SSHD_T: sshd's forwarding settings, as sshd -T says
# them, which Guard judges only in part once a login is a session.
sshd_forwarding_text() {
	if [ -z "$1" ]; then
		echo "could not be read, since sshd -T said nothing"
		return 0
	fi
	sf_out=""
	for sf_k in disableforwarding allowtcpforwarding allowstreamlocalforwarding allowagentforwarding gatewayports permitrootlogin; do
		sf_v=$(printf '%s\n' "$1" | sed -n "s/^$sf_k //p" | head -n 1)
		sf_out="$sf_out${sf_out:+, }$sf_k ${sf_v:-unknown}"
	done
	echo "$sf_out"
}

# remote_status UNIT_TEXT RECORDED [WORD]: the remote switch as status says
# it, as guardd-linux's unit gives it, or, where guardd-linux's start said
# WORD (remote_not_sessions), that remote logins are not sessions on this
# machine and why; and where setup.conf records
# another choice, that an install or upgrade was cut short before its last
# step.
remote_status() {
	rs_now=$(printf '%s\n' "$1" | sed -n 's/^ExecStart=.* --remote-sessions \([a-z]*\).*/\1/p' | head -n 1)
	rs_now=${rs_now:-off}
	rs_default=""
	[ "$rs_now" != "$REMOTE_DEFAULT" ] || rs_default=", the default"
	case $rs_now in
	off) echo "remote logins: off$rs_default, so what an SSH login runs is the developer's, in no session; each login is recorded under R-025" ;;
	*)
		if [ -n "${3:-}" ]; then
			echo "remote logins: $rs_now is set, but guardd-linux says they are NOT sessions on this machine, so what an SSH login runs is the developer's, in no session: $3"
		else
			echo "remote logins: $rs_now$rs_default, so every SSH login is a session of its own, refused sudo, polkit's requests and any change to Guard; this machine is administered only at its console, or from a login as root with guardd-linux stopped first, since a login as root is a session that is root, which is not contained but is refused Guard's files"
		fi
		;;
	esac
	[ "${2:-off}" = "$rs_now" ] || echo "remote logins: setup.conf records ${2:-off}, but guardd-linux's unit gives $rs_now, so an install or upgrade was cut short before its last step; run it again"
}

# Whether an SSH agent choice is a developer's user ID: an agent is made.
agent_on() {
	case $1 in '' | *[!0-9]* | 0) return 1 ;; *) return 0 ;; esac
}

# The SSH agent choice setup.conf records: a user ID, no for one turned off
# with --no-ssh-agent or ssh-agent disable, or unnamed for the default, on,
# with no account named yet. An install recorded before the agent existed
# records none, and gets the default.
conf_agent() {
	ca_v=$(sed -n 's/^ssh_agent=//p' "$CONF" 2> /dev/null | head -n 1)
	if [ "$ca_v" = no ] || agent_on "$ca_v"; then
		echo "$ca_v"
	else
		echo unnamed
	fi
}

# Which SSH agent to make: on by default wherever an
# account can be named, and never a failed install where none can. MODE is
# install, install-off (--no-ssh-agent) or upgrade; SUDO_UID as sudo gave
# it; NAMED yes when it names an account; CONF what setup.conf records, for
# an upgrade, which keeps an agent made or turned off, and makes the default
# one once an account can be named. An install that names no account keeps
# an agent made earlier, and the keys loaded in it, rather than remove it.
# Prints a user ID, no or unnamed.
agent_choice() {
	ac_mode=$1
	ac_sudo=$2
	ac_named=$3
	ac_conf=$4
	case $ac_mode in
	install-off)
		echo no
		return
		;;
	upgrade)
		if [ "$ac_conf" = no ] || agent_on "$ac_conf"; then
			echo "$ac_conf"
			return
		fi
		;;
	esac
	if agent_on "$ac_sudo" && [ "$ac_named" = yes ]; then
		echo "$ac_sudo"
	elif [ "$ac_mode" = install ] && agent_on "$ac_conf"; then
		echo "$ac_conf"
	else
		echo unnamed
	fi
}

# Whether SUDO_UID names an account that is not root's: yes or no.
# The developer's user ID for the SSH agent, as for the git helper: the
# account --developer names, by its line DEV_LINE in the password database,
# or else sudo's caller, SUDO_UID, with NAMED, yes or no, saying whether
# that names an account; gives "UID NAMED".
agent_developer() {
	if [ -n "$1" ]; then
		ad_uid=$(printf '%s\n' "$1" | cut -d: -f3)
		if agent_on "$ad_uid"; then echo "$ad_uid yes"; else echo "$ad_uid no"; fi
	else
		echo "$2 $3"
	fi
}

# What install and upgrade say of the developer, NAME, named by HOW.
developer_text() {
	if [ -n "$1" ]; then
		echo "the developer: $1, by $2, for the git helper and the SSH agent"
	else
		echo "no developer's account is known, by --developer or sudo's caller, so the git helper changes no git configuration and no SSH agent is made"
	fi
}

# What status says of whose the SSH agent and the git helper are, each an
# account's name or nothing.
developers_status() {
	if [ -n "$1" ] && [ "$1" = "$2" ]; then
		echo "developer: $1, for the SSH agent and the git helper"
	else
		echo "developer: ${1:-none} for the SSH agent, ${2:-none} for the git helper"
	fi
}

# The developer named for both: --developer's account, which must be here,
# or sudo's caller; sets dev_uid and dev_named for agent_choice.
pick_developer() {
	pd_line=""
	if [ -n "${developer:-}" ]; then
		pd_line=$(getent passwd "$developer") || die "the developer's account, $developer, is not here"
	fi
	pd_got=$(agent_developer "$pd_line" "${SUDO_UID:-}" "$(sudo_named)")
	dev_uid=${pd_got% *}
	dev_named=${pd_got##* }
}

# The account the install here was for, by setup.conf's record; nothing where
# it records none, or one that is gone.
recorded_developer() {
	rd_uid=$(conf_value bus_account)
	! agent_on "$rd_uid" || getent passwd "$rd_uid" | cut -d: -f1
}

# What named the account in developer: --developer, unless the record did.
developer_by=--developer

# The account Node.js's settings are for: --developer's, or else the one they
# were made for while it is there, so that no other's run moves them.
node_developer() {
	nd_user=""
	[ -n "${developer:-}" ] && [ "$developer_by" = --developer ] || [ ! -f "$NODE_RECORD" ] || nd_user=$(sed -n 's/^user=//p' "$NODE_RECORD" | head -n 1)
	[ -z "$nd_user" ] || getent passwd "$nd_user" > /dev/null || nd_user=""
	echo "${nd_user:-${developer:-${SUDO_USER:-}}}"
}

# What install and upgrade say of the developer.
say_developer() {
	sd_who=${developer:-${SUDO_USER:-}}
	[ "$sd_who" != root ] || sd_who=""
	sd_how="sudo's caller"
	[ -z "${developer:-}" ] || sd_how=$developer_by
	say "$(developer_text "$sd_who" "$sd_how")"
}

sudo_named() {
	if agent_on "${SUDO_UID:-}" && getent passwd "$SUDO_UID" > /dev/null; then echo yes; else echo no; fi
}

# The SSH agent's state in words, for status and the install's lines.
agent_state_text() {
	case $1 in
	no) echo "off, turned off with --no-ssh-agent or ssh-agent disable, so nothing on Linux keeps a session from an SSH agent's keys" ;;
	unnamed) echo "on by default, but none made, since no account was named at install, which was not run through sudo from one: keys in any agent are not protected from sessions until $BIN/guard-setup ssh-agent enable --user NAME makes one for that account" ;;
	*) echo "on for uid $1" ;;
	esac
}

# install and upgrade: the same steps, with the choices bind_tools,
# ssh_agent and git_helper.
# daemon_unit_text FLAGS: guardd-linux's unit, its fixed flags and then
# FLAGS, each with its space before it.
daemon_unit_text() {
	cat << EOF
# $MARK_TEXT
# Guard on this developer's machine: guardd-linux as root's service, written by
# packaging/linux/guard-setup.sh. systemctl reload has it read its consumers file
# again, as the apt hook asks once a package has changed a tool. fanotify lets
# every open still waiting through when its listener ends, so systemd starts it
# again at once, however often it ends. A start that ends before it guards
# anything held nothing that could be let through, so after five of those in a
# row guardd-linux itself waits before each, a minute at most.

[Unit]
Description=Guard: keeps coding agents and package scripts from the developer's credentials
After=local-fs.target
# A program that is not there is passed over. systemd 254 and later do not look
# at this before they start it again by themselves, so ExecStartPost= does.
ConditionFileIsExecutable=$BIN/guardd-linux
# Never give up restarting it: what ends it could be a session's doing.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=$BIN/guardd-linux --enforce --marks filesystem --default-roots --no-control --report-socket $REPORT_SOCKET --decision-log $DECISION_LOG --stats-every 60 --consumers-file $CONSUMERS --canaries-register $REGISTER --polkit-socket $POLKIT_SOCKET --starts-file $STARTS$1
ExecReload=/bin/kill -HUP \$MAINPID
# Beside the daemon, so its start waits for nothing: with no program there to
# run, systemd tries again only once this has ended.
ExecStartPost=-/bin/sh -c '[ -x $BIN/guardd-linux ] || exec sleep 60'
Restart=always
RestartSec=0
# Its own process alone is ended with it: a daemon that ends itself, stuck,
# first starts what refuses a session its files until the next one judges.
KillMode=process
# Each event waiting for its answer holds a descriptor.
LimitNOFILE=1048576
# The last process the kernel ends when memory runs out.
OOMScoreAdjust=-1000
# Its share of the processors while others keep them busy: ten times the usual
# against the system's other services, and a priority over what shares its
# cgroup or, with no cpu controller, its autogroup. Neither weighs it against a
# login's own slice, which has as much as the system's. Set by systemd, so the
# daemon needs no capability for them.
CPUWeight=1000
Nice=-10
# Narrowed only as far as its code shows. It removes and holds names in
# every place R-013 keeps, homes and /etc among them, and mounts its own
# cgroup hierarchy at /run/guard-linux-lineage for the installer to see, so
# it has no ProtectSystem= or other mount namespace. It opens Unix and
# netlink sockets; the Internet families stay for the modules its account
# lookups load. Nothing in it uses these capabilities or system calls, and
# a call refused fails alone rather than ending the daemon, which would let
# every waiting open through.
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_BOOT CAP_SYS_TIME CAP_WAKE_ALARM CAP_SYS_TTY_CONFIG CAP_MKNOD CAP_LEASE CAP_SYS_PACCT CAP_BLOCK_SUSPEND CAP_IPC_OWNER CAP_NET_BROADCAST CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_LINUX_IMMUTABLE CAP_AUDIT_CONTROL CAP_AUDIT_WRITE CAP_AUDIT_READ CAP_SETFCAP CAP_SYS_NICE
SystemCallArchitectures=native
SystemCallFilter=~@clock @cpu-emulation @module @obsolete @raw-io @reboot @swap
SystemCallErrorNumber=EPERM
StandardOutput=journal
StandardError=journal
# Far above what it says in a day, so that a fault said over and over does not
# fill the journal. Its decision records are in a file of their own.
LogRateLimitIntervalSec=30s
LogRateLimitBurst=10000

[Install]
WantedBy=multi-user.target
EOF
}

install_all() {
	restart=no
	# The account whose bus proxy guardd-linux hears: the developer named
	# now, or else the one recorded, while it is here; read before the
	# record is written again.
	ia_bus_named=""
	[ "${dev_named:-no}" != yes ] || ia_bus_named=${dev_uid:-}
	ia_bus_kept=$(conf_value bus_account)
	[ -n "$ia_bus_kept" ] && getent passwd "$ia_bus_kept" > /dev/null || ia_bus_kept=""
	bus_account=$(bus_account_choice "$ia_bus_named" "$ia_bus_kept")
	make_work
	mend_begin
	for ia_d in "$ETC" /opt/guard "$BIN"; do
		if [ ! -d "$ia_d" ]; then
			install -d -m 0755 -o root -g root "$ia_d" || die "cannot make $ia_d"
			say "made $ia_d"
		fi
	done
	# The decision log's folder, root's alone. guardd-linux makes the file,
	# mode 600, and narrows a folder made wider to 700 at each start. Whether
	# this installer made it is kept, from the first install on.
	decision_dir_made=$(sed -n 's/^decision_dir_made=//p' "$CONF" 2> /dev/null)
	[ "$decision_dir_made" = yes ] || decision_dir_made=no
	if [ ! -d "$DECISION_DIR" ]; then
		install -d -m 0700 -o root -g root "$DECISION_DIR" || die "cannot make $DECISION_DIR"
		decision_dir_made=yes
		say "made $DECISION_DIR, root's alone, for the decision log"
	fi
	# The choices first, so that an install cut short is still known as
	# this installer's: the recorded one, until --bind-tools' change, or
	# its undoing, has worked, so that the file never says a choice the
	# machine is not set for.
	ia_prev=$(conf_value bind_tools)
	case $ia_prev in yes | no) ;; *) ia_prev=no ;; esac
	ia_prev_agent=$(conf_agent)
	# None recorded stays so until the helper is made, so that an install
	# after one cut short does not read a choice no one made.
	ia_prev_helper=$(conf_value git_helper)
	case $ia_prev_helper in yes | no) ;; *) ia_prev_helper="" ;; esac
	write_conf "$ia_prev" "$ia_prev_agent" "$ia_prev_helper"
	put "$programs/guardd-linux" "$BIN/guardd-linux" 755
	[ "$put_changed" = no ] || restart=yes
	# From --programs, or, for ssh-agent enable and disable, the installed
	# copy itself, which put leaves unchanged.
	ia_setup=$programs/guard-setup.sh
	[ -f "$ia_setup" ] || ia_setup=$programs/guard-setup
	put "$ia_setup" "$BIN/guard-setup" 755
	notify_how=start
	put "$programs/guard" "$BIN/guard" 755
	[ "$put_changed" = no ] || notify_how=restart
	if [ "$(readlink -- "$GUARD_LINK" 2> /dev/null)" = "$BIN/guard" ]; then
		say "unchanged $GUARD_LINK"
	else
		ln -sfn -- "$BIN/guard" "$GUARD_LINK" || die "cannot link $GUARD_LINK"
		say "linked $GUARD_LINK to $BIN/guard"
	fi

	mend_choosing=yes
	if [ "$bind_tools" = yes ]; then
		apply_bind_tools
	elif [ -f "$RESTORE" ]; then
		say "--bind-tools is off, so what an earlier install changed with it is put back"
		undo_bind_tools || die "what --bind-tools changed could not all be put back"
		restart=yes
	fi
	# The helper and ssh's protection after --bind-tools, which, put back,
	# may start apport and so write fs.suid_dumpable. Both keep it at 0, so
	# the helper put back leaves it while ssh's protection stays.
	ia_ssh=no
	! ssh_protected_now || ia_ssh=yes
	if [ "$git_helper" = yes ]; then
		apply_git_helper
	elif [ -e "$GIT_HELPER" ] || [ -n "$(helper_kept group_made)$(helper_kept sha256)$(helper_kept gitconfig_1_file)" ]; then
		say "the git helper is off, so what an earlier install changed for it is put back"
		keep_dumps=$ia_ssh
		undo_git_helper_files || die "what the git helper changed could not all be put back"
		undo_git_helper_rest || die "what the git helper changed could not all be put back"
		keep_dumps=no
	fi
	if [ "$ia_ssh" = yes ]; then
		apply_ssh_protection
	elif [ -f "$SSH_RESTORE" ]; then
		if [ "$ssh_protection" = no ]; then
			say "ssh's protection is off, so what an earlier install changed for it is put back"
		else
			say "Guard's SSH agent is not made, so what an earlier install changed to protect ssh is put back until it is"
		fi
		undo_ssh_protection || die "what ssh's protection changed could not all be put back"
	fi
	if [ "$git_helper" = no ] && [ "$ia_ssh" = no ] && { [ -f "$HELPER_RESTORE" ] || [ -e "$DUMPS_SYSCTL" ]; }; then
		say "neither the git helper nor ssh's protection is on, so fs.suid_dumpable, its sysctl file and apport's drop-in are put back"
		undo_git_helper_files || die "fs.suid_dumpable's setting could not all be put back"
		undo_git_helper_rest || die "fs.suid_dumpable's setting could not all be put back"
	fi
	ssh_protection_rec=$ssh_protection
	[ "$ia_prev" = "$bind_tools" ] && [ "$ia_prev_helper" = "$git_helper" ] && [ "$(conf_value ssh_protection)" = "$ssh_protection" ] || write_conf "$bind_tools" "$ia_prev_agent" "$git_helper"

	record_tools

	# The SSH agent: an earlier one for another developer, or one no longer
	# chosen, is stopped and removed first, its keys with it. The account is
	# made before guardd-linux starts, since guardd-linux looks it up then.
	for ia_uid in $(agent_uids); do
		[ "$ia_uid" = "$ssh_agent" ] && continue
		say "Guard's SSH agent is not chosen for uid $ia_uid now, so the one an earlier install made for it is removed"
		undo_agent_of "$ia_uid"
	done
	agent_program_changed=no
	agent_unit_changed=no
	# The program is kept whenever it is given, so that ssh-agent enable can
	# make the agent later with no --programs.
	if [ -f "$programs/guard-ssh-agent" ]; then
		put "$programs/guard-ssh-agent" "$BIN/guard-ssh-agent" 755
		agent_program_changed=$put_changed
	elif [ -e "$BIN/guard-ssh-agent" ]; then
		gone "$BIN/guard-ssh-agent"
	fi
	if agent_on "$ssh_agent"; then
		make_agent_account "$ssh_agent"
		put_agent_unit "$ssh_agent"
	elif [ -e "$PROFILE" ]; then
		gone "$PROFILE" yes
	fi
	record_agent_clients
	put_hooks

	# The bus proxy, whenever --programs holds it: its program, its units
	# for every account, and the
	# mapping of Secret Service items, written once, empty, and from then on
	# root's to edit, so an upgrade keeps it. Given up when it is not given,
	# as ssh-agent enable and disable give the installed copy, but for a
	# mapping root has changed, which is kept and said.
	bus_proxy=no
	bus_how=start
	if [ -f "$programs/guard-bus-proxy" ]; then
		bus_proxy=yes
		put "$programs/guard-bus-proxy" "$BUS_PROXY" 755
		[ "$put_changed" = no ] || bus_how=restart
		if [ ! -d "$USER_UNITS" ]; then
			install -d -m 0755 -o root -g root "$USER_UNITS" || die "cannot make $USER_UNITS"
			say "made $USER_UNITS"
		fi
		bus_proxy_socket_text > "$work/bus-socket"
		put "$work/bus-socket" "$BUS_PROXY_SOCKET_FILE" 644
		[ "$put_changed" = no ] || bus_how=restart
		bus_proxy_unit_text > "$work/bus-unit"
		put "$work/bus-unit" "$BUS_PROXY_FILE" 644
		[ "$put_changed" = no ] || bus_how=restart
		if [ -e "$SECRET_ITEMS" ] || [ -L "$SECRET_ITEMS" ]; then
			say "kept $SECRET_ITEMS, its mappings as root left them: $(bus_items_text "$(secret_items_count "$SECRET_ITEMS")")"
		else
			secret_items_text > "$work/secret-items"
			put "$work/secret-items" "$SECRET_ITEMS" 644
		fi
	elif [ -e "$BUS_PROXY" ] || [ -e "$BUS_PROXY_SOCKET_FILE" ] || [ -e "$BUS_PROXY_FILE" ]; then
		say "no guard-bus-proxy in --programs, so the bus proxy an earlier install made is removed"
		undo_bus_proxy
		gone "$BUS_PROXY"
		[ ! -e "$SECRET_ITEMS" ] || secret_items_gone
	fi

	# Guard's forwarder of names, guard-dns, whenever --network is told or
	# on: its program, its account, made before guardd-linux starts since
	# guardd-linux looks it up then (the same reason the SSH agent's
	# account is made first, above), and its unit, enabled and started once
	# guardd-linux itself runs, below. Given up when the switch goes back
	# off, as the SSH agent's account and unit are when it is not chosen.
	ia_network=${network:-$(conf_value network 2> /dev/null)}
	dns_how=start
	case $ia_network in
	told | on)
		put "$programs/guard-dns" "$BIN/guard-dns" 755
		[ "$put_changed" = no ] || dns_how=restart
		make_dns_account
		dns_unit_text "$ia_network" > "$work/dns-unit"
		put "$work/dns-unit" "$DNS_UNIT_FILE" 644
		[ "$put_changed" = no ] || dns_how=restart
		;;
	*)
		if [ -e "$DNS_UNIT_FILE" ] || getent passwd "$DNS_ACCOUNT" > /dev/null 2>&1; then
			say "the network layer is off, so guard-dns, its forwarder of names, is removed"
			undo_dns
			gone "$BIN/guard-dns"
		fi
		;;
	esac

	# The analyser, put in place or taken away; started below.
	install_analyse

	ia_cores=""
	[ "$bind_tools" = no ] || ia_cores=" --no-session-cores"
	[ "$bus_proxy" = no ] || ia_cores="$ia_cores --bus-socket $BUS_SOCKET --secret-items-file $SECRET_ITEMS"
	[ "$bus_proxy" = no ] || [ -z "$bus_account" ] || ia_cores="$ia_cores --bus-account $bus_account"
	! agent_on "$ssh_agent" || ia_cores="$ia_cores --agent-socket $AGENT_SOCKET --agent-proxy $(agent_account_of "$ssh_agent"):$ssh_agent --agent-clients-file $AGENT_CLIENTS"
	# The helper named to guardd-linux, which judges it alone as a
	# set-group-ID helper.
	[ "$git_helper" = no ] || ia_cores="$ia_cores --git-helper $GIT_HELPER"
	# ssh judged by the group it holds, only once dpkg's override is made.
	[ "$ia_ssh" = no ] || ia_cores="$ia_cores --agent-client-setgid"
	ia_cores="$ia_cores$(outside_flags "${session_bus:-$(conf_value session_bus 2> /dev/null)}" "$bus_proxy")"
	# The exposed switch, which changes nothing of the run itself.
	ia_cores="$ia_cores$(exposed_flags "${exposed:-off}" "${listing_interval:-60}")"
	# Which sessions are refused the sockets as good as root: told, the
	# default, gives the unit nothing.
	ia_cores="$ia_cores$(root_sockets_flags "${root_sockets:-$(conf_value root_sockets 2> /dev/null)}")"
	# The content switch with its handlers' lines, which changes nothing of
	# the run itself either.
	ia_cores="$ia_cores$(content_flags "${content:-off}" "${handlers:-}")"
	# The network layer: nothing here while it is off.
	# As session_bus's own call above, each read falls back to what
	# setup.conf already records where this run does not set it itself, so a
	# caller that only changes one other thing, ssh-agent enable and disable
	# among them, never resets these: a read with no default or fallback would.
	ia_cores="$ia_cores$(network_flags "$ia_network" "${network_agents:-$(conf_value network_agents 2> /dev/null)}" "${network_remote:-$(conf_value network_remote 2> /dev/null)}" "${network_hosts-$(conf_value network_hosts 2> /dev/null)}")"
	# The probing tripwire, told by default, which gives the unit nothing.
	ia_cores="$ia_cores$(tripwire_flags "${tripwire:-told}" "${tripwire_threshold:-5}" "${tripwire_window:-600}")"
	# R-035's setting, told by default, which gives the unit nothing; each
	# read falls back to what setup.conf records, as the network's do.
	ia_cores="$ia_cores$(input_flags "${input:-$(conf_value input 2> /dev/null)}")"
	# R-100's setting, told by default, which gives the unit nothing.
	ia_cores="$ia_cores$(history_flags "${history:-$(conf_value history 2> /dev/null)}")"
	# R-103's setting, told by default, which gives the unit nothing.
	ia_cores="$ia_cores$(tools_flags "${session_tools:-$(conf_value session_tools 2> /dev/null)}")"
	# R-102's two settings, capture told and raw refused by default, which
	# give the unit nothing.
	ia_cores="$ia_cores$(devices_flags "${device_capture:-$(conf_value device_capture 2> /dev/null)}" "${device_raw:-$(conf_value device_raw 2> /dev/null)}")"
	# R-036's setting, off by default, which the unit says, since the
	# daemon's own default is told; lists as recorded where none is given.
	ia_cores="$ia_cores$(volumes_flags "${volumes:-$(conf_value volumes 2> /dev/null)}" "${volume_list-$(conf_value volume_list 2> /dev/null)}" "${volume_own-$(conf_value volume_own 2> /dev/null)}")"
	# The look-alike rule, refused by default, which gives the unit nothing;
	# as the network layer's, read from setup.conf where this run sets none.
	ia_cores="$ia_cores$(lookalike_flags "${path_lookalike:-$(conf_value path_lookalike 2> /dev/null)}")"
	# The decision log's level, decisions by default, which gives the unit nothing.
	ia_cores="$ia_cores$(log_level_flags "${log_level:-decisions}")"
	# The analyser's pause, off by default, which gives the unit nothing.
	ia_cores="$ia_cores$(analyser_flags "${analyser_action:-off}" "${analyser_hold:-}" "${analyser_per_day:-3}")"
	# The records of what happened, refused by default, which gives the unit nothing.
	ia_cores="$ia_cores$(traces_flags "${traces:-$(conf_value traces 2> /dev/null)}")"
	# Disguised names and programs, told by default, which gives the unit
	# nothing; as the recorded choice where this run gives none.
	ia_cores="$ia_cores$(disguise_flags "${disguise:-$(conf_value disguise 2> /dev/null)}")"
	# The BPF programs asked for, each off unless given or recorded: a flag for
	# each that is on, none for one that is off.
	ia_cores="$ia_cores$(bpf_flags)"
	# R-101's setting, refused by default, which gives the unit nothing.
	ia_cores="$ia_cores$(system_secrets_flags "${system_secrets:-$(conf_value system_secrets 2> /dev/null)}")"
	# The switch kept from the first write where the unit gives it already;
	# turned on now, it is written last.
	ia_remote_first=$(remote_first "$(cat "$UNIT_FILE" 2> /dev/null)" "${remote:-off}")
	daemon_unit_text "$ia_cores$ia_remote_first" > "$work/unit"
	put "$work/unit" "$UNIT_FILE" 644
	[ "$put_changed" = no ] || restart=yes

	cat > "$work/apt" << EOF
// $MARK_TEXT
// After each run of dpkg, guard-setup records again the SHA-256 of each credential's
// own tool Guard binds whose file changed, once it matches dpkg's MD5 record, and has
// guardd-linux read them again (packaging/linux/guard-setup.sh). It never fails apt.
DPkg::Post-Invoke { "if [ -x $BIN/guard-setup ]; then $BIN/guard-setup apt-hook quiet || true; fi"; };
EOF
	put "$work/apt" "$APT_HOOK" 644

	# The polkit rule: its text is packaging/linux/guard-linux.rules', with
	# the program named, which packaging/linux/test checks.
	if [ -d "$POLKIT_RULES" ]; then
		cat > "$work/polkit" << GUARD_LINUX_RULES
// $MARK_TEXT
// Guard's polkit rule for a developer's Linux machine, written by Guard's
// guard-setup.sh as /etc/polkit-1/rules.d/00-guard-linux.rules and
// removed when Guard is uninstalled.
//
// Every request polkit decides, to systemd or to any other service that
// asks polkit, is refused when the process that asks is in a Guard
// session, a coding agent's or a package script's, and also when
// guardd-linux runs but gives no answer in time, failing closed. Any other
// request is left to the rules after this one and to the action's
// defaults, so the developer's own prompts are as they were; and so is
// every request while guardd-linux is not running, when no other rule of
// Guard's holds either.
// guardd-linux answers through its polkit socket; polkit runs this program
// as its own account.
polkit.addRule(function (action, subject) {
    var said;
    try {
        said = polkit.spawn(["$BIN/guardd-linux", "--polkit-ask", String(subject.pid)]);
    } catch (e) {
        polkit.log("guard-linux: " + action.id + " refused to pid " + subject.pid + ": guardd-linux gave no answer");
        return polkit.Result.NO;
    }
    if (said === "none\n") {
        return polkit.Result.NOT_HANDLED;
    }
    if (said === "not running\n") {
        polkit.log("guard-linux: guardd-linux is not running, so " + action.id + " for pid " + subject.pid + " is left to polkit's other rules");
        return polkit.Result.NOT_HANDLED;
    }
    polkit.log("guard-linux: " + action.id + " refused to pid " + subject.pid + ", which is in a Guard session");
    return polkit.Result.NO;
});
GUARD_LINUX_RULES
		put "$work/polkit" "$POLKIT_RULE" 644
		say "polkit now refuses every request a process in a session makes, systemctl's to stop a service among them; the developer's own are as they were; while guardd-linux runs but gives no answer in time every request is refused, and while it is not running every request is left to polkit's other rules"
	else
		say "polkit is not installed here ($POLKIT_RULES is not a folder), so no polkit rule is added"
	fi

	# The notifier: a user unit, so that systemd runs one for each account
	# in its own desktop session and starts it again however it ends, a
	# signal included, which Restart=on-failure would take for a clean exit
	# (systemd.service(5)), as launchd keeps the Mac's; it is part of the
	# graphical session, so it starts with one and stops with it, and with
	# no desktop session never starts (systemd.special(7),
	# graphical-session.target). It runs as the account, in the account's own
	# user manager, so any process of the account can stop it, mask it, or
	# replace it with a unit of the same name in ~/.config/systemd/user, which
	# overrides this one (systemd.unit(5), "User Unit Search Path"), with no
	# root; guard status says whether one is watching.
	# Made only if missing: systemd ships it, and its mode is not Guard's
	# to set.
	if [ ! -d "$USER_UNITS" ]; then
		install -d -m 0755 -o root -g root "$USER_UNITS" || die "cannot make $USER_UNITS"
		say "made $USER_UNITS"
	fi
	cat > "$work/notify" << EOF
# $MARK_TEXT
# Guard's notifier for each account's desktop session: guard notify watches
# guardd-linux's report socket, which shows the account only its own sessions'
# blocks, and tells it of each through the desktop's notifications, written by
# packaging/linux/guard-setup.sh.

[Unit]
Description=Guard's notifier: tells you of each read of a credential Guard refused
PartOf=graphical-session.target
After=graphical-session.target

[Service]
Type=simple
ExecStart=$BIN/guard notify
Restart=always
RestartSec=5

[Install]
WantedBy=graphical-session.target
EOF
	put "$work/notify" "$NOTIFY_FILE" 644
	[ "$put_changed" = no ] || notify_how=restart

	systemctl daemon-reload || die "systemctl daemon-reload failed"
	if ! systemctl is-enabled --quiet "$UNIT" 2> /dev/null; then
		systemctl enable "$UNIT" > /dev/null 2>&1 || die "cannot enable $UNIT"
		say "enabled $UNIT, so it starts at boot"
	fi
	if [ "$restart" = yes ] || ! systemctl is-active --quiet "$UNIT"; then
		if systemctl is-active --quiet "$UNIT"; then
			say "restarting guardd-linux, for its new program or settings: sessions running now keep their lineage, read again from /proc"
		fi
		restart_daemon || die "cannot start $UNIT"
		wait_started
		case $? in
		0) ;;
		2) die "guardd-linux is alive, but has not said within $START_WAIT s that it started" ;;
		*)
			journalctl -q --no-pager -o cat -u "$UNIT" | tail -n 20
			die "guardd-linux did not start; its last words are above. $BIN/guard-setup check says what this machine lacks, and $(uninstall_command) takes away what was put in place"
			;;
		esac
		say "guardd-linux runs as root's service $UNIT, pid $(systemctl show -p MainPID --value "$UNIT")"
	elif [ "$consumers_changed" = yes ] || [ "$agent_clients_changed" = yes ]; then
		reload_daemon || die "cannot ask guardd-linux to read its consumers again"
	else
		say "guardd-linux runs on, unchanged, pid $(systemctl show -p MainPID --value "$UNIT")"
	fi
	if [ ! -L "$NOTIFY_WANTS" ]; then
		systemctl --global enable "$NOTIFY_UNIT" > /dev/null 2>&1 || die "cannot enable $NOTIFY_UNIT for every account"
		say "enabled $NOTIFY_UNIT for every account, so it starts with each desktop session"
	fi
	if [ "$bus_proxy" = yes ]; then
		if [ ! -L "$BUS_PROXY_WANTS" ]; then
			systemctl --global enable "$BUS_PROXY_SOCKET_UNIT" > /dev/null 2>&1 || die "cannot enable $BUS_PROXY_SOCKET_UNIT for every account"
			say "enabled $BUS_PROXY_SOCKET_UNIT for every account, so it listens from each login"
		fi
		start_bus_proxies "$bus_how"
		say "the bus proxy listens at /run/user/UID/guard-bus for each account, and guardd-linux answers it at $BUS_SOCKET; a session's programs are sent there in place of the real bus only by guardd-linux's own programs in the kernel, and the account's own programs keep the real bus"
		say "through it a session reaches the desktop's notifications, and the Secret Service only from a credential's own tool: $(bus_items_text "$(secret_items_count "$SECRET_ITEMS")")"
		say "$(bus_account_text "$bus_account")"
	fi
	case $ia_network in
	told | on)
		if ! systemctl is-enabled --quiet "$DNS_UNIT" 2> /dev/null; then
			systemctl enable "$DNS_UNIT" > /dev/null 2>&1 || die "cannot enable $DNS_UNIT"
			say "enabled $DNS_UNIT, so it starts at boot"
		fi
		if [ "$dns_how" = restart ] || ! systemctl is-active --quiet "$DNS_UNIT"; then
			systemctl restart "$DNS_UNIT" || die "cannot start $DNS_UNIT"
		fi
		say "guard-dns, Guard's forwarder of names, runs as $DNS_ACCOUNT's own service $DNS_UNIT, asking guardd-linux at $DNS_SOCKET for its ports and lists"
		;;
	esac
	start_analyse
	start_notifiers "$notify_how"
	say "guard log, guard status and guard coverage show each account its own sessions' blocks, with no sudo, through $REPORT_SOCKET"
	say "guardd-linux writes each decision record to $DECISION_LOG, root's alone, which sudo guard log reads; the journal has only its lines in words: its start and stop, its faults and its counts"

	if agent_on "$ssh_agent"; then
		ia_agent=$(agent_unit_of "$ssh_agent")
		if ! systemctl is-enabled --quiet "$ia_agent" 2> /dev/null; then
			systemctl enable "$ia_agent" > /dev/null 2>&1 || die "cannot enable $ia_agent"
			say "enabled $ia_agent, so it starts at boot"
		fi
		if systemctl is-active --quiet "$ia_agent" && { [ "$agent_program_changed" = yes ] || [ "$agent_unit_changed" = yes ]; }; then
			say "restarting $ia_agent, for its new program or settings: the keys loaded into it are gone, so load them again with ssh-add"
			systemctl restart "$ia_agent" || die "cannot start $ia_agent"
		elif ! systemctl is-active --quiet "$ia_agent"; then
			systemctl start "$ia_agent" || die "cannot start $ia_agent"
		fi
		ia_sock=/run/guard-ssh-$ssh_agent/agent.sock
		ia_i=0
		while [ ! -S "$ia_sock" ] && [ $ia_i -lt 100 ]; do
			sleep 0.05
			ia_i=$((ia_i + 1))
		done
		[ -S "$ia_sock" ] || {
			journalctl -q --no-pager -o cat -u "$ia_agent" | tail -n 20
			die "Guard's SSH agent did not start"
		}
		[ "$(conf_agent)" = "$ssh_agent" ] || write_conf "$bind_tools" "$ssh_agent" "$git_helper"
		say "Guard's SSH agent for uid $ssh_agent runs as $(agent_account_of "$ssh_agent") in $ia_agent, at $ia_sock, which $PROFILE names in SSH_AUTH_SOCK for each login shell"
		say "load your keys into it with ssh-add from your own shell; a session's ssh signs in with them through it, the real ssh alone, by its file, and every other program in a session is refused it"
		say "a shell that is not a login shell, such as a desktop terminal's, may name another agent in SSH_AUTH_SOCK: there no key is protected until it names $ia_sock"
		ia_desk=$(desktop_agents)
		[ -z "$ia_desk" ] || say "warning: $ia_desk"
	elif [ "$ssh_agent" = unnamed ]; then
		[ "$(conf_agent)" = unnamed ] || write_conf "$bind_tools" unnamed "$git_helper"
		say "no SSH agent made: no developer's account can be named, since this was not run through sudo from one; everything else is installed"
		say "until one is made, nothing on Linux keeps a session from an SSH agent's keys; make Guard's for an account with: sudo $BIN/guard-setup ssh-agent enable --user NAME"
	else
		[ "$(conf_agent)" = no ] || write_conf "$bind_tools" no "$git_helper"
		say "Guard's SSH agent is off, so nothing on Linux guards an SSH agent's socket, and every session can have your SSH agent sign with your keys; sudo $BIN/guard-setup ssh-agent enable --user NAME turns it on"
	fi

	if [ "$git_helper" = yes ]; then
		ia_why=$(helper_blocked)
		if [ -z "$ia_why" ]; then
			say "git over HTTPS with stored credentials binds now, through Guard's own helper, $GIT_HELPER, at Yama's ptrace_scope $(proc_value "$SCOPE"), with no sudo from you day to day: gdb and strace keep working. It covers ~/.git-credentials and ~/.config/git/credentials alone; every other tool binds only with --bind-tools"
			say "guardd-linux binds only a program it saw start, so start again any agent session running now"
		else
			say "warning: the git helper cannot bind yet:"
			printf '%s\n' "$ia_why" | sed 's/^/guard-setup:   /'
		fi
	fi
	ia_other=""
	[ "$git_helper" = no ] || ia_other=" other"
	ia_why=$(binding_blocked)
	if [ -z "$ia_why" ]; then
		say "a recorded tool can bind now: core dumps are written to a file, Yama's ptrace_scope is $(proc_value "$SCOPE"), and every program a session starts is given a core limit of 0"
		say "guardd-linux binds only a program it saw start, so start again any agent session running now: a tool it runs already, or starts from a copy of an older process, binds nothing"
		say "the costs: apport makes no crash reports; only root may trace a process, so gdb and strace need sudo; and a script in an agent session or a package's script that raises its own core limit, as some test harnesses do, is refused"
	elif [ "$bind_tools" = no ]; then
		say "no$ia_other tool will bind until Guard is installed with --bind-tools, so each recorded tool's read of its credential from a session is refused, as any other program's is; a session's ssh still uses the SSH agent, judged by its file alone. Why:"
		printf '%s\n' "$ia_why" | sed 's/^/guard-setup:   /'
		say "--bind-tools changes this for the whole machine: it stops, disables and masks apport, so it makes no crash reports; raises ptrace_scope to 2, so gdb and strace need sudo; and gives every program a session starts a core limit of 0, so a script in a session that raises its own core limit is refused; uninstall puts the first two back"
	else
		say "warning: with --bind-tools, no tool binds yet:"
		printf '%s\n' "$ia_why" | sed 's/^/guard-setup:   /'
	fi
	tell_root_groups say

	# Node.js's flag, for an agent installed by npm (node-flag, above).
	[ "${setting:-no}" = yes ] || {
		node_flag "$(node_developer)"
		canaries_step
	}
	case ${exposed:-off} in told | refused) say "$(exposed_on_text "$exposed" "${listing_interval:-60}")" ;; esac
	case ${root_sockets:-$ROOT_SOCKETS_DEFAULT} in scripts | all) say "$(root_sockets_text "$root_sockets")" ;; esac
	bpf_say
	case ${content:-off} in told | refused) say "$(content_on_text "$content" "${handlers:-}")" ;; esac
	case ${analyser_action:-off} in told | paused) say "$(analyser_hold_on_text "$analyser_action" "${analyser_hold:-}" "${analyser_per_day:-3}" "${ia_analyse:-off}")" ;; esac
	case $ia_network in
	told | on)
		say "the network layer: $ia_network, agents' other destinations ${network_agents:-$(conf_value network_agents 2> /dev/null)}, a remote login's ${network_remote:-$(conf_value network_remote 2> /dev/null)}, hosts added: ${network_hosts-$(conf_value network_hosts 2> /dev/null)}"
		if [ "$ia_network" = told ]; then
			ia_names="a script's lookup of a host on its lists has its addresses admitted before the answer goes back, and one of any other host is let through and told, nothing admitted"
		else
			ia_names="a script's and a content session's lookups are answered for a listed host alone, its addresses admitted before the answer goes back, and refused, closed, for any other"
		fi
		say "the network layer's names: guard-dns, Guard's forwarder of names, runs as $DNS_ACCOUNT's own service and asks guardd-linux at $DNS_SOCKET for its ports and lists; $ia_names; an agent's, an exposed session's and a remote session's may ask any name, relayed, its destination told by the name asked rather than by address alone"
		;;
	esac
	mending=new
	remote_last
	mending=no
}

# The remote switch, install's and upgrade's last step: written into
# guardd-linux's unit only once it runs without it,
# then guardd-linux started again, so an install made from an SSH login is
# whole whatever the switch then makes of the login, which is a session from
# then on and refused sudo and any change to Guard; nothing after it asks for
# either. Should guardd-linux not start with it, it is started again without
# it, as on the Mac, setup.conf recording no choice rather than off, and the
# run fails saying so.
remote_last() {
	case ${remote:-off} in told | refused) ;; *) return 0 ;; esac
	daemon_unit_text "$ia_cores$(remote_flags "$remote")" > "$work/unit"
	put "$work/unit" "$UNIT_FILE" 644
	if [ "$put_changed" = yes ] || ! systemctl is-active --quiet "$UNIT"; then
		systemctl daemon-reload || die "systemctl daemon-reload failed"
		restart_daemon || die "cannot start $UNIT"
		wait_started
		rl_started=$?
		[ $rl_started != 2 ] || die "guardd-linux is alive, but has not said within $START_WAIT s that it started with --remote-sessions $remote"
		[ $rl_started = 0 ] || {
			journalctl -q --no-pager -o cat -u "$UNIT" | tail -n 20
			daemon_unit_text "$ia_cores" > "$work/unit"
			put "$work/unit" "$UNIT_FILE" 644
			sed 's/^remote=.*$/remote=/' "$CONF" > "$work/setup.conf"
			put "$work/setup.conf" "$CONF" 644
			systemctl daemon-reload || die "systemctl daemon-reload failed"
			restart_daemon || die "cannot start $UNIT"
			wait_started
			case $? in
			0) ;;
			2) die "guardd-linux did not start with --remote-sessions $remote; without it, it is alive, but has not said within $START_WAIT s that it started; setup.conf records no choice for remote logins, so give --remote-sessions $remote again" ;;
			*) die "guardd-linux did not start with --remote-sessions $remote, nor without it; setup.conf records no choice for remote logins, so give --remote-sessions $remote again" ;;
			esac
			die "guardd-linux did not start with --remote-sessions $remote, so it runs without it, remote logins off; setup.conf records no choice for them, so an install again with --remote-sessions $remote tries again"
		}
	fi
	say "$(remote_on_text "$remote" "$(remote_not_sessions)")"
	if [ "$remote" = told ]; then
		say "told: a refusal there is let through and told, but those of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038, which stay refusals; Guard's programs in the kernel, its SSH agent's proxy and its bus proxy refuse there as in any session"
	fi
	say "sshd's forwarding: $(sshd_forwarding_text "$("$SSHD" -T 2> /dev/null)"); a login's TCP forwards to this machine are not judged by Guard, and DisableForwarding yes in a file of /etc/ssh/sshd_config.d/ closes every kind, which is yours to set"
	rl_why=$(from_ssh_why)
	if [ "${over_ssh:-no}" = yes ] && [ -n "$rl_why" ]; then
		say "$(remote_over_text "$rl_why")"
	fi
}

# Whose git configuration the helper is for, for install's and upgrade's
# first line: the account an earlier install changed it for, or the one
# found now, or none.
helper_for() {
	hf_user=$(helper_kept gitconfig_1_user)
	hf_by="sudo's SUDO_USER"
	[ -z "${developer:-}" ] || hf_by=$developer_by
	if [ -n "$hf_user" ]; then
		echo ", for the git configuration of $hf_user, which an earlier install changed"
	elif [ -n "${dev_name:-}" ]; then
		echo ", for the git configuration of $dev_name, by $hf_by"
	else
		echo ", for no account's git configuration, since none is known by --developer or sudo's SUDO_USER"
	fi
}

# Decoy credentials (R-030): offered at install and off unless --canaries
# asks; planted by the guard command as the developer and recorded in
# Guard's register, $REGISTER. An upgrade reconciles what is there, a
# decoy found gone or changed recorded as left removed; --no-canaries
# removes every decoy still as planted. Nothing here stops the install.
canaries_step() {
	find_developer
	case "$canaries" in
	on)
		if [ -z "$dev_name" ]; then
			echo "   canaries: NOTE: none planted: no developer is known; install again with --developer NAME, or run sudo guard canaries on"
			return 0
		fi
		set -- on --user "$fd_uid"
		;;
	off) set -- off ;;
	*)
		if [ ! -f "$REGISTER" ]; then
			echo "   canaries: off: install with --canaries, or run sudo guard canaries on, to plant decoy credentials nothing legitimate reads, whose every touch is told"
			return 0
		fi
		set -- reconcile
		;;
	esac
	if cs_out="$("$BIN/guard" canaries "$@" 2>&1)"; then
		printf '%s\n' "$cs_out" | sed 's/^/   canaries: /'
	else
		printf '%s\n' "$cs_out" | sed 's/^/   canaries: /'
		echo "   canaries: NOTE: guard canaries $1 did not finish; guard status says what is watched"
	fi
}

# package_record: where the Debian package's postinst asks, with
# GUARD_PACKAGE_RECORD=yes, the package's record that it made or took over
# this install, which its prerm and postrm act on alone; written once every
# check has passed and before anything changes, so a refusal leaves none.
package_record() {
	[ "${GUARD_PACKAGE_RECORD:-}" = yes ] || return 0
	install -d -m 0755 "${PACKAGE_RECORD%/*}"
	printf '%s\n' "# Written by the package guard: it made, or took over, the install of Guard here, which its prerm uninstalls." > "$PACKAGE_RECORD"
	chmod 0644 "$PACKAGE_RECORD"
}

# install_choices ARGS: install's choices, each as ARGS gives it, else as an
# install here recorded it, else its default, checked as install takes them.
install_choices() {
	bind_tools=""
	ssh_agent=""
	# Made only while the agent is.
	ssh_protection=""
	git_helper=""
	session_bus=""
	remote=""
	exposed=""
	root_sockets=""
	listing_interval=""
	content=""
	handlers=""
	tripwire=""
	tripwire_threshold=""
	tripwire_window=""
	# Each rule's setting, as given or else as recorded or else its default,
	# settled below (`rules_settle`).
	disguise=""
	input=""
	history=""
	session_tools=""
	device_capture=""
	device_raw=""
	# As given or recorded, the lists as recorded unless given or cleared.
	volumes=""
	volume_list=""
	volume_own=""
	volume_list_given=no
	volume_own_given=no
	traces=""
	system_secrets=""
	# Told unless given or recorded, settled below beside the foothold switches.
	network=""
	path_lookalike=""
	log_level=decisions
	log_level_given=no
	analyse=off
	analyse_given=no
	analyse_model=""
	analyse_server_user=""
	analyse_server_file=""
	analyse_server_sha256=""
	analyse_detectors=""
	analyser_action=off
	analyser_action_given=no
	analyser_hold=""
	analyser_per_day=""
	analyser_per_day_given=no
	network_agents=""
	network_remote=""
	over_ssh=no
	developer=""
	programs=""
	canaries=""
	bpf_init
	while [ $# -gt 0 ]; do
		case $1 in
		--canaries) canaries=on; shift ;;
		--attach | --signals | --guard-files | --guard-signals | --exec-by-fd | --hidden-attributes | --trace-programs)
			bt_name=${1#--}
			[ $# -ge 2 ] || usage "$1 needs $(bpf_words_said "$bt_name")"
			bpf_set "$bt_name" "$2" || usage "$1 is $(bpf_words_said "$bt_name"), not $2"
			shift 2
			;;
		--volumes)
			[ $# -ge 2 ] || usage "--volumes needs off or told"
			case $2 in off | told) volumes=$2 ;; refused) usage "--volumes is off or told, not refused: fanotify reports a use after it is made, so Linux can tell a use and cannot refuse it" ;; *) usage "--volumes is off or told, not $2" ;; esac
			shift 2
			;;
		--volume | --volume-own)
			vo_flag=$1
			[ $# -ge 2 ] || usage "$vo_flag needs a mount point"
			[ "$(volume_mount_ok "$2")" = yes ] || usage "$vo_flag is a mount point: an absolute path of letters, digits and . _ + - @ : , = / alone, with no trailing / and no . or .. folder, at most 4095 bytes, not $2"
			if [ "$vo_flag" = --volume ]; then
				[ "$volume_list_given" != cleared ] || usage "--no-volume clears the list, so --volume may not be given with it"
				volume_list="${volume_list:+$volume_list }$2"
				volume_list_given=yes
			else
				[ "$volume_own_given" != cleared ] || usage "--no-volume-own clears the list, so --volume-own may not be given with it"
				volume_own="${volume_own:+$volume_own }$2"
				volume_own_given=yes
			fi
			shift 2
			;;
		--no-volume)
			[ "$volume_list_given" != yes ] || usage "--no-volume clears the list, so --volume may not be given with it"
			volume_list=""
			volume_list_given=cleared
			shift
			;;
		--no-volume-own)
			[ "$volume_own_given" != yes ] || usage "--no-volume-own clears the list, so --volume-own may not be given with it"
			volume_own=""
			volume_own_given=cleared
			shift
			;;
		--analyse-detector)
			[ $# -ge 2 ] || usage "--analyse-detector needs DETECTOR=off, shadow or told"
			case $2 in *[!a-z_=]* | *=*=* | =* | *=) usage "--analyse-detector is DETECTOR=off, shadow or told, not $2" ;; *=*) ;; *) usage "--analyse-detector is DETECTOR=off, shadow or told, not $2" ;; esac
			analyse_detectors="${analyse_detectors:+$analyse_detectors }$2"
			shift 2
			;;
		--analyser-action)
			[ $# -ge 2 ] || usage "--analyser-action needs off, told or paused"
			[ "$analyser_action_given" = no ] || usage "--analyser-action is given once"
			case $2 in off | told | paused) analyser_action=$2 ;; *) usage "--analyser-action is off, told or paused, not $2" ;; esac
			analyser_action_given=yes
			shift 2
			;;
		--analyser-hold)
			[ $# -ge 2 ] || usage "--analyser-hold needs a detector's name"
			case $2 in '' | *[!a-z_]*) usage "--analyser-hold is the name of one detector, in lower-case letters and _ alone, not $2" ;; esac
			analyser_hold="${analyser_hold:+$analyser_hold }$2"
			shift 2
			;;
		--analyser-per-day)
			[ $# -ge 2 ] || usage "--analyser-per-day needs a number of pauses"
			[ "$analyser_per_day_given" = no ] || usage "--analyser-per-day is given once"
			analyser_per_day=$2
			analyser_per_day_given=yes
			shift 2
			;;
		--analyse)
			[ $# -ge 2 ] || usage "--analyse needs on or off"
			case $2 in on | off) analyse=$2 analyse_given=yes ;; *) usage "--analyse is on or off, not $2" ;; esac
			shift 2
			;;
		--analyse-model)
			[ $# -ge 2 ] || usage "--analyse-model needs a model's name"
			[ "$(analyse_model_ok "$2")" = yes ] || usage "--analyse-model is a model's name of at most 200 letters, digits and . _ : / + @ -, not $2"
			analyse_model=$2
			shift 2
			;;
		--analyse-server-user)
			[ $# -ge 2 ] || usage "--analyse-server-user needs an account's name"
			[ "$(analyse_account_ok "$2")" = yes ] || usage "--analyse-server-user is an account's name of lower-case letters, digits, _ and -, not root's, not $2"
			analyse_server_user=$2
			shift 2
			;;
		--analyse-server-file)
			[ $# -ge 2 ] || usage "--analyse-server-file needs a program's absolute path"
			case $2 in /*) ;; *) usage "--analyse-server-file is a program's absolute path, not $2" ;; esac
			analyse_server_file=$2
			shift 2
			;;
		--no-canaries) canaries=off; shift ;;
		--content-sessions)
			[ $# -ge 2 ] || usage "--content-sessions needs off, told or refused"
			case $2 in off | told | refused) content=$2 ;; *) usage "--content-sessions is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--handler)
			[ $# -ge 2 ] || usage "--handler needs NAME=own:PATH, NAME=child:PATH or NAME=mediator:PATH"
			[ "$(handler_line_ok "$2")" = yes ] || usage "--handler is NAME=own:PATH, NAME=child:PATH or NAME=mediator:PATH, PATH a program's absolute path of letters, digits and / . _ + - alone, not $2"
			handlers="${handlers:+$handlers }$2"
			shift 2
			;;
		--log-level)
			[ $# -ge 2 ] || usage "--log-level needs decisions, sessions or all"
			case $2 in decisions | sessions | all) log_level=$2 log_level_given=yes ;; *) usage "--log-level is decisions, sessions or all, not $2" ;; esac
			shift 2
			;;
		--tripwire)
			[ $# -ge 2 ] || usage "--tripwire needs off, told, paused or stopped"
			case $2 in off | told | paused | stopped) tripwire=$2 ;; *) usage "--tripwire is off, told, paused or stopped, not $2" ;; esac
			shift 2
			;;
		--input)
			[ $# -ge 2 ] || usage "--input needs off, told or refused"
			case $2 in off | told | refused) input=$2 ;; *) usage "--input is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--traces)
			[ $# -ge 2 ] || usage "--traces needs off, told or refused"
			case $2 in off | told | refused) traces=$2 ;; *) usage "--traces is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--history)
			[ $# -ge 2 ] || usage "--history needs off or told"
			case $2 in off | told) history=$2 ;; refused) usage "--history is off or told, not refused: most interactive shells rewrite their history when they end, so a refusal would break the shell" ;; *) usage "--history is off or told, not $2" ;; esac
			shift 2
			;;
		--system-secrets)
			[ $# -ge 2 ] || usage "--system-secrets needs off, told or refused"
			case $2 in off | told | refused) system_secrets=$2 ;; *) usage "--system-secrets is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--device-capture)
			[ $# -ge 2 ] || usage "--device-capture needs off, told or refused"
			case $2 in off | told | refused) device_capture=$2 ;; *) usage "--device-capture is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--device-raw)
			[ $# -ge 2 ] || usage "--device-raw needs off, told or refused"
			case $2 in off | told | refused) device_raw=$2 ;; *) usage "--device-raw is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--session-tools)
			[ $# -ge 2 ] || usage "--session-tools needs off or told"
			case $2 in off | told) session_tools=$2 ;; *) usage "--session-tools is off or told, not $2" ;; esac
			shift 2
			;;
		--tripwire-threshold)
			[ $# -ge 2 ] || usage "--tripwire-threshold needs a number of refusals"
			[ "$(tripwire_threshold_ok "$2")" = yes ] || usage "--tripwire-threshold is a whole number of refusals from 1 to 64, not $2"
			tripwire_threshold=$2
			shift 2
			;;
		--tripwire-window-s)
			[ $# -ge 2 ] || usage "--tripwire-window-s needs a number of seconds"
			[ "$(listing_interval_ok "$2")" = yes ] || usage "--tripwire-window-s is a whole number of seconds from 1 to 86400, not $2"
			tripwire_window=$2
			shift 2
			;;
		--disguise)
			[ $# -ge 2 ] || usage "--disguise needs off or told"
			case $2 in off | told) disguise=$2 ;; *) usage "--disguise is off or told, not $2" ;; esac
			shift 2
			;;
		--exposed-sessions)
			[ $# -ge 2 ] || usage "--exposed-sessions needs off, told or refused"
			case $2 in off | told | refused) exposed=$2 ;; *) usage "--exposed-sessions is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--listing-interval-s)
			[ $# -ge 2 ] || usage "--listing-interval-s needs a number of seconds"
			[ "$(listing_interval_ok "$2")" = yes ] || usage "--listing-interval-s is a whole number of seconds from 1 to 86400, not $2"
			listing_interval=$2
			shift 2
			;;
		--network)
			[ $# -ge 2 ] || usage "--network needs off, told or on"
			case $2 in off | told | on) network=$2 ;; *) usage "--network is off, told or on, not $2" ;; esac
			shift 2
			;;
		--network-agents)
			[ $# -ge 2 ] || usage "--network-agents needs told or refused"
			case $2 in told | refused) network_agents=$2 ;; *) usage "--network-agents is told or refused, not $2" ;; esac
			shift 2
			;;
		--network-remote)
			[ $# -ge 2 ] || usage "--network-remote needs off, told or refused"
			case $2 in off | told | refused) network_remote=$2 ;; *) usage "--network-remote is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--remote-sessions)
			[ $# -ge 2 ] || usage "--remote-sessions needs off, told or refused"
			case $2 in off | told | refused) remote=$2 ;; *) usage "--remote-sessions is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--remote-over-ssh)
			over_ssh=yes
			shift
			;;
		--programs)
			[ $# -ge 2 ] || usage "--programs needs a folder"
			programs=$2
			shift 2
			;;
		--session-bus)
			[ $# -ge 2 ] || usage "--session-bus needs told or refused"
			case $2 in told | refused) session_bus=$2 ;; *) usage "--session-bus is told or refused, not $2" ;; esac
			shift 2
			;;
		--root-sockets)
			[ $# -ge 2 ] || usage "--root-sockets needs told, scripts or all"
			case $2 in told | scripts | all) root_sockets=$2 ;; *) usage "--root-sockets is told, scripts or all, not $2" ;; esac
			shift 2
			;;
		--path-lookalike)
			[ $# -ge 2 ] || usage "--path-lookalike needs off, told or refused"
			case $2 in off | told | refused) path_lookalike=$2 ;; *) usage "--path-lookalike is off, told or refused, not $2" ;; esac
			shift 2
			;;
		--bind-tools) on_or_off bind_tools yes; shift ;;
		--no-bind-tools) on_or_off bind_tools no; shift ;;
		--ssh-agent) on_or_off ssh_agent yes; shift ;;
		--no-ssh-agent) on_or_off ssh_agent no; shift ;;
		--ssh-protection) on_or_off ssh_protection yes; shift ;;
		--no-ssh-protection) on_or_off ssh_protection no; shift ;;
		--git-helper) on_or_off git_helper yes; shift ;;
		--no-git-helper) on_or_off git_helper no; shift ;;
		--developer)
			[ $# -ge 2 ] || usage "--developer needs an account's name"
			developer=$2
			shift 2
			;;
		*) usage "unknown argument $1" ;;
		esac
	done
	rf_remote=""
	rf_exposed=""
	rf_interval=""
	rf_content=""
	rf_handlers=""
	rf_network=""
	rf_root=""
	[ ! -f "$CONF" ] || recorded_footholds
	remote=${remote:-${rf_remote:-$REMOTE_DEFAULT}}
	exposed=${exposed:-${rf_exposed:-$EXPOSED_DEFAULT}}
	root_sockets=${root_sockets:-${rf_root:-$ROOT_SOCKETS_DEFAULT}}
	content=${content:-${rf_content:-off}}
	network=${network:-${rf_network:-told}}
	# Judged by what is given, before what is recorded fills the rest.
	case $network in off) [ -z "$network_agents$network_remote" ] || usage "--network-agents and --network-remote say how the network layer judges agents and remote logins; give --network told or on too" ;; esac
	bpf_settle
	rules_settle
	[ -n "$ssh_agent" ] || ssh_agent=$(conf_agent)
	[ "$ssh_agent" = no ] || ssh_agent=yes
	[ -n "$handlers" ] || [ "$content" = off ] || handlers=$rf_handlers
	case $exposed in off) [ -z "$listing_interval" ] || usage "--listing-interval-s says how often the listing marks listeners; give --exposed-sessions told or refused too" ;; esac
	listing_interval=${listing_interval:-${rf_interval:-60}}
	case $content in
	off) [ -z "$handlers" ] || usage "--handler names a content handler's image; give --content-sessions told or refused too" ;;
	*) [ -n "$handlers" ] || usage "--content-sessions $content needs a handler: give --handler NAME=own:PATH for each of its own images" ;;
	esac
	case $tripwire in off) [ -z "$tripwire_threshold$tripwire_window" ] || usage "--tripwire-threshold and --tripwire-window-s set the tripwire's count; with --tripwire off nothing is counted" ;; esac
	tripwire_count
	# The volumes: what is recorded where not given; told on a first install,
	# and off over an install that records none. The lists are kept with the
	# setting off, as the record of what a later --volumes told takes up
	# again; the unit gives none with off, which the daemon would refuse.
	iv_set=""
	iv_list=""
	iv_own=""
	if [ -f "$CONF" ]; then
		iv_set=$(conf_value volumes)
		iv_list=$(conf_value volume_list)
		iv_own=$(conf_value volume_own)
	fi
	if [ ! -f "$CONF" ]; then
		volumes=${volumes:-told}
		if [ "$volumes$volume_own_given" = toldno ]; then
			iv_own=$(home_volume "$(user_home "${developer:-${SUDO_USER:-}}")")
			case " $volume_list " in *" $iv_own "*) iv_own="" ;; esac
		fi
	fi
	volumes=${volumes:-${iv_set:-off}}
	case $volumes in
	off) [ "$volume_list_given$volume_own_given" = nono ] || [ -z "$volume_list$volume_own" ] || usage "--volume and --volume-own say which volumes are judged; give --volumes told too" ;;
	esac
	[ "$volume_list_given" != no ] || volume_list=$iv_list
	[ "$volume_own_given" != no ] || volume_own=$iv_own
	[ "$(volume_list_ok "$volume_list")" = yes ] || usage "--volume names at most 64 different mount points"
	[ "$(volume_list_ok "$volume_own")" = yes ] || usage "--volume-own names at most 64 different mount points"
	iv_both=$(volume_overlap "$volume_list" "$volume_own")
	[ -z "$iv_both" ] || usage "--volume and --volume-own both name $iv_both, which cannot be removable and the developer's own"
	# What is recorded is kept, but for each option given; the model and the
	# detectors' states while the analyser is on. Where nothing is recorded and
	# no --analyse given, the analyser is on if the folder holds it, and tells a
	# burst of discovery from the programs a session runs.
	ic_named=$analyse_detectors
	ic_was=""
	ic_level=""
	if [ -f "$CONF" ]; then
		ic_was=$(conf_value analyse)
		ic_level=$(conf_value log_level)
		[ "$log_level_given" = yes ] || case $ic_level in '' | decisions | sessions | all) ;; *) die "$CONF records $ic_level for the decision log's level, neither decisions, sessions nor all; give --log-level" ;; esac
	fi
	ic_model=$analyse_model ic_user=$analyse_server_user ic_file=$analyse_server_file
	ic_states=$analyse_detectors ic_hold=$analyser_hold
	if [ -n "$ic_was" ]; then
		ic_on=$analyse ic_action=$analyser_action ic_day=$analyser_per_day
		analyse_recorded
		[ "$analyse_given" = no ] || analyse=$ic_on
		if [ "$analyse" = off ]; then
			analyse_model="" analyse_server_user="" analyse_server_sha256="" analyse_detectors=""
		fi
		if [ -n "$ic_model$ic_user$ic_file" ]; then
			# Its server's file is read and its digest recorded anew.
			if [ -n "$ic_model" ]; then
				analyse_model=$ic_model analyse_server_user=$ic_user
			else
				analyse_server_user=${ic_user:-$analyse_server_user}
			fi
			analyse_server_file=$ic_file analyse_server_sha256=""
		fi
		[ "$analyser_action_given" = no ] || analyser_action=$ic_action
		if [ -n "$ic_hold" ] || [ "$analyser_action" = off ]; then analyser_hold=$ic_hold; fi
		if [ "$analyser_per_day_given" = yes ]; then
			analyser_per_day=$ic_day
		elif [ "$analyser_action" != off ]; then
			analyser_per_day_given=yes
		fi
		analyse_detectors=$(analyse_merged "$analyse_detectors" "$ic_states" "$analyser_hold")
	elif [ "$analyse_given" = no ] && { [ "$log_level_given" = no ] || [ "$log_level" != decisions ]; } && [ -f "$programs/guard-analyse" ] && [ -f "$programs/guard-analyse.service" ]; then
		analyse=on
		analyse_detectors=$(analyse_merged discovery_burst=told "$ic_states" "$ic_hold")
		if [ "$log_level_given" = no ] && [ "$ic_level" != all ] && [ "$(analyse_reads_files "$ic_states" "$ic_hold")" = no ]; then log_level=sessions log_level_given=yes; fi
	fi
	# The level recorded goes with the analyser as it was.
	if [ "$log_level_given" = no ] && [ -n "$ic_level" ] && [ "$analyse" = "${ic_was:-off}" ]; then
		if [ "$analyse" = off ] || [ "$(analyse_reads_files "$ic_states" "$ic_hold")" = no ]; then log_level=$ic_level log_level_given=yes; fi
	fi
	[ "$analyse" != on ] || analyse_detectors=$(outside_kept "$analyse_detectors" "$ic_named")
	# The analyser reads the opens, creates and moves of a session, which the
	# decision log writes at the level all alone, so with it on the level is all
	# unless --log-level says otherwise.
	if [ "$analyse" = on ] && [ "$log_level_given" = no ]; then log_level=all; fi
	case $analyser_action in
	off) { [ -z "$analyser_hold" ] && [ "$analyser_per_day_given" = no ]; } || usage "--analyser-hold and --analyser-per-day say which detectors may have a session paused and how many a day; with the action off nothing is paused, so give --analyser-action told or paused too" ;;
	esac
	[ "$analyser_per_day_given" = yes ] || analyser_per_day=3
	choice_why=$(analyser_problem "$analyser_action" "$analyser_hold" "$analyser_per_day")
	[ -z "$choice_why" ] || usage "$choice_why"
	choice_why=$(analyse_set_problem "$analyse" "$analyser_hold" "$analyse_detectors")
	[ -z "$choice_why" ] || usage "$choice_why"
	case $analyse in
	off) [ -z "$analyse_model$analyse_server_user$analyse_server_file" ] || usage "--analyse-model and the options that name its server say what the analyser asks; give --analyse on too" ;;
	esac
	[ -n "$analyse_model" ] || [ -z "$analyse_server_user$analyse_server_file" ] || usage "--analyse-server-user and --analyse-server-file name the server of the model --analyse-model names; give it too"
	if [ -n "$analyse_model" ] && [ -z "$analyse_server_sha256" ]; then
		analyse_server_user=${analyse_server_user:-$ANALYSE_SERVER_USER}
		analyse_server_file=${analyse_server_file:-$ANALYSE_SERVER_FILE}
	fi
}

# The command that takes this install away: apt's where the package made it.
uninstall_command() {
	if [ -f "$PACKAGE_RECORD" ]; then echo "sudo apt remove guard"; else echo "sudo $BIN/guard-setup uninstall"; fi
}

# What the running guardd-linux has said since it started, for the screens.
daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	[ -z "$ds_inv" ] || journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null
}

# install_screen SAID: an install's last screen, in plain words for someone
# new to Guard: what is refused now, what is not, from this install's own
# choices and from what guardd-linux, SAID, says it could not do here, what to
# do next, and how to take Guard off again.
install_screen() {
	echo
	echo "Guard is on, and starts with this machine."
	echo
	echo "Refused from now on, to coding agents (Claude Code, Codex, Gemini CLI, Copilot CLI, OpenCode, Cursor's agent, Aider, Kiro CLI, Cline, OpenClaw) and to install and build scripts (npm, cargo, Python, Ruby):"
	echo "  - reading your credentials: SSH keys, cloud, git and GitHub logins, browser passwords and the like"
	echo "  - planting code that runs later: shell profiles, autostart, cron, services"
	echo "  - sudo, and stopping or changing Guard"
	is_remote=$(conf_value remote)
	[ "$is_remote" != refused ] || echo "All of it is refused to what runs in a login over SSH too, sudo among it (--remote-sessions refused)."
	echo "Not refused:"
	echo "  - anything you run yourself, malware you start by mistake included: Guard is not an antivirus"
	case $1 in
	*"warning: A SESSION'S REMOVALS, RENAMES, TRUNCATIONS AND HARD LINKS OF YOUR FILES ARE NOT COUNTED"*) echo "  - your other files, which an agent reads and changes as before; of many outside its project at once, writing in them is refused, but not removing, renaming or emptying them: guard status says more" ;;
	*) echo "  - your other files, which an agent reads and changes as before, but for many outside its project at once" ;;
	esac
	case $(conf_value network):$(conf_value network_agents) in
	told:*) echo "  - connections over the network, which are told, not refused" ;;
	on:refused) ;;
	on:*) echo "  - an agent's connections over the network, which are told; a script's to anywhere but its package registry are refused" ;;
	*) echo "  - connections over the network, which Guard does not look at here (--network off)" ;;
	esac
	case $is_remote in
	told) echo "  - what runs in a login over SSH, which is told, but for sudo, planting code that runs later and changing Guard, which are refused there too" ;;
	refused) ;;
	*) echo "  - what runs in a login over SSH, unless it is an agent or an install script itself" ;;
	esac
	is_agent=$(conf_agent)
	agent_on "$is_agent" || echo "  - signing with the keys in your SSH agent, since Guard's own agent is not on"
	is_who=${developer:-${SUDO_USER:-root}}
	is_groups=""
	[ "$is_who" = root ] || is_groups=$(root_groups "$is_who")
	# disk is no socket, so no choice of --root-sockets reaches it.
	if [ "$(conf_value root_sockets)" = all ]; then
		case " $is_groups " in *" disk "*) is_groups=disk ;; *) is_groups="" ;; esac
	fi
	[ -z "$is_groups" ] || echo "  - becoming root through $is_groups, which $is_who is in, so an agent can too; $(leave_groups "$is_who" "$is_groups")"
	case $1 in
	*"warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED"*) echo "  - having another program of yours, such as your user manager or tmux, start something outside the session: this kernel did not take Guard's own programs; $BIN/guard-setup status says why" ;;
	*) grep -q -e ' --bus-proxy ' -e ' --session-bus refused' "$UNIT_FILE" 2> /dev/null || echo "  - having your user manager start something outside the session, over the session bus, which is told, not refused: Guard's bus proxy is not installed" ;;
	esac
	is_found=$(agents_look "$(user_home "$is_who")" | sed -e 's/^[a-z]*:/  - /')
	[ -z "$is_found" ] || printf '\nCoding agents found here, for %s:\n%s\n' "$is_who" "$is_found"
	echo
	echo "Now, from your own terminal:"
	echo "  1. run guard self-test, which shows Guard refusing"
	echo "  2. start again any agent that is running, so that it is held from its start and told why it is refused something"
	! agent_on "$is_agent" || echo "  3. log out and in again, then run ssh-add: your SSH agent is Guard's now, and starts with no keys in it"
	echo
	echo "Three commands worth knowing:"
	echo "  guard status      whether Guard is on, and how it is set"
	echo "  guard log         what was refused, in plain words, and the command that lets it through"
	echo "  guard pause 15m   lets agents read most of your credentials for 15 minutes; asks for your password"
	echo
	echo "To take Guard off again: $(uninstall_command)"
}

# conf_changes OLD NEW: the settings that differ between two texts of
# setup.conf, a line for each, with what it was.
conf_changes() {
	printf '%s\n' "$2" | grep '=' | grep -v '^#' | while IFS= read -r cg_line; do
		cg_key=${cg_line%%=*}
		printf '%s\n' "$1" | grep -q -x -F -e "$cg_line" && continue
		if printf '%s\n' "$1" | grep -q "^$cg_key="; then
			cg_was=$(printf '%s\n' "$1" | sed -n "s/^$cg_key=//p" | head -n 1)
			echo "$cg_line, which was ${cg_was:-empty}"
		elif [ -n "${cg_line#*=}" ]; then
			echo "$cg_line, new in this version"
		fi
	done
}

# Each installed program with its SHA-256, a line for each.
program_sums() {
	for pg_f in "$BIN"/*; do
		[ -f "$pg_f" ] || continue
		printf '%s %s\n' "$(sha256sum < "$pg_f" | cut -d' ' -f1)" "${pg_f##*/}"
	done
}

# What was here before an install or an upgrade, for last_screen: setup.conf's
# text and each program, or nothing where guardd-linux was not running, as
# after an install cut short.
note_before() {
	before_conf=""
	before_sums=""
	[ -f "$CONF" ] && systemctl is-active --quiet "$UNIT" 2> /dev/null || return 0
	before_conf=$(cat "$CONF")
	before_sums=$(program_sums)
}

# leave_groups NAME GROUPS: how NAME leaves each of GROUPS.
leave_groups() {
	lg_out=""
	for lg_g in $2; do lg_out="$lg_out, sudo gpasswd --delete $1 $lg_g"; done
	case $2 in
	*' '*) echo "to leave them:${lg_out#,}" ;;
	*) echo "to leave it:${lg_out#,}" ;;
	esac
}

# The last screen: what an install is, where Guard was not running here
# before, or else what changed.
last_screen() {
	if [ -n "$before_conf" ]; then
		changes_screen "$before_conf" "$before_sums"
	else
		install_screen "$(daemon_said)"
	fi
}

# changes_screen CONF SUMS: which programs an install or upgrade over Guard
# replaced and what it did to the settings, from what note_before kept, and
# what the restart of each service ended.
changes_screen() {
	us_new=$(program_sums | while IFS= read -r us_line; do
		printf '%s\n' "$2" | grep -q -x -F -e "$us_line" || printf '%s ' "${us_line#* }"
	done)
	echo
	echo "Guard is on. What changed:"
	if [ -n "$us_new" ]; then
		echo "  - programs replaced: ${us_new% }"
	else
		echo "  - no program: each is byte for byte the one that was here, so if you built a newer version, this was not it"
	fi
	us_conf=$(conf_changes "$1" "$(cat "$CONF")")
	if [ -z "$us_conf" ]; then
		echo "  - no setting: each is as you had it"
	else
		echo "  - these settings; every other is as you had it:"
		printf '%s\n' "$us_conf" | sed 's/^/      /'
	fi
	[ "${restart:-no}" != yes ] || echo "  - guardd-linux started again, so each exception given with guard allow has ended"
	if agent_on "$(conf_agent)" && { [ "${agent_program_changed:-no}" = yes ] || [ "${agent_unit_changed:-no}" = yes ]; }; then
		echo "  - Guard's SSH agent started again, so run ssh-add to load your keys into it"
	fi
	[ ! -f "$CHANGES" ] || echo "What is new in it: zless $CHANGES"
}

cmd_install() {
	install_choices "$@"
	# Every install records this one, so a record without it is not whole.
	[ ! -f "$CONF" ] || case $(conf_value bind_tools) in yes | no) ;; *) die "$CONF is damaged: it records no choice for --bind-tools, so the settings in it cannot be kept. Nothing was changed. Put the file back from a backup, or remove Guard and install it again with the settings you want" ;; esac
	# Whoever runs this, the settings stay the account's they were made for.
	ci_named=$developer
	if [ -z "$developer" ]; then
		developer=$(recorded_developer)
		[ -z "$developer" ] || developer_by="the install's record"
	fi
	ci_ssh=$(from_ssh_why)
	ci_from=no
	[ -z "$ci_ssh" ] || ci_from=yes
	ci_why=$(remote_refusal "$remote" "$ci_from" "$over_ssh" "$ci_ssh")
	[ -z "$ci_why" ] || die "$ci_why"
	preflight
	preflight_install
	say_lacks
	# For the account --developer names, or else the one that ran sudo, by
	# the number sudo gives; with neither, as under an unattended apt or from
	# a root shell, everything else is installed and the agent is left to
	# ssh-agent enable, or one made earlier is kept while
	# its account is there.
	pick_developer
	if [ "$ssh_agent" = no ]; then
		ssh_agent=$(agent_choice install-off "${SUDO_UID:-}" no "")
	else
		ci_kept=$(conf_agent)
		agent_on "$ci_kept" && getent passwd "$ci_kept" > /dev/null || ci_kept=""
		# The agent recorded may be another account's than the developer's.
		if [ -n "$ci_kept" ] && [ -z "$ci_named" ]; then ssh_agent=$ci_kept; else ssh_agent=$(agent_choice install "$dev_uid" "$dev_named" "$ci_kept"); fi
	fi
	check_programs
	check_analyse
	# Each handler's line, by the guardd-linux being installed and dpkg's
	# record, before anything changes.
	[ "$content" = off ] || check_handlers "$programs" "$handlers"
	check_places
	# The developer's account, judged before anything changes.
	[ "$git_helper" = no ] || find_developer
	if [ -f "$CONF" ]; then
		ci_was=$(conf_value bind_tools)
		ci_agent=$(conf_agent)
		ci_helper=$(conf_value git_helper)
		say "Guard is installed here already, with --bind-tools ${ci_was:-no}, its SSH agent $(agent_state_text "$ci_agent"), the git helper ${ci_helper:-off}, remote logins ${rf_remote:-off}, content handlers' children ${rf_content:-off}, listeners' children ${rf_exposed:-off} and the network layer ${rf_network:-not recorded}: the choices given now replace those recorded, and every other setting is kept"
	fi
	ci_unusual=$(unusual_settings)
	ci_say="on$(helper_for)"
	[ "$git_helper" = yes ] || ci_say=off
	say "installing Guard for this developer's machine, --bind-tools $bind_tools, its SSH agent $(agent_state_text "$ssh_agent"), ssh's protection $(ssh_protection_text), the git helper $ci_say, remote logins $remote, content handlers' children $content, listeners' children $exposed, the network layer $network"
	say_developer
	note_before
	package_record
	install_all
	say "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
	say "installed"
	last_screen
	unusual_kept "$ci_unusual"
}

# recorded_footholds: each foothold switch setup.conf records, and the network
# layer's, checked, in rf_remote, rf_exposed, rf_interval, rf_content,
# rf_handlers and rf_network, each empty where the install recorded none;
# dies on a value no switch takes.
recorded_footholds() {
	rf_remote=$(conf_value remote)
	case $rf_remote in '' | off | told | refused) ;; *) die "$CONF records $rf_remote for the remote switch, neither off, told nor refused" ;; esac
	rf_exposed=$(conf_value exposed)
	case $rf_exposed in '' | off | told | refused) ;; *) die "$CONF records $rf_exposed for the exposed switch, neither off, told nor refused" ;; esac
	rf_interval=$(conf_value listing_interval_s)
	[ -z "$rf_interval" ] || [ "$(listing_interval_ok "$rf_interval")" = yes ] || die "$CONF records $rf_interval for the listing's interval, not a whole number of seconds from 1 to 86400"
	rf_content=$(conf_value content)
	case $rf_content in '' | off | told | refused) ;; *) die "$CONF records $rf_content for the content switch, neither off, told nor refused" ;; esac
	rf_network=$(conf_value network)
	case $rf_network in '' | off | told | on) ;; *) die "$CONF records $rf_network for the network layer, neither off, told nor on" ;; esac
	rf_root=$(conf_value root_sockets)
	case $rf_root in '' | told | scripts | all) ;; *) die "$CONF records $rf_root for the sockets as good as root, none of told, scripts and all" ;; esac
	rf_handlers=$(conf_value handlers)
	for rr_line in $rf_handlers; do
		[ "$(handler_line_ok "$rr_line")" = yes ] || die "$CONF records $rr_line among the content handlers, not NAME=own:PATH, NAME=child:PATH or NAME=mediator:PATH"
	done
}

# tripwire_count: the tripwire's threshold and window as given, else as
# recorded, else 5 within 600 s; dies on a recorded one that is no number.
tripwire_count() {
	tripwire_threshold=${tripwire_threshold:-$(conf_value tripwire_threshold)}
	tripwire_threshold=${tripwire_threshold:-5}
	[ "$(tripwire_threshold_ok "$tripwire_threshold")" = yes ] || die "$CONF records $tripwire_threshold for the tripwire's threshold, not a whole number of refusals from 1 to 64"
	tripwire_window=${tripwire_window:-$(conf_value tripwire_window_s)}
	tripwire_window=${tripwire_window:-600}
	[ "$(listing_interval_ok "$tripwire_window")" = yes ] || die "$CONF records $tripwire_window for the tripwire's window, not a whole number of seconds from 1 to 86400"
}

# reconcile_recorded: every switch guard-setup.sh keeps in setup.conf, read
# from it and validated, for a command that leaves every one of them as it
# finds them: upgrade, and network add and remove, which change only the
# network layer's own hosts. Sets bind_tools, git_helper (and
# cu_unrecorded, yes for one recorded before the helper had a choice),
# session_bus, remote, exposed and listing_interval, content and handlers,
# tripwire with its threshold and window, traces, disguise, the decision log's level, the
# analyser with its model and its server's account and digest, the analyser's
# pause with its detectors and number a day, and the network layer with its
# agents, remote switch and hosts; dies where setup.conf records a value none
# of these takes.
reconcile_recorded() {
	# Whoever runs this, the settings stay the account's they were made for.
	if [ -z "${developer:-}" ]; then
		developer=$(recorded_developer)
		[ -z "$developer" ] || developer_by="the install's record"
	fi
	bind_tools=$(conf_value bind_tools)
	case $bind_tools in yes | no) ;; *) die "$CONF records no choice for --bind-tools" ;; esac
	# An install from before the helper had a choice: on, as install's
	# default is.
	git_helper=$(conf_value git_helper)
	cu_unrecorded=no
	case $git_helper in
	yes | no) ;;
	'')
		git_helper=yes
		cu_unrecorded=yes
		;;
	*) die "$CONF records $git_helper for the git helper, neither yes nor no" ;;
	esac
	# An install from before ssh's protection had a choice: on, as
	# install's default is.
	ssh_protection=$(conf_value ssh_protection)
	cu_ssh_unrecorded=no
	case $ssh_protection in
	yes | no) ;;
	'')
		ssh_protection=yes
		cu_ssh_unrecorded=yes
		;;
	*) die "$CONF records $ssh_protection for ssh's protection, neither yes nor no" ;;
	esac
	# An install from before the session bus had a choice: told.
	session_bus=$(conf_value session_bus)
	case $session_bus in told | refused) ;; '') session_bus=told ;; *) die "$CONF records $session_bus for the session bus, neither told nor refused" ;; esac
	# An install from before each foothold switch: off, the listing a minute
	# apart, and no handler.
	recorded_footholds
	remote=${rf_remote:-off}
	exposed=${rf_exposed:-off}
	listing_interval=${rf_interval:-60}
	content=${rf_content:-off}
	root_sockets=${rf_root:-$ROOT_SOCKETS_DEFAULT}
	bpf_init
	bpf_settle
	handlers=$rf_handlers
	case $content in
	off) [ -z "$handlers" ] || die "$CONF records content handlers with the content switch off" ;;
	*) [ -n "$handlers" ] || die "$CONF records the content switch $content with no handler" ;;
	esac
	# An install from before the probing tripwire: told, past 5 within 600 s.
	tripwire=$(conf_value tripwire)
	case $tripwire in off | told | paused | stopped) ;; '') tripwire=told ;; *) die "$CONF records $tripwire for the tripwire, neither off, told, paused nor stopped" ;; esac
	tripwire_threshold=""
	tripwire_window=""
	tripwire_count
	# An install from before R-035's setting: told.
	input=$(conf_value input)
	case $input in off | told | refused) ;; '') input=told ;; *) die "$CONF records $input for the display, audio and accessibility servers, neither off, told nor refused" ;; esac
	# An install from before R-100's setting: told.
	history=$(conf_value history)
	case $history in off | told) ;; '') history=told ;; *) die "$CONF records $history for the history writes, neither off nor told" ;; esac
	# An install from before R-103's setting: told.
	session_tools=$(conf_value session_tools)
	case $session_tools in off | told) ;; '') session_tools=told ;; *) die "$CONF records $session_tools for the programs a session runs, neither off nor told" ;; esac
	# An install from before R-102's settings: capture told, raw refused.
	device_capture=$(conf_value device_capture)
	case $device_capture in off | told | refused) ;; '') device_capture=told ;; *) die "$CONF records $device_capture for the devices a session captures with, neither off, told nor refused" ;; esac
	device_raw=$(conf_value device_raw)
	case $device_raw in off | told | refused) ;; '') device_raw=refused ;; *) die "$CONF records $device_raw for the raw devices a session opens, neither off, told nor refused" ;; esac
	# An install that records none: off, which the unit is then written as.
	volumes=$(conf_value volumes)
	case $volumes in off | told) ;; '') volumes=off ;; *) die "$CONF records $volumes for the volumes, neither off nor told" ;; esac
	volume_list=$(conf_value volume_list)
	volume_own=$(conf_value volume_own)
	[ "$(volume_list_ok "$volume_list")" = yes ] || die "$CONF records $volume_list among the removable volumes, not at most 64 different mount points"
	[ "$(volume_list_ok "$volume_own")" = yes ] || die "$CONF records $volume_own among the developer's own volumes, not at most 64 different mount points"
	# An install from before the look-alike rule: refused.
	path_lookalike=$(conf_value path_lookalike)
	case $path_lookalike in off | told | refused) ;; '') path_lookalike=refused ;; *) die "$CONF records $path_lookalike for the look-alike rule, neither off, told nor refused" ;; esac
	# An install from before the decision log's level: decisions.
	log_level=$(conf_value log_level)
	case $log_level in decisions | sessions | all) ;; '') log_level=decisions ;; *) die "$CONF records $log_level for the decision log's level, neither decisions, sessions nor all" ;; esac
	analyse_recorded
	# An install from before the records of what happened: refused.
	traces=$(conf_value traces)
	case $traces in off | told | refused) ;; '') traces=refused ;; *) die "$CONF records $traces for the records of what happened, neither off, told nor refused" ;; esac
	# An install from before disguised names were told: told.
	disguise=$(conf_value disguise)
	case $disguise in off | told) ;; '') disguise=told ;; *) die "$CONF records $disguise for disguised names and programs, neither off nor told" ;; esac
	# An install from before R-101's setting: refused, as install's default is.
	system_secrets=$(conf_value system_secrets)
	case $system_secrets in off | told | refused) ;; '') system_secrets=refused ;; *) die "$CONF records $system_secrets for the machine's own secrets, neither off, told nor refused" ;; esac
	# An install from before the network layer: off, agents' other
	# destinations and a remote login's told.
	network=$(conf_value network)
	case $network in off | told | on) ;; '') network=off ;; *) die "$CONF records $network for the network layer, neither off, told nor on" ;; esac
	network_agents=$(conf_value network_agents)
	case $network_agents in told | refused) ;; '') network_agents=told ;; *) die "$CONF records $network_agents for the network layer's agents, neither told nor refused" ;; esac
	network_remote=$(conf_value network_remote)
	case $network_remote in off | told | refused) ;; '') network_remote=told ;; *) die "$CONF records $network_remote for the network layer's remote logins, neither off, told nor refused" ;; esac
	network_hosts=$(conf_value network_hosts)
	for rr_h in $network_hosts; do
		[ "$(network_host_ok "$rr_h")" = yes ] || die "$CONF records $rr_h among the network layer's hosts, not LIST=HOST"
	done
}

cmd_upgrade() {
	programs=""
	developer=""
	over_ssh=no
	# No --canaries or --no-canaries at upgrade: canaries_step always
	# reconciles, as install's own default (neither flag) does.
	canaries=""
	while [ $# -gt 0 ]; do
		case $1 in
		--remote-over-ssh)
			over_ssh=yes
			shift
			;;
		--programs)
			[ $# -ge 2 ] || usage "--programs needs a folder"
			programs=$2
			shift 2
			;;
		--developer)
			[ $# -ge 2 ] || usage "--developer needs an account's name"
			developer=$2
			shift 2
			;;
		--bind-tools | --no-bind-tools | --ssh-agent | --no-ssh-agent | --ssh-protection | --no-ssh-protection | --git-helper | --no-git-helper | --session-bus | --remote-sessions | --exposed-sessions | --listing-interval-s | --root-sockets | --attach | --signals | --guard-files | --guard-signals | --exec-by-fd | --hidden-attributes | --trace-programs | --content-sessions | --handler | --network | --network-agents | --network-remote | --tripwire | --tripwire-threshold | --tripwire-window-s | --input | --volumes | --volume | --volume-own | --no-volume | --no-volume-own | --log-level | --analyse | --analyse-model | --analyse-server-user | --analyse-server-file | --analyse-detector | --analyser-action | --analyser-hold | --analyser-per-day | --history | --system-secrets | --session-tools | --device-capture | --device-raw | --traces | --disguise | --path-lookalike) usage "upgrade keeps the recorded choices; to change them, run install" ;;
		*) usage "unknown argument $1" ;;
		esac
	done
	preflight
	preflight_install
	say_lacks
	[ -f "$CONF" ] || die "Guard is not installed here by this installer (no $CONF): run install"
	reconcile_recorded
	cu_ssh=$(from_ssh_why)
	cu_from=no
	[ -z "$cu_ssh" ] || cu_from=yes
	cu_why=$(remote_refusal "$remote" "$cu_from" "$over_ssh" "$cu_ssh" upgrade)
	[ -z "$cu_why" ] || die "$cu_why"
	pick_developer
	ssh_agent=$(agent_choice upgrade "$dev_uid" "$dev_named" "$(conf_agent)")
	check_programs
	# The recorded handlers, judged again by the new guardd-linux and dpkg's
	# record, before anything changes.
	[ "$content" = off ] || check_handlers "$programs" "$handlers" upgrade
	check_places
	[ "$git_helper" = no ] || find_developer
	cu_say="on$(helper_for)"
	[ "$git_helper" = yes ] || cu_say=off
	say "upgrading Guard, keeping the recorded choices: --bind-tools $bind_tools, its SSH agent $(agent_state_text "$ssh_agent"), ssh's protection $(ssh_protection_text), the git helper $cu_say, remote logins $remote, content handlers' children $content, listeners' children $exposed"
	say_developer
	if [ "$cu_unrecorded" = yes ]; then
		say "this install recorded no choice for the git helper, so it is turned on, as install's default is: it sets fs.suid_dumpable to 0 for the whole machine and changes the git configuration named above; to go without it, run install --no-git-helper"
	fi
	if [ "$cu_ssh_unrecorded" = yes ] && agent_on "$ssh_agent"; then
		say "this install recorded no choice for ssh's protection, so it is turned on, as install's default is: it makes $SSH_CLIENT set-group-ID to $SSH_GROUP through dpkg-statoverride and sets fs.suid_dumpable to 0 for the whole machine; to go without it, run install --no-ssh-protection"
	fi
	cu_unusual=$(unusual_settings)
	note_before
	package_record
	install_all
	say "upgraded"
	last_screen
	unusual_kept "$cu_unusual"
}

# network add LIST=HOST or network remove LIST=HOST: Guard's own lists for
# the network layer (R-023): the
# registries and hosts the developer adds, in setup.conf beside every
# other recorded choice, which this leaves exactly as it finds them (by
# reconcile_recorded, as upgrade reads them); --network-host LIST=HOST is
# then given to guardd-linux's unit for each, as the switches themselves
# already are. Takes --programs, --developer and --remote-over-ssh as
# upgrade does, since it ends the same way, writing the unit again and
# restarting guardd-linux where it changed.
cmd_network() {
	nw_what=${1:-}
	[ $# -eq 0 ] || shift
	case $nw_what in
	add | remove) ;;
	*) usage "network takes add LIST=HOST or remove LIST=HOST" ;;
	esac
	programs=""
	developer=""
	over_ssh=no
	# No --canaries or --no-canaries here either: canaries_step always
	# reconciles, as upgrade's own (unset) does.
	canaries=""
	nw_entry=""
	while [ $# -gt 0 ]; do
		case $1 in
		--remote-over-ssh)
			over_ssh=yes
			shift
			;;
		--programs)
			[ $# -ge 2 ] || usage "--programs needs a folder"
			programs=$2
			shift 2
			;;
		--developer)
			[ $# -ge 2 ] || usage "--developer needs an account's name"
			developer=$2
			shift 2
			;;
		--*) usage "network $nw_what takes no $1" ;;
		*)
			[ -z "$nw_entry" ] || usage "network $nw_what takes one LIST=HOST"
			nw_entry=$1
			shift
			;;
		esac
	done
	[ -n "$nw_entry" ] || usage "network $nw_what needs LIST=HOST"
	case $nw_entry in *=*) ;; *) usage "network $nw_what needs LIST=HOST, not $nw_entry" ;; esac
	# Canonical first, as guardd-linux's own parse_host takes it, so
	# "pypi=PyPI.Org." and "pypi=pypi.org" are the one host to add, remove
	# and match against what is already recorded, never two.
	nw_entry=$(network_host_canonical "$nw_entry")
	[ "$(network_host_ok "$nw_entry")" = yes ] || usage "network $nw_what needs LIST=HOST, LIST one of anthropic, npm, pypi or crates and HOST a name of letters, digits, hyphens and dots, not $nw_entry"
	preflight
	preflight_install
	[ -f "$CONF" ] || die "Guard is not installed here by this installer (no $CONF): run install"
	reconcile_recorded
	case $nw_what in
	add)
		case " $network_hosts " in
		*" $nw_entry "*) say "network add: $nw_entry is already among the hosts added; nothing changed there" ;;
		*) network_hosts="${network_hosts:+$network_hosts }$nw_entry" ;;
		esac
		;;
	remove)
		case " $network_hosts " in
		*" $nw_entry "*) network_hosts=$(printf '%s\n' "$network_hosts" | tr ' ' '\n' | grep -v -x -- "$nw_entry" | paste -s -d ' ' -) ;;
		*) die "network remove: $nw_entry is not among the hosts added: ${network_hosts:-none}" ;;
		esac
		;;
	esac
	cu_ssh=$(from_ssh_why)
	cu_from=no
	[ -z "$cu_ssh" ] || cu_from=yes
	cu_why=$(remote_refusal "$remote" "$cu_from" "$over_ssh" "$cu_ssh" upgrade)
	[ -z "$cu_why" ] || die "$cu_why"
	pick_developer
	ssh_agent=$(agent_choice upgrade "$dev_uid" "$dev_named" "$(conf_agent)")
	check_programs
	# The recorded handlers, judged again by the new guardd-linux and dpkg's
	# record, before anything changes, as upgrade judges them.
	[ "$content" = off ] || check_handlers "$programs" "$handlers" upgrade
	check_places
	[ "$git_helper" = no ] || find_developer
	say "network $nw_what $nw_entry: the network layer's hosts, now ${network_hosts:-none}; every other recorded choice is kept"
	say_developer
	if [ "$cu_unrecorded" = yes ]; then
		say "this install recorded no choice for the git helper, so it is turned on, as install's default is: it sets fs.suid_dumpable to 0 for the whole machine and changes the git configuration named above; to go without it, run install --no-git-helper"
	fi
	install_all
	say "done"
}

# Take guardd-linux's cgroup hierarchy away once the daemon has stopped:
# every process in a session's cgroup back to the hierarchy's root, each
# cgroup removed, the inner ones first, and the one mount undone, so that
# the kernel ends the hierarchy. The kernel ends one at its last unmount
# only if no cgroup is left in it, and a cgroup removed is dropped from its
# parent only once the kernel has released it, which can be after rmdir
# returns; an unmount made at once left hierarchies alive in the Ubuntu VM.
# So the mount is undone a moment after the removals, and the hierarchy is
# waited for, mounted and unmounted once more if it is still there. Fails
# if a cgroup is left, or the hierarchy is.
release_lineage() {
	[ -f "$LINEAGE/name" ] || return 0
	rl_name=$(head -n 1 "$LINEAGE/name")
	printf '%s\n' "$rl_name" | grep -Eqx 'guard-[0-9a-f]{32}' || return 1
	rl_m=$(mktemp -d "$LINEAGE/release.XXXXXX") || return 1
	if ! mount -t cgroup -o "none,name=$rl_name" guard-release "$rl_m" 2> /dev/null; then
		rmdir "$rl_m"
		return 1
	fi
	find "$rl_m" -mindepth 1 -type d | sort -r | while read -r rl_d; do
		while read -r rl_p; do
			printf '%s\n' "$rl_p" > "$rl_m/cgroup.procs" 2> /dev/null
		done < "$rl_d/cgroup.procs"
		rmdir "$rl_d"
	done
	rl_rest=$(find "$rl_m" -mindepth 1 -type d | wc -l)
	sleep 1
	umount "$rl_m"
	rl_i=0
	while grep -q "^[0-9]*:name=$rl_name:" /proc/self/cgroup && [ $rl_i -lt 50 ]; do
		rl_i=$((rl_i + 1))
		if [ $rl_i = 20 ] && mount -t cgroup -o "none,name=$rl_name" guard-release "$rl_m" 2> /dev/null; then
			umount "$rl_m"
		fi
		sleep 0.1
	done
	rmdir "$rl_m"
	[ "$rl_rest" = 0 ] || return 1
	if grep -q "^[0-9]*:name=$rl_name:" /proc/self/cgroup; then
		return 1
	fi
	rm -f "$LINEAGE/name"
	# The sign a daemon that ended itself left for its stand-in, among them.
	rmdir "$LINEAGE/standing-in" "$LINEAGE/mnt" "$LINEAGE" 2> /dev/null
	say "released guardd-linux's cgroup hierarchy"
}

# Remove the pins of Guard's BPF programs, once guardd-linux has stopped:
# each link and map by its name, a half-made one's among them, then the
# folder, so the programs end with their last pin. A folder that is a link
# is not followed; a file that is no pin of Guard's is kept. Fails if the
# folder stays.
remove_pins() {
	[ -d "$BPF_PINS" ] && [ ! -L "$BPF_PINS" ] || return 0
	for rp_f in "$BPF_PINS"/link-* "$BPF_PINS"/map-*; do
		[ -e "$rp_f" ] || [ -L "$rp_f" ] || continue
		rm -f -- "${rp_f:?}"
	done
	if rmdir "${BPF_PINS:?}" 2> /dev/null; then
		say "removed $BPF_PINS, the pins of Guard's BPF programs"
	else
		say "kept $BPF_PINS, which still holds: $(ls -A "$BPF_PINS" | tr '\n' ' ')"
		return 1
	fi
}

# What status says of Guard's BPF programs, from the running daemon's lines,
# $1: by its newest stats line, or else by what it said at its start. Only
# the daemon's own line forms count, from the start of a line, as for the
# sessions' line.
outside_status() {
	os_said=$1
	os_state=$(printf '%s\n' "$os_said" | grep -E '^guardd-linux: stats held_by=[A-Za-z-]+ outside=[A-Za-z-]+ ' | tail -n 1 | sed 's/^guardd-linux: stats held_by=[A-Za-z-]* outside=\([A-Za-z-]*\) .*/\1/')
	os_not=$(printf '%s\n' "$os_said" | grep -m 1 '^guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED')
	if [ -z "$os_state" ]; then
		if [ -n "$os_not" ]; then
			os_state=NOT-REFUSED
		elif printf '%s\n' "$os_said" | grep -q "^guardd-linux: starts outside the session refused by Guard's BPF programs "; then
			os_state=refusing
		fi
	fi
	case $os_state in
	refusing)
		os_start=$(printf '%s\n' "$os_said" | grep "^guardd-linux: starts outside the session refused by Guard's BPF programs " | tail -n 1)
		# Where guardd-linux sends sessions to Guard's bus proxy, the path it
		# names, %U for each account's uid.
		os_via=$(printf '%s\n' "$os_start" | sed -n 's/.*; the bus proxy at \([^;]*\).*/\1/p' | sed 's/%U/UID/g')
		if [ -n "$os_via" ]; then
			echo "starts outside the session: refused by Guard's BPF programs, by the listener's own name and process, and the session bus refused to sessions, which reach it through Guard's bus proxy at $os_via"
		elif printf '%s\n' "$os_start" | grep -q "the session bus refused to sessions"; then
			echo "starts outside the session: refused by Guard's BPF programs, by the listener's own name and process, and the session bus refused to sessions too"
		else
			echo "starts outside the session: refused by Guard's BPF programs, by the listener's own name and process; the session bus told, so a session can still have the user manager start programs outside it"
		fi
		# Each group of programs that did not load, by its own words.
		os_signin=$(printf '%s\n' "$os_said" | grep -m 1 '^guardd-linux: warning: A SESSION CAN SIGN IN TO THIS MACHINE')
		[ -z "$os_signin" ] || echo "sign-ins to this machine: NOT REFUSED; guardd-linux says: ${os_signin#*warning: }"
		os_proxy=$(printf '%s\n' "$os_said" | grep -m 1 "^guardd-linux: warning: THE WAY TO GUARD'S BUS PROXY IS NOT IN PLACE")
		[ -z "$os_proxy" ] || echo "the way to the bus proxy: NOT IN PLACE; guardd-linux says: ${os_proxy#*warning: }"
		os_recv=$(printf '%s\n' "$os_said" | grep -m 1 "^guardd-linux: warning: A SESSION'S RECEIPT OF A SOCKET ALREADY CONNECTED OR BOUND TO ANYTHING THE NAMES MAP NAMES IS NOT CAUGHT")
		[ -z "$os_recv" ] || echo "a received socket already connected to one of the names map's own entries: NOT CAUGHT; guardd-linux says: ${os_recv#*warning: }"
		# The received group's own mark map can leak or fill even while the
		# group itself loads fine, so its re-check stops catching anything
		# well before the group's own loading would ever say so.
		os_leaked=$(printf '%s\n' "$os_said" | grep "^guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT FREES A RECEIVED SOCKET'S MARK" | tail -n 1)
		[ -z "$os_leaked" ] || echo "a received socket's own mark: THE KERNEL HAS SKIPPED RUNS THAT FREE IT; guardd-linux says: ${os_leaked#*warning: }"
		os_full=$(printf '%s\n' "$os_said" | grep "^guardd-linux: warning: A RECEIVED SOCKET'S MARK FOR ITS OWN LATER RE-CHECK COULD NOT BE MADE" | tail -n 1)
		[ -z "$os_full" ] || echo "a received socket's own later re-check: OFF for some sockets, unixrecvd already full; guardd-linux says: ${os_full#*warning: }"
		;;
	NOT-REFUSED)
		if [ -n "$os_not" ]; then
			echo "starts outside the session: NOT REFUSED; guardd-linux says: ${os_not#*warning: }"
		else
			echo "starts outside the session: NOT REFUSED; its journal says why at its start"
		fi
		;;
	*) echo "starts outside the session: guardd-linux has not said whether they are refused" ;;
	esac
}

# places_status SAID: whether the place programs keep a session from
# removing or renaming the account's socket files, as guardd-linux's start
# said in SAID; nothing from a guardd-linux that says nothing of them.
places_status() {
	pl_said=$1
	pl_not=$(printf '%s\n' "$pl_said" | grep -m 1 '^guardd-linux: warning: A SESSION CAN TAKE THE PLACE OF A SOCKET MADE OUTSIDE IT')
	pl_before=$(printf '%s\n' "$pl_said" | grep -m 1 '^guardd-linux: warning: SOCKET FILES MADE BEFORE THE START ARE NOT KEPT')
	pl_full=$(printf '%s\n' "$pl_said" | grep "^guardd-linux: warning: A SOCKET'S PLACE COULD NOT BE KEPT" | tail -n 1)
	if [ -n "$pl_not" ]; then
		echo "sockets' places: NOT KEPT; guardd-linux says: ${pl_not#*warning: }"
	elif [ -n "$pl_before" ]; then
		echo "sockets' places: kept for those made since guardd-linux started, but NOT those made before guardd-linux started; guardd-linux says: ${pl_before#*warning: }"
	elif printf '%s\n' "$pl_said" | grep "^guardd-linux: starts outside the session refused by Guard's BPF programs " | tail -n 1 | grep -q "a session's removal and renaming of a socket made outside it refused$"; then
		echo "sockets' places: kept from a session's removal and renaming, the account's socket files and the folders above them"
	fi
	[ -z "$pl_full" ] || echo "sockets' places: SOME NOT KEPT, the place maps full; guardd-linux says: ${pl_full#*warning: }"
}

# reads_status SAID: whether R-022's rename and link programs refuse an
# install or build script's renames, links and exchanges of the files R-022
# names, as guardd-linux's start said in SAID; nothing from a guardd-linux
# that says nothing of them.
reads_status() {
	rs_said=$1
	rs_not=$(printf '%s\n' "$rs_said" | grep -m 1 '^guardd-linux: warning: A SCRIPT CAN RENAME OR LINK THE FILES IT MAY NOT READ')
	if [ -n "$rs_not" ]; then
		echo "scripts' renames and links of the files R-022 names: NOT REFUSED; guardd-linux says: ${rs_not#*warning: }"
	elif printf '%s\n' "$rs_said" | grep -q "^guardd-linux: a script's renames, links and exchanges of the files R-022 names refused by Guard's BPF programs"; then
		echo "scripts' renames and links of the files R-022 names: refused by Guard's BPF programs, by the names the kernel keeps"
	fi
}

# kept_status SAID: whether the same programs refuse a session's rename,
# exchange or hard link of a folder that holds credentials, or of a
# credential (R-006 and each credential's rule), as guardd-linux's start said
# in SAID, and whether its map of those is written and has room, by the last
# word on each; nothing from a guardd-linux that says nothing of them.
kept_status() {
	ks_said=$1
	ks_not=$(printf '%s\n' "$ks_said" | grep -m 1 '^guardd-linux: warning: A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS')
	ks_put=$(printf '%s\n' "$ks_said" | grep -e '^guardd-linux: warning: A FOLDER THAT HOLDS CREDENTIALS MAY BE MOVED BY A SESSION' -e '^guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS WRITTEN WHOLE AGAIN' | tail -n 1)
	ks_full=$(printf '%s\n' "$ks_said" | grep -e '^guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL' -e '^guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE HAS ROOM AGAIN' | tail -n 1)
	if [ -n "$ks_not" ]; then
		echo "sessions' moves of folders that hold credentials: NOT REFUSED; guardd-linux says: ${ks_not#*warning: }"
	elif printf '%s\n' "$ks_said" | grep -q "^guardd-linux: a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs"; then
		echo "sessions' moves of folders that hold credentials: refused by Guard's BPF programs"
	elif printf '%s\n' "$ks_said" | grep -q "^guardd-linux: a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, would be refused by Guard's BPF programs"; then
		echo "sessions' moves of folders that hold credentials: observed only: told, not refused"
	fi
	case $ks_put in
	*"MAY BE MOVED BY A SESSION"*) echo "sessions' moves of folders that hold credentials: SOME NOT REFUSED; guardd-linux says: ${ks_put#*warning: }" ;;
	esac
	case $ks_full in
	*"MAY MOVE IS FULL"*) echo "sessions' moves of folders that hold credentials: SOME NAMES NOT KEPT; guardd-linux says: ${ks_full#*warning: }" ;;
	esac
}

# forms_status SAID: how Guard's BPF programs run, as BPF LSM programs or
# as tracing programs whose skipped runs guardd-linux counts, each group the
# kernel would not take as LSM programs, and the newest count of runs the
# kernel skipped, as guardd-linux said in SAID;
# nothing from a guardd-linux that says nothing of them.
forms_status() {
	fs_said=$1
	fs_line=$(printf '%s\n' "$fs_said" | grep "^guardd-linux: Guard's BPF programs run " | tail -n 1)
	fs_not=$(printf '%s\n' "$fs_said" | grep -m 1 '^guardd-linux: warning: the kernel would not take these programs as BPF LSM programs')
	fs_skipped=$(printf '%s\n' "$fs_said" | grep "^guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE" | tail -n 1)
	fs_made=$(printf '%s\n' "$fs_said" | grep "^guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT KEEPS SOCKET FILES" | tail -n 1)
	[ -z "$fs_line" ] || echo "BPF programs: ${fs_line#*BPF programs }"
	# A unit given the check's flag by mistake looks like a kernel that
	# refused the LSM form.
	case $fs_line in
	*--test-tracing*) echo "BPF programs: KEPT AS TRACING PROGRAMS BY --test-tracing, which is for checks alone" ;;
	esac
	# And the other test-only flags, each said at the start.
	printf '%s\n' "$fs_said" | grep '^guardd-linux: warning: TEST ONLY: --test-' | while IFS= read -r fs_test; do
		echo "BPF programs: GIVEN A TEST-ONLY FLAG; guardd-linux says: ${fs_test#*warning: }"
	done
	[ -z "$fs_not" ] || echo "BPF programs: some NOT TAKEN AS BPF LSM PROGRAMS; guardd-linux says: ${fs_not#*warning: }"
	# By what each kind of skip exposes.
	[ -z "$fs_skipped" ] || echo "BPF programs: RUNS SKIPPED by the kernel, so calls they judge may have gone through unjudged; guardd-linux says: ${fs_skipped#*warning: }"
	[ -z "$fs_made" ] || echo "BPF programs: made SKIPPED by the kernel, so a socket file made then may not be kept; guardd-linux says: ${fs_made#*warning: }"
}

# The programs whose links are pinned, which go on refusing while
# guardd-linux is stopped, until uninstall or a reboot.
pins_status() {
	if [ -d "$BPF_PINS" ] && [ ! -L "$BPF_PINS" ]; then
		ps_links=$(ls -A "$BPF_PINS" 2> /dev/null | sed -n 's/^link-\([a-z]*\)$/\1/p' | sort | tr '\n' ' ')
		echo "BPF programs pinned under $BPF_PINS: ${ps_links:-none}, which go on refusing while guardd-linux is stopped"
	else
		echo "BPF programs pinned: none"
	fi
}

# ssh-agent enable --user NAME, or ssh-agent disable: make Guard's SSH agent
# for the account NAME, as an install through sudo from it would, or remove
# it, keeping every other choice, from the programs installed. Run as the
# installed copy, so that what it writes is that Guard's.
cmd_ssh_agent() {
	sa_what=${1:-}
	[ $# -gt 0 ] && shift
	sa_user=""
	over_ssh=no
	# No --canaries or --no-canaries here either: canaries_step always
	# reconciles, as upgrade's own (unset) does.
	canaries=""
	while [ $# -gt 0 ]; do
		case $1 in
		--user)
			[ $# -ge 2 ] || usage "--user needs an account's name"
			sa_user=$2
			shift 2
			;;
		--remote-over-ssh)
			over_ssh=yes
			shift
			;;
		*) usage "unknown argument $1" ;;
		esac
	done
	case $sa_what in
	enable) [ -n "$sa_user" ] || usage "ssh-agent enable needs --user NAME, the developer's account" ;;
	disable) [ -z "$sa_user" ] || usage "ssh-agent disable takes no --user" ;;
	*) usage "ssh-agent takes enable --user NAME, or disable" ;;
	esac
	preflight
	preflight_install
	[ -f "$CONF" ] || die "Guard is not installed here by this installer (no $CONF): run install"
	cmp -s -- "$0" "$BIN/guard-setup" || die "run the installed copy, $BIN/guard-setup, so that what it writes is the installed Guard's"
	# Every recorded switch, as upgrade and network add and remove read them:
	# reading bind_tools and git_helper alone here would leave remote, exposed,
	# content and the tripwire unset, so install_all's own bare defaults, and
	# remote_last's bare "$remote", would silently drop them from the unit and
	# restart guardd-linux without them; reconcile_recorded sets every one of
	# them for real, not merely a safe fallback, which is what a bare read
	# needs.
	developer=""
	reconcile_recorded
	# The git helper's recorded choice is kept as it is, for the developer
	# it was set for; one recorded before it had a choice stays off here,
	# unlike upgrade, which turns it on: reconcile_recorded's own default for
	# an unrecorded choice is upgrade's, undone for this command alone.
	[ "$cu_unrecorded" != yes ] || git_helper=no
	# The remote switch may now really be told or refused, so restarting
	# guardd-linux below can make this very run's own login a session for
	# the first time, exactly as upgrade's own check guards against.
	sa_ssh=$(from_ssh_why)
	sa_from=no
	[ -z "$sa_ssh" ] || sa_from=yes
	sa_why=$(remote_refusal "$remote" "$sa_from" "$over_ssh" "$sa_ssh" upgrade)
	[ -z "$sa_why" ] || die "$sa_why"
	[ "$git_helper" = no ] || find_developer
	if [ "$sa_what" = enable ]; then
		sa_line=$(getent passwd "$sa_user") || die "no account $sa_user, so no SSH agent was made"
		sa_uid=$(printf '%s\n' "$sa_line" | cut -d: -f3)
		agent_on "$sa_uid" || die "$sa_user is root's account, or has no user ID: Guard's SSH agent is for a developer's own account"
		ssh_agent=$sa_uid
	else
		ssh_agent=no
	fi
	programs=$BIN
	check_programs_installed
	# The recorded handlers, judged again by the new guardd-linux and dpkg's
	# record, before anything changes, as upgrade judges them.
	[ "$content" = off ] || check_handlers "$programs" "$handlers" upgrade
	check_places
	say "Guard's SSH agent: $sa_what; it will be $(agent_state_text "$ssh_agent")"
	install_all
	say "done"
}

# Held while guard set changes one.
SET_LOCK=/run/guard-set.lock
# The settings of guard set, as guard names them: each value, the key and the
# value setup.conf records for it, and install's option.
SETTINGS="ssh-agent guard ssh_agent UID --ssh-agent
ssh-agent own ssh_agent no --no-ssh-agent
git-login guard git_helper yes --git-helper
git-login own git_helper no --no-git-helper
connections told network told --network told
connections scripts network on --network on
connections off network off --network off
docker told root_sockets told --root-sockets told
docker scripts root_sockets scripts --root-sockets scripts
docker all root_sockets all --root-sockets all
drives told volumes told --volumes told
drives off volumes off --volumes off
records refused traces refused --traces refused
records told traces told --traces told
records off traces off --traces off
searching told tripwire told --tripwire told
searching paused tripwire paused --tripwire paused
searching stopped tripwire stopped --tripwire stopped
searching off tripwire off --tripwire off
analyser on analyse on --analyse on
analyser off analyse off --analyse off
log-detail sessions log_level sessions --log-level sessions
log-detail decisions log_level decisions --log-level decisions
log-detail all log_level all --log-level all"

# Whether this runs outside every session, by what guardd-linux says of guard
# here: in one, or with no guardd-linux to say, guard get shows no setting.
outside_now() { case $("$BIN/guard" get --json 2> /dev/null) in '{"observing":'*) ;; *) return 1 ;; esac; }

# set_install OPTIONS [RECORD]: an install over this one with OPTIONS, over
# setup.conf's text RECORD where given, which keeps every other setting. It is
# told no account but where one is needed, since it would record it. The
# package's folder holds what a part turned off took from $BIN.
set_install() {
	trap 'set_ended $?' EXIT
	setting=yes
	SUDO_UID=""
	[ "$cs_key" = git_helper ] || SUDO_USER=""
	if [ -n "${2:-}" ]; then
		make_work
		printf '%s\n' "$2" > "$work/setup.conf"
		put "$work/setup.conf" "$CONF" 644
	fi
	if [ "$1" = --ssh-agent ]; then
		cmd_ssh_agent enable --user "$cs_who"
		return
	fi
	sn_from=$BIN
	[ ! -f "$PACKAGE_RECORD" ] || ! cmp -s -- "$0" "$PACKAGE_SETUP" || sn_from=${PACKAGE_SETUP%/*}
	# shellcheck disable=SC2086
	cmd_install --programs "$sn_from" $1
}
# The git helper a failed one took from $BIN is put there again, since an
# install from a folder has it nowhere else, and the one that follows needs it.
set_ended() {
	# What is said before this line is why an install ended.
	say "the install ends here"
	if [ "$1" != 0 ] && [ -n "$work" ] && [ -f "$(was_file git-helper)" ] && [ ! -e "$GIT_HELPER" ]; then
		(put "$(was_file git-helper)" "$GIT_HELPER" 755)
	fi
	cleanup
}
# The lines of an install's that the person needs, one that warns with its
# reasons, each of those further in.
set_shown() {
	printf '%s\n' "$2" | awk -v want="^guard-setup: ($1): " '/^guard-setup: [^ ]/ { on = $0 ~ want } on'
}

# set NAME VALUE: change one setting, as guard set does once it has said what
# changes. Where Guard does not run with it, or nothing can stand in for
# guardd-linux meanwhile, what was recorded before is installed again.
cmd_set() {
	[ $# = 2 ] || usage "set takes a NAME and a VALUE, as guard get shows them"
	preflight
	[ -f "$CONF" ] || die "Guard is not installed here by this installer (no $CONF): run install"
	cmp -s -- "$0" "$BIN/guard-setup" || die "run the installed copy, $BIN/guard-setup, so that what it writes is the installed Guard's"
	outside_now || die "Guard changes no setting from inside a session, nor while it is not running, so nothing was changed. Run this from your own terminal"
	cs_key=$(printf '%s\n' "$SETTINGS" | awk -v n="$1" -v v="$2" '$1 == n && $2 == v { print $3 }')
	[ -n "$cs_key" ] || die "$1 takes no value $2, so nothing was changed: guard get shows the settings, and guard get NAME the values of one"
	# A file only root can open: whoever can open one can hold its lock.
	(umask 077 && : >> "$SET_LOCK") && exec 9< "$SET_LOCK" && flock -n 9 || die "another setting is being changed, so nothing was changed: run this again in a moment"
	for cs_k in $(printf '%s\n' "$SETTINGS" | awk '!seen[$3]++ { print $3 }'); do
		grep -q "^$cs_k=" "$CONF" || die "this Guard was installed by an earlier version, which recorded no $cs_k, so changing one setting would settle others too. Nothing was changed: upgrade Guard first"
	done
	cs_was=$(cat "$CONF")
	cs_want=$(printf '%s\n' "$SETTINGS" | awk -v n="$1" -v v="$2" '$1 == n && $2 == v { print $4 }')
	cs_new=$(printf '%s\n' "$SETTINGS" | awk -v n="$1" -v v="$2" '$1 == n && $2 == v { print $5 ($6 == "" ? "" : " " $6) }')
	if [ "$cs_want" = UID ]; then
		cs_want=${SUDO_UID:-}
		cs_who=""
		! agent_on "$cs_want" || cs_who=$(getent passwd "$cs_want" | cut -d: -f1)
		[ -n "$cs_who" ] || die "no account of yours is known here, so no SSH agent was made and nothing was changed. Run this with sudo from your own account, or name one: sudo $BIN/guard-setup ssh-agent enable --user NAME"
	fi
	# An install that turns the analyser on or off sets the log's level too.
	if [ "$cs_key" = analyse ]; then
		cs_level=$(conf_value log_level)
		if [ "$2" = on ] && [ "$(conf_value analyse)" != on ]; then
			cs_new="$cs_new --analyse-detector discovery_burst=told"
			[ "${cs_level:-decisions}" != decisions ] || cs_level=sessions
		fi
		cs_new="$cs_new --log-level ${cs_level:-decisions}"
	fi
	trap '' HUP INT PIPE TERM
	no_gap=yes
	# The inner brackets hold what its exit says too.
	if cs_said=$( (set_install "$cs_new") 2>&1); then
		cs_show="NOTE|git configuration"
		[ "$2" != guard ] || cs_show="$cs_show|warning"
		set_shown "$cs_show" "$cs_said"
		[ "$(conf_value "$cs_key")" = "$cs_want" ] || die "$1 is NOT $2: $CONF records $(conf_value "$cs_key")"
		if [ "$(cat "$CONF")" = "$cs_was" ]; then
			say "$1 was recorded as $2 already. Guard runs with it, and no setting has changed"
			return 0
		fi
		# The helper is made for the git of the account Guard was installed for.
		cs_for=""
		[ "$1 $2" != "git-login guard" ] || cs_for=$(recorded_developer)
		[ "$cs_for" != "${SUDO_USER:-}" ] || cs_for=""
		say "$1 is $2 now${cs_for:+ for $cs_for}, and every other setting is kept"
		[ -z "$cs_for" ] || say "for the git of $(printable "${SUDO_USER:-another account}"), from that account: git config --global credential.helper $GIT_HELPER"
		return 0
	fi
	case $cs_said in
	*"this run ended before its last step"*) ;;
	*)
		printf '%s\n' "$cs_said" >&2
		die "$1 was not changed, for the reason above"
		;;
	esac
	no_gap=no
	cs_why=$(printf '%s\n' "$cs_said" | sed -n -e '/^guard-setup: the install ends here$/q' -e 's/^guard-setup: //p' | tail -n 1)
	case $cs_why in
	"guardd-linux did not start"* | "guardd-linux is alive"* | "cannot start $UNIT") cs_why="Guard did not start with it" cs_log=". journalctl -u guardd-linux has its last words" ;;
	"Guard could not keep"*) cs_log=". To change it all the same, install Guard again with $cs_new" ;;
	esac
	if cs_again=$( (set_install "" "$cs_was") 2>&1) && [ "$(cat "$CONF")" = "$cs_was" ] && outside_now; then
		set_shown NOTE "$cs_said$NEWLINE$cs_again" >&2
		die "$1 was not changed: $cs_why. What it was before is back, and Guard runs${cs_log:-}"
	fi
	printf '%s\n' "$cs_said" "$cs_again" >&2
	die "$1 MAY NOT BE AS IT WAS, AND GUARD MAY BE OFF: what was tried is above, and guard status says what runs"
}

# The programs installed, for ssh-agent enable and disable: each root's alone
# down its path, guard-ssh-agent among them for enable, and a guardd-linux
# that takes the agent's options.
check_programs_installed() {
	cpi_why=$(unsafe_folder "$BIN")
	[ -z "$cpi_why" ] || die "$cpi_why"
	cpi_need="guardd-linux guard guard-setup"
	! agent_on "$ssh_agent" || cpi_need="$cpi_need guard-ssh-agent"
	[ "$git_helper" = no ] || cpi_need="$cpi_need git-credential-guard"
	case ${network:-off} in told | on) cpi_need="$cpi_need guard-dns" ;; esac
	case ${analyse:-off} in on) cpi_need="$cpi_need guard-analyse" ;; esac
	for cpi_f in $cpi_need; do
		[ -f "$BIN/$cpi_f" ] || die "no $BIN/$cpi_f: install Guard again with --programs from a build that holds it"
		cpi_why=$(unsafe_file "$BIN/$cpi_f")
		[ -z "$cpi_why" ] || die "$cpi_why"
	done
	[ "${analyse:-off}" != on ] || [ -f "$ANALYSE_UNIT_FILE" ] || die "no $ANALYSE_UNIT_FILE: install Guard again with --programs from a build that holds guard-analyse.service"
	agent_on "$ssh_agent" || return 0
	"$BIN/guardd-linux" --help 2> /dev/null | grep -q -- '--agent-socket' || die "$BIN/guardd-linux takes no --agent-socket: install Guard again with --programs from this tree"
	command -v useradd > /dev/null && command -v userdel > /dev/null || die "useradd and userdel, which Guard's SSH agent needs, are not here"
	[ -x "$SSH_AGENT_BIN" ] || die "$SSH_AGENT_BIN, OpenSSH's agent, which Guard's SSH agent starts, is not here"
}

cmd_uninstall() {
	[ $# -eq 0 ] || usage "uninstall takes no argument"
	preflight
	cu_ours=no
	[ ! -f "$CONF" ] || cu_ours=yes
	# Whether install made the decision log's folder, read before
	# setup.conf goes.
	cu_made=$(sed -n 's/^decision_dir_made=//p' "$CONF" 2> /dev/null)
	# After an uninstall cut short, setup.conf may be gone while Guard's
	# folders are still there, holding only its own files.
	if [ "$cu_ours" = no ] && only_ours "$ETC" && only_ours "$BIN" && only_ours /opt/guard; then
		cu_ours=yes
	fi
	# One left by a start that failed would refuse everyone their files and
	# sudo, once the hierarchy that tells it who is in a session is gone.
	if systemctl is-active --quiet "$STAND_IN"; then
		standing=yes
		stand_in_end
		say "stopped $STAND_IN, which stood in for guardd-linux"
	fi
	# The notifier first, so that none tells of guardd-linux's stop.
	cu_notify=$(unsafe_file "$NOTIFY_FILE" yes)
	if [ -n "$cu_notify" ]; then
		kept "$NOTIFY_FILE" "$cu_notify"
	elif [ -e "$NOTIFY_FILE" ]; then
		stop_notifiers
		systemctl --global disable "$NOTIFY_UNIT" > /dev/null 2>&1
		say "disabled $NOTIFY_UNIT for every account"
		rm -f "${NOTIFY_FILE:?}"
		say "removed $NOTIFY_FILE"
		for cu_u in $(user_managers); do
			systemctl --user -M "$cu_u@" daemon-reload > /dev/null 2>&1
		done
	else
		say "absent $NOTIFY_FILE"
	fi
	if [ -L "$NOTIFY_WANTS" ] && [ ! -e "$NOTIFY_FILE" ]; then
		rm -f "${NOTIFY_WANTS:?}"
		say "removed $NOTIFY_WANTS"
	fi
	# The folder systemctl --global enable made for the link, once empty.
	cu_wants=${NOTIFY_WANTS%/*}
	if [ -d "$cu_wants" ] && [ ! -L "$cu_wants" ] && rmdir "${cu_wants:?}" 2> /dev/null; then
		say "removed $cu_wants, empty"
	fi
	# The bus proxy for every account, its socket removed as it stops.
	undo_bus_proxy
	# Guard's forwarder of names, its unit and its account, read before
	# undo_dns removes them, for the leftover check and the "kept, still
	# runs" caution below, as cu_unit is for guardd-linux's own unit.
	cu_dns=$(unsafe_file "$DNS_UNIT_FILE" yes)
	undo_dns
	# The analyser's service and configuration, then, once it has stopped,
	# its findings: no account to remove, since none was made for it. Its
	# unit's state is read before undo_analyse, as the forwarder's is.
	cu_analyse=$(unsafe_file "$ANALYSE_UNIT_FILE" yes)
	undo_analyse
	[ -n "$cu_analyse" ] || analyse_findings_gone
	if [ -L "$GUARD_LINK" ] && [ "$(readlink -- "$GUARD_LINK")" = "$BIN/guard" ]; then
		rm -f "${GUARD_LINK:?}"
		say "removed $GUARD_LINK"
	elif [ -e "$GUARD_LINK" ] || [ -L "$GUARD_LINK" ]; then
		say "kept $GUARD_LINK, which is not a link to $BIN/guard"
	fi
	cu_unit=$(unsafe_file "$UNIT_FILE" yes)
	if [ -n "$cu_unit" ]; then
		kept "$UNIT_FILE" "$cu_unit"
	elif [ -e "$UNIT_FILE" ]; then
		systemctl disable --now "$UNIT" > /dev/null 2>&1
		say "stopped and disabled $UNIT"
		rm -f "${UNIT_FILE:?}"
		say "removed $UNIT_FILE"
		systemctl daemon-reload
	else
		say "absent $UNIT_FILE"
	fi
	gone "$APT_HOOK" yes
	gone "$POLKIT_RULE" yes
	# The SSH agents, with the keys loaded into them, for every developer
	# this installer made one for, and the start file that names them.
	cu_had_agent=no
	for cu_uid in $(agent_uids); do
		cu_had_agent=yes
		undo_agent_of "$cu_uid"
	done
	[ ! -e "$PROFILE" ] || gone "$PROFILE" yes
	undo_hooks
	# What guardd-linux kept in /run beside its report socket, once it has
	# stopped: the socket, the blocks kept for its next start, the ids
	# of the remote logins it recorded this boot, and the network layer's
	# forwarder socket if --network was ever on: without it here,
	# uninstall would leave /run/guard behind wherever the forwarder's
	# account exists.
	cu_run=${REPORT_SOCKET%/*}
	cu_ctrl=${CONTROL_SOCKET%/*}
	if [ -z "$cu_unit" ] && ! systemctl is-active --quiet "$UNIT" 2> /dev/null; then
		for cu_f in "$REPORT_SOCKET" "$cu_run/blocks.jsonl" "$cu_run/blocks.jsonl.1" "$cu_run/logins-told" "$cu_run/logins-told.new" "$STARTS" "${STARTS%/*}/starts.new" "$DNS_SOCKET"; do
			[ -e "$cu_f" ] || [ -L "$cu_f" ] || continue
			rm -f "${cu_f:?}"
			say "removed $cu_f"
		done
		[ ! -d "$cu_run" ] || ! rmdir "${cu_run:?}" 2> /dev/null || say "removed $cu_run"
		# guard-session's own control socket and its kept steps, left
		# behind by every stop until now: the steps file's own
		# persistence across a stop is for an ordinary restart, not for
		# this, so this uninstall removes both before trying to remove
		# the folder. The CI-located credential rule's own two records,
		# "located" and "refreshed" (and their ".new" write-in-progress
		# names), live in the same folder and were never named here
		# either, found the same way: a real install/uninstall left
		# this folder behind on every run, not only an R-032-specific
		# one, since nothing about writing them needs that rule's own
		# test case.
		for cu_f in "$CONTROL_SOCKET" "$cu_ctrl/steps" "$cu_ctrl/steps.new" "$cu_ctrl/located" "$cu_ctrl/located.new" "$cu_ctrl/refreshed" "$cu_ctrl/refreshed.new"; do
			[ -e "$cu_f" ] || [ -L "$cu_f" ] || continue
			rm -f "${cu_f:?}"
			say "removed $cu_f"
		done
		[ ! -d "$cu_ctrl" ] || ! rmdir "${cu_ctrl:?}" 2> /dev/null || say "removed $cu_ctrl"
		# The decision log and its rotated files, as the Mac's uninstall
		# removes its log folder, and guardd-linux's record of held files
		# beside them, which nothing reads once it is gone; a record moved
		# aside by repair-holds is kept, and said. Anything else in the folder
		# is kept, and the folder itself is removed only if this installer
		# made it, since other parts of Guard may keep their files there.
		if [ -d "$DECISION_DIR" ] && [ ! -L "$DECISION_DIR" ]; then
			for cu_f in "$DECISION_LOG" "$DECISION_LOG.1" "$DECISION_LOG.2" "$DECISION_LOG.3" "$DECISION_LOG.4" "$DECISION_LOG.5"; do
				[ -e "$cu_f" ] || [ -L "$cu_f" ] || continue
				rm -f "${cu_f:?}"
				say "removed $cu_f"
			done
			if [ -z "$(unsafe_folder "$HELD_DIR")" ]; then
				# And the probing tripwire's record of the sessions it held,
				# and the record of the host keys sessions signed in to,
				# which nothing reads once it is gone.
				for cu_f in "$HELD" "$HELD.new" "$HELD.failed" "$HELD_DIR/tripwire.jsonl" "$HELD_DIR/tripwire.jsonl.new" "$HELD_DIR/signed-hosts" "$HELD_DIR/signed-hosts.new"; do
					[ -e "$cu_f" ] || [ -L "$cu_f" ] || continue
					rm -f -- "${cu_f:?}"
					say "removed $cu_f"
				done
			fi
			if [ "$cu_made" != yes ]; then
				say "kept $DECISION_DIR, which this installer did not make"
			elif rmdir "${DECISION_DIR:?}" 2> /dev/null; then
				say "removed $DECISION_DIR"
			else
				say "kept $DECISION_DIR, which still holds: $(ls -A "$DECISION_DIR" | tr '\n' ' ')"
			fi
		fi
	fi
	# The answer sockets' folders, the SSH agent's and the bus proxy's, and
	# polkit's, which guardd-linux, stopped now, made:
	# each removed while it is root's and holds no more than its socket.
	cu_left=""
	for cu_sock in "$AGENT_SOCKET" "$POLKIT_SOCKET" "$BUS_SOCKET"; do
		cu_ask=${cu_sock%/*}
		if [ -d "$cu_ask" ] && [ ! -L "$cu_ask" ] && [ "$(stat -c %u "$cu_ask")" = 0 ] && ! systemctl is-active --quiet "$UNIT" 2> /dev/null; then
			[ ! -S "$cu_sock" ] || rm -f "${cu_sock:?}"
			if rmdir "${cu_ask:?}" 2> /dev/null; then
				say "removed $cu_ask"
			else
				say "kept $cu_ask, which still holds: $(ls -A "$cu_ask" | tr '\n' ' ')"
			fi
		fi
		[ ! -e "$cu_ask" ] || cu_left="$cu_left $cu_ask"
	done
	# The pins of Guard's BPF programs, which go on refusing a session's
	# starts outside itself while guardd-linux is stopped, removed once it
	# has, so that the programs end with them.
	if [ -z "$cu_unit" ] && ! systemctl is-active --quiet "$UNIT" 2> /dev/null; then
		remove_pins || true
	fi
	[ ! -e "$BPF_PINS" ] || cu_left="$cu_left $BPF_PINS"
	if [ -z "$cu_unit" ]; then
		release_lineage || cu_left="$cu_left (guardd-linux's cgroup hierarchy)"
	fi
	# Node.js's flag, exactly as node-flag wrote it.
	node_flag_remove || cu_left="$cu_left (Node.js's flag)"
	[ ! -e "$NODE_RECORD" ] || cu_left="$cu_left $NODE_RECORD"
	# ssh's protection first, its override and ssh's mode, its group kept,
	# so that the git helper's undoing then puts back fs.suid_dumpable,
	# which they share.
	undo_ssh_protection || cu_left="$cu_left (what ssh's protection changed)"
	# The git helper's files first, then --bind-tools' settings, then the
	# helper's own setting, its group and its record.
	cu_helper_group=$(helper_kept group_made)
	undo_git_helper_files || cu_left="$cu_left (the git configuration the git helper changed)"
	undo_bind_tools || cu_left="$cu_left (what --bind-tools changed)"
	undo_git_helper_rest || cu_left="$cu_left (what the git helper changed)"
	[ ! -f "$SYSCTL" ] || gone "$SYSCTL" yes
	[ ! -f "$OLD_SYSCTL" ] || gone "$OLD_SYSCTL" yes
	# Decoy credentials (R-030): removed as the developer, with guardd-linux
	# already stopped above, before the register's own file goes.
	if [ -x "$BIN/guard" ] && [ -f "$REGISTER" ]; then
		"$BIN/guard" canaries uninstall 2>&1 | while read -r cu_line; do say "$cu_line"; done
	fi
	[ ! -f "$REGISTER" ] || gone "$REGISTER"
	[ ! -f "$PHRASES" ] || gone "$PHRASES"
	[ ! -f "$ETC/.phrases.lock" ] || gone "$ETC/.phrases.lock"
	[ ! -f "$GUARDS" ] || gone "$GUARDS"
	[ ! -f "$ETC/.guards.lock" ] || gone "$ETC/.guards.lock"
	if [ "$cu_ours" = yes ]; then
		# A unit kept, as not this installer's, still runs the program, and
		# would start a missing one again and again.
		if [ -n "$cu_unit" ] && [ -e "$BIN/guardd-linux" ]; then
			say "kept $BIN/guardd-linux, which the kept $UNIT_FILE runs"
		else
			gone "$BIN/guardd-linux"
		fi
		if [ -n "$cu_dns" ] && [ -e "$BIN/guard-dns" ]; then
			say "kept $BIN/guard-dns, which the kept $DNS_UNIT_FILE runs"
		else
			gone "$BIN/guard-dns"
		fi
		if [ -n "$cu_analyse" ] && [ -e "$BIN/guard-analyse" ]; then
			say "kept $BIN/guard-analyse, which the kept $ANALYSE_UNIT_FILE runs"
		else
			gone "$BIN/guard-analyse"
		fi
		gone "$BIN/guard"
		gone "$BIN/guard-setup"
		gone "$BIN/guard-ssh-agent"
		gone "$BUS_PROXY"
		[ -n "$helper_named" ] || [ ! -e "$GIT_HELPER" ] || gone "$GIT_HELPER"
		gone "$CONSUMERS"
		gone "$AGENT_CLIENTS"
		secret_items_gone
		gone "$CONF"
		rm -f "${SET_LOCK:?}"
		# What runs cut short left, in Guard's folders and every other
		# folder put writes into, and in /run.
		for cu_p in $(leftovers); do
			remove_leftover "$cu_p"
			if [ -e "$cu_p" ]; then
				say "could not remove $cu_p, left by a run cut short"
			else
				say "removed $cu_p, left by a run cut short"
			fi
		done
		for cu_d in "$BIN" /opt/guard "$ETC"; do
			[ -d "$cu_d" ] && [ ! -L "$cu_d" ] || continue
			if rmdir "${cu_d:?}" 2> /dev/null; then
				say "removed $cu_d"
			else
				say "kept $cu_d, which still holds: $(ls -A "$cu_d" | tr '\n' ' ')"
			fi
		done
	elif [ -e /opt/guard ]; then
		say "kept /opt/guard, which is not from this installer"
	fi
	for cu_p in "$APT_HOOK" "$POLKIT_RULE" "$SYSCTL" "$OLD_SYSCTL" "$RESTORE" "$DUMPS_SYSCTL" "$APPORT_DROPIN" "$PROFILE" /etc/systemd/system/guard-ssh-agent-*.service; do
		[ ! -e "$cu_p" ] || ! marked "$cu_p" || cu_left="$cu_left $cu_p"
	done
	for cu_uid in $(agent_uids); do
		cu_left="$cu_left $(agent_account_of "$cu_uid")"
	done
	! claude_hook_ours || cu_left="$cu_left $CLAUDE_HOOK"
	! codex_hook_ours || cu_left="$cu_left $CODEX_HOOK"
	! our_dns_account "$DNS_ACCOUNT" || cu_left="$cu_left $DNS_ACCOUNT"
	[ ! -e "$HELD" ] || cu_left="$cu_left $HELD"
	[ -n "$cu_unit" ] || [ ! -e "$UNIT_FILE" ] || cu_left="$cu_left $UNIT_FILE"
	[ -n "$cu_dns" ] || [ ! -e "$DNS_UNIT_FILE" ] || cu_left="$cu_left $DNS_UNIT_FILE"
	[ -n "$cu_analyse" ] || [ ! -e "$ANALYSE_UNIT_FILE" ] || cu_left="$cu_left $ANALYSE_UNIT_FILE"
	[ ! -e "$ANALYSE_CONF" ] || cu_left="$cu_left $ANALYSE_CONF"
	if [ -z "$cu_analyse" ]; then
		for cu_s in "" .1 .2 .3 .4 .5; do
			[ ! -e "$FINDINGS_LOG$cu_s" ] || cu_left="$cu_left $FINDINGS_LOG$cu_s"
		done
	fi
	[ -n "$cu_notify" ] || [ ! -e "$NOTIFY_FILE" ] || cu_left="$cu_left $NOTIFY_FILE"
	[ ! -L "$NOTIFY_WANTS" ] || [ -n "$cu_notify" ] || cu_left="$cu_left $NOTIFY_WANTS"
	for cu_p in "$BUS_PROXY_SOCKET_FILE" "$BUS_PROXY_FILE"; do
		[ ! -e "$cu_p" ] || ! marked "$cu_p" || cu_left="$cu_left $cu_p"
	done
	[ ! -L "$BUS_PROXY_WANTS" ] || [ -e "$BUS_PROXY_SOCKET_FILE" ] || cu_left="$cu_left $BUS_PROXY_WANTS"
	# A proxy's socket left in an account's runtime folder, which stopping
	# its unit removes.
	for cu_p in /run/user/*/guard-bus; do
		[ ! -S "$cu_p" ] || cu_left="$cu_left $cu_p"
	done
	[ "$(readlink -- "$GUARD_LINK" 2> /dev/null)" != "$BIN/guard" ] || cu_left="$cu_left $GUARD_LINK"
	# The report socket's folder, named whenever it stays, as it does while
	# a kept unit's daemon runs, as the answer socket's is. The control
	# socket's folder, the same.
	[ ! -e "$cu_run" ] || cu_left="$cu_left $cu_run"
	[ ! -e "$cu_ctrl" ] || cu_left="$cu_left $cu_ctrl"
	[ -n "$cu_unit" ] || [ ! -e "$DECISION_LOG" ] || cu_left="$cu_left $DECISION_LOG"
	if [ "$cu_ours" = yes ]; then
		for cu_p in "$BIN/guardd-linux" "$BIN/guard" "$BIN/guard-setup" "$BIN/guard-ssh-agent" "$BIN/guard-dns" "$BIN/guard-analyse" "$BUS_PROXY" "$GIT_HELPER" "$CONF" "$CONSUMERS" "$REGISTER" "$AGENT_CLIENTS" "$HOOK_FOLDERS" "$SECRET_ITEMS" "$HELPER_RESTORE" "$SSH_RESTORE" "$GITCONF_SAVED" "$ETC" /opt/guard $(leftovers); do
			[ ! -e "$cu_p" ] || cu_left="$cu_left $cu_p"
		done
	fi
	if [ "$cu_helper_group" = yes ] && getent group "$HELPER_GROUP" > /dev/null; then
		cu_left="$cu_left (the group $HELPER_GROUP)"
	fi
	[ "$(ssh_override)" != "$SSH_OVERRIDE" ] || cu_left="$cu_left (dpkg's override of $SSH_CLIENT)"
	if [ -z "$cu_unit" ] && systemctl is-active --quiet "$UNIT" 2> /dev/null; then
		cu_left="$cu_left $UNIT"
	fi
	if [ -z "$cu_dns" ] && systemctl is-active --quiet "$DNS_UNIT" 2> /dev/null; then
		cu_left="$cu_left $DNS_UNIT"
	fi
	if [ -z "$cu_analyse" ] && systemctl is-active --quiet "$ANALYSE_UNIT" 2> /dev/null; then
		cu_left="$cu_left $ANALYSE_UNIT"
	fi
	! runs_program "$BIN/guardd-linux" || cu_left="$cu_left processes"
	! runs_program "$BIN/guard-ssh-agent" || cu_left="$cu_left guard-ssh-agent"
	! runs_program "$BIN/guard-dns" || cu_left="$cu_left guard-dns"
	! runs_program "$BIN/guard-analyse" || cu_left="$cu_left guard-analyse"
	! runs_program "$BUS_PROXY" || cu_left="$cu_left guard-bus-proxy"
	# A notifier started by hand ends by itself once its program is gone,
	# within seconds; each is given ten.
	cu_i=0
	while [ "$cu_i" -lt 50 ] && runs_program "$BIN/guard"; do
		sleep 0.2
		cu_i=$((cu_i + 1))
	done
	! runs_program "$BIN/guard" || cu_left="$cu_left notifiers"
	[ "$cu_ours" = yes ] || kept_changed=""
	cu_left="$cu_left$(kept_also "$cu_left" "$kept_changed")"
	cu_hooks=$(kept_also "$cu_left" "$kept_hooks")
	uninstall_screen "$cu_left" "$cu_had_agent" "$cu_hooks"
	cu_left="$cu_left$cu_hooks"
	say "left:${cu_left:- none}"
	[ -z "$cu_left" ]
}

# uninstall_screen LEFT AGENT: what stays once Guard is off, and how to clear
# it, before the line that lists LEFT, which stays the last; AGENT, whether
# Guard's SSH agent was here.
uninstall_screen() {
	echo
	if [ -z "$1" ]; then
		if [ -d "$DECISION_DIR" ] && [ -n "$(ls -A "$DECISION_DIR")" ]; then
			echo "Guard is off this machine: it refuses nothing any more. Its log went with it, but what $DECISION_DIR still holds is kept."
		else
			echo "Guard is off this machine: it refuses nothing any more, and its log and records went with it."
		fi
	elif [ -f "$PACKAGE_RECORD" ]; then
		echo "Not all of Guard is off this machine. The last line names what is left, and a line above says why each was kept: remove by hand what you do not want."
		us_purge=""
		# A purge leaves everything where either of these is still here.
		if [ ! -e "$CONF" ] && [ ! -e "$BIN/guard-setup" ]; then
			for us_f in "$CONSUMERS" "$RESTORE" "$BPF_PINS"; do
				[ ! -e "$us_f" ] || us_purge="$us_purge, $us_f"
			done
		fi
		[ -z "$us_purge" ] || echo "Of those, sudo apt purge guard removes ${us_purge#, } and no other."
	else
		echo "Not all of Guard is off this machine. The last line names what is left, and a line above says why each was kept: put that right and run this uninstall again, from the folder you installed Guard from, or remove by hand what you do not want."
	fi
	for us_f in $3; do
		echo "Left for you to do: open $us_f and take the lines that run $BIN/guard hook out by hand. That program is gone, so your agent would try it and fail."
	done
	printf '%s' "$git_todo" | sed 's/^/Left for you to do: /'
	# The package's uninstall goes with the package.
	[ -z "$helper_named" ] || [ ! -f "$PACKAGE_RECORD" ] ||
		echo "Left for you to do: then, to take the rest away, install Guard's package again, with sudo dpkg --install and its .deb file, and run sudo apt remove guard"
	[ "$2" != yes ] || echo "A shell that is open still names Guard's SSH agent, which is gone: log out and in again, or run unset SSH_AUTH_SOCK in it."
	echo "Left on purpose, and harmless:"
	if getent group "$SSH_GROUP" > /dev/null 2>&1; then
		echo "  - the group $SSH_GROUP, which no account is in. Once this lists no file, sudo groupdel $SSH_GROUP removes it:"
		echo "      sudo find / -path /proc -prune -o -group $SSH_GROUP -print"
	fi
	[ ! -d "$PACKAGE_COPY" ] || echo "  - $PACKAGE_COPY, where you copied the package: sudo rm -r $PACKAGE_COPY removes it"
	echo "  - Guard's lines in the system journal, which go as the journal's old lines do"
	echo
}

# kept_also LEFT: each file kept that LEFT does not name, still there, a
# space before each.
kept_also() {
	printf '%s' "$2" | while IFS= read -r ka_f; do
		[ -e "$ka_f" ] || [ -L "$ka_f" ] || continue
		case " $1 " in *" $ka_f "*) ;; *) printf ' %s' "$ka_f" ;; esac
	done
}

# starts_status FILE STATE: what guardd-linux's count of the starts that guarded
# nothing says, nothing where none ended so. Only a unit in the STATE active or
# activating is started again.
starts_status() {
	ss_n=$(starts_begun "$1")
	[ "$ss_n" -gt 1 ] || return 0
	ss_why=$(sed -n 's/^why=//p' "$1" | head -n 1 | tr -d '[:cntrl:]')
	case $2 in
	active | activating) ss_next="It tries again by itself, at most 60 s after each" ;;
	*) ss_next="It is stopped now, so it does not try again" ;;
	esac
	echo "guardd-linux DOES NOT GUARD: starts that ended before they guarded anything, in a row: $((ss_n - 1)). $ss_next; the last reason it gave: ${ss_why:-none, so see journalctl -u $UNIT}. sudo $BIN/guard-setup restart tries at once"
}

cmd_status() {
	[ $# -eq 0 ] || usage "status takes no argument"
	if [ ! -f "$CONF" ]; then
		echo "Guard is not installed here by this installer (no $CONF)"
	else
		st_helper=on
		[ "$(conf_value git_helper)" = yes ] || st_helper=off
		echo "Guard is installed for this developer's machine, --bind-tools $(conf_value bind_tools), its SSH agent for $(conf_agent), the git helper $st_helper"
		st_agent_name=""
		! agent_on "$(conf_agent)" || st_agent_name=$(getent passwd "$(conf_agent)" | cut -d: -f1)
		st_helper_name=""
		[ "$st_helper" = off ] || st_helper_name=$(helper_kept gitconfig_1_user)
		developers_status "$st_agent_name" "$st_helper_name"
	fi
	if [ -f "$UNIT_FILE" ]; then
		echo "$UNIT: $(systemctl is-active "$UNIT" 2> /dev/null), $(systemctl is-enabled "$UNIT" 2> /dev/null), pid $(systemctl show -p MainPID --value "$UNIT" 2> /dev/null)"
		starts_status "$STARTS" "$(systemctl is-active "$UNIT" 2> /dev/null)"
		remote_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value remote)" "$(remote_not_sessions)"
		content_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value content)" "$(conf_value handlers)" "$(content_left_out)"
		exposed_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value exposed)" "$(exposed_listing_alone)"
		network_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value network)" "$(conf_value network_hosts)" "$(network_forwarder_down)"
		root_sockets_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value root_sockets)"
		tripwire_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value tripwire)"
		input_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value input)"
		history_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value history)"
		tools_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value session_tools)"
		devices_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value device_capture)" "$(conf_value device_raw)"
		volumes_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value volumes)"
		path_lookalike_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value path_lookalike)"
		log_level_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value log_level)"
		analyser_hold_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value analyser_action)" "$(conf_value analyser_hold)" "$(conf_value analyser_per_day)" "$(conf_value analyse)"
		traces_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value traces)"
		disguise_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value disguise)"
		bpf_status "$(cat "$UNIT_FILE" 2> /dev/null)"
		system_secrets_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value system_secrets)"
	else
		echo "$UNIT: not installed"
	fi
	if [ -f "$APT_HOOK" ] && marked "$APT_HOOK"; then
		echo "apt hook: $APT_HOOK"
	else
		echo "apt hook: none"
	fi
	if [ -f "$POLKIT_RULE" ] && marked "$POLKIT_RULE"; then
		echo "polkit rule: $POLKIT_RULE, refusing sessions every request polkit decides"
	else
		echo "polkit rule: none"
	fi
	tell_root_groups echo
	if [ "$(readlink -- "$GUARD_LINK" 2> /dev/null)" = "$BIN/guard" ]; then
		echo "guard command: $GUARD_LINK, reading $REPORT_SOCKET"
	else
		echo "guard command: not installed"
	fi
	if [ -f "$DECISION_LOG" ]; then
		echo "decision log: $DECISION_LOG, root's alone, $(stat -c %s "$DECISION_LOG") bytes"
	else
		echo "decision log: none at $DECISION_LOG"
	fi
	st_a_there=no
	{ [ -f "$ANALYSE_UNIT_FILE" ] && marked "$ANALYSE_UNIT_FILE"; } && st_a_there=yes
	st_a_bytes=""
	[ ! -f "$FINDINGS_LOG" ] || st_a_bytes=$(stat -c %s -- "$FINDINGS_LOG")
	st_a_json=""
	st_a_read=yes
	if [ -e "$ANALYSE_CONF" ]; then
		st_a_json=$(cat -- "$ANALYSE_CONF" 2> /dev/null) || st_a_read=no
	fi
	analyse_status "$(conf_value analyse)" "$(conf_value analyse_model)" "$(conf_value analyse_server_user)" "$(conf_value analyse_server_sha256)" "$st_a_there" "$(systemctl is-active "$ANALYSE_UNIT" 2> /dev/null)" "$st_a_bytes" "$(conf_value log_level)" "$(conf_value analyser_hold)" "$st_a_json" "$st_a_read" "$(conf_value analyse_detectors)"
	if [ -f "$NOTIFY_FILE" ] && marked "$NOTIFY_FILE"; then
		if [ -L "$NOTIFY_WANTS" ]; then
			echo "notifier: $NOTIFY_UNIT, enabled for every account's desktop session"
		else
			echo "notifier: $NOTIFY_UNIT, installed but not enabled"
		fi
		for st_u in $(user_managers); do
			echo "  $st_u: $(systemctl --user -M "$st_u@" is-active "$NOTIFY_UNIT" 2> /dev/null)"
		done
	else
		echo "notifier: not installed"
	fi
	if [ -f "$BUS_PROXY_SOCKET_FILE" ] && marked "$BUS_PROXY_SOCKET_FILE"; then
		if [ -L "$BUS_PROXY_WANTS" ]; then
			echo "bus proxy: $BUS_PROXY_SOCKET_UNIT, enabled for every account, listening at /run/user/UID/guard-bus"
		else
			echo "bus proxy: $BUS_PROXY_SOCKET_UNIT, installed but not enabled"
		fi
		for st_u in $(user_managers); do
			echo "  $st_u: socket $(systemctl --user -M "$st_u@" is-active "$BUS_PROXY_SOCKET_UNIT" 2> /dev/null), proxy $(systemctl --user -M "$st_u@" is-active "$BUS_PROXY_UNIT" 2> /dev/null)"
		done
		if grep -q -e '--bus-socket' "$UNIT_FILE" 2> /dev/null; then
			echo "bus proxy: guardd-linux answers it at $BUS_SOCKET"
			echo "bus proxy: $(bus_account_text "$(sed -n 's/.* --bus-account \([0-9][0-9]*\).*/\1/p' "$UNIT_FILE" 2> /dev/null | head -n 1)")"
		else
			echo "bus proxy: guardd-linux is not given --bus-socket, so the proxy refuses sessions the Secret Service and tells its refusals in its own journal alone"
		fi
		echo "Secret Service: $(bus_items_text "$(secret_items_count "$SECRET_ITEMS")")"
	else
		echo "bus proxy: not installed"
	fi
	# Whether the running daemon holds each session in its cgroup hierarchy
	# as well as by lineage: by its current run's newest stats line, or else
	# by what it said at its start. Only the daemon's own line forms count,
	# from the start of a line, so a path or program name a session chose,
	# in a refusal's record, cannot pass for one.
	st_inv=$(systemctl show -p InvocationID --value "$UNIT" 2> /dev/null)
	if [ -n "$st_inv" ]; then
		st_said=$(journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$st_inv" 2> /dev/null)
		st_held=$(printf '%s\n' "$st_said" | grep -E '^guardd-linux: stats held_by=[A-Za-z-]+ ' | tail -n 1 | sed 's/^guardd-linux: stats held_by=\([A-Za-z-]*\) .*/\1/')
		st_alone=$(printf '%s\n' "$st_said" | grep -m 1 '^guardd-linux: warning: SESSIONS ARE HELD BY LINEAGE ALONE')
		if [ -z "$st_held" ]; then
			if [ -n "$st_alone" ]; then
				st_held=LINEAGE-ALONE
			elif printf '%s\n' "$st_said" | grep -q "^guardd-linux: each session's processes are held in Guard's cgroup hierarchy "; then
				st_held=cgroup
			fi
		fi
		case $st_held in
		LINEAGE-ALONE)
			if [ -n "$st_alone" ]; then
				echo "sessions: HELD BY LINEAGE ALONE, so a session's process can leave its session; guardd-linux says: ${st_alone#*warning: }"
			else
				echo "sessions: HELD BY LINEAGE ALONE, so a session's process can leave its session; its journal says why at its start"
			fi
			;;
		cgroup) echo "sessions: held by a cgroup of Guard's as well as by lineage" ;;
		*) echo "sessions: guardd-linux has not said how it holds them" ;;
		esac
		outside_status "$st_said"
		places_status "$st_said"
		reads_status "$st_said"
		kept_status "$st_said"
		forms_status "$st_said"
	fi
	pins_status
	for st_t in $TOOLS; do
		st_name=${st_t%%:*}
		st_file=$(readlink -e -- "${st_t#*:}" 2> /dev/null) || st_file=${st_t#*:}
		st_line=$(consumer_line "$st_name" "$st_file")
		if [ -z "$st_line" ]; then
			echo "$st_name: not recorded, so it binds nothing: $st_file"
			continue
		fi
		st_rest=${st_line#*:file:}
		st_path=${st_rest%%:sha256:*}
		st_sha=${st_line##*:}
		if [ "$(sha256sum < "$st_path" 2> /dev/null | cut -d' ' -f1)" = "$st_sha" ]; then
			echo "$st_name: recorded, $st_path, and its SHA-256 now is the one recorded"
		else
			echo "$st_name: recorded, $st_path, but its SHA-256 now is not the one recorded, so it binds nothing until it is recorded again"
		fi
	done
	st_agent=$(conf_agent)
	if [ ! -f "$CONF" ]; then
		:
	elif ! agent_on "$st_agent"; then
		echo "SSH agent: $(agent_state_text "$st_agent")"
	else
		st_unit=$(agent_unit_of "$st_agent")
		echo "SSH agent: $(agent_state_text "$st_agent")"
		echo "SSH agent: $st_unit: $(systemctl is-active "$st_unit" 2> /dev/null), $(systemctl is-enabled "$st_unit" 2> /dev/null), as $(agent_account_of "$st_agent"), at /run/guard-ssh-$st_agent/agent.sock, which $PROFILE names in SSH_AUTH_SOCK for each login shell of uid $st_agent"
		st_line=$(grep "^ssh:file:" "$AGENT_CLIENTS" 2> /dev/null | head -n 1)
		st_rest=${st_line#*:file:}
		st_path=${st_rest%%:sha256:*}
		if [ -z "$st_line" ]; then
			echo "ssh, for the SSH agent: not recorded, so no session's ssh uses the agent"
		elif [ "$(sha256sum < "$st_path" 2> /dev/null | cut -d' ' -f1)" = "${st_line##*:}" ]; then
			echo "ssh, for the SSH agent: recorded, $st_path, and its SHA-256 now is the one recorded"
		else
			echo "ssh, for the SSH agent: recorded, $st_path, but its SHA-256 now is not the one recorded, so no session's ssh uses the agent until it is recorded again"
		fi
		if [ "$(id -u)" = 0 ]; then
			local_sign_in_warnings "$st_agent"
		else
			echo "SSH agent: whether a key in it would sign in to an SSH server here is checked only when status runs as root"
		fi
	fi
	# The desktop's own agents are left alone, whatever was chosen; keys
	# held there are not kept from sessions.
	st_desk=$(desktop_agents)
	[ -z "$st_desk" ] || echo "SSH agent: warning: $st_desk"
	if [ -f "$SYSCTL" ]; then
		st_later=$(later_scope_files)
		if [ -z "$st_later" ]; then
			echo "ptrace_scope at boot: $SYSCTL comes after every other file that sets it"
		else
			echo "ptrace_scope at boot: these set it after $SYSCTL, so the last wins: $(printf '%s' "$st_later" | tr '\n' ' ')"
		fi
	fi
	if [ "$(conf_value git_helper)" = yes ] && [ -f "$HELPER_RESTORE" ] && [ ! -r "$HELPER_RESTORE" ]; then
		# Root's alone to read, since it may name a URL.
		echo "git helper: on; what it changed, in $HELPER_RESTORE, is root's alone to read, so run status through sudo to see it"
	elif [ "$(conf_value git_helper)" = yes ]; then
		check_helper
		if [ -n "$helper_line" ] && grep -q -x -F -- "$helper_line" "$CONSUMERS" 2> /dev/null; then
			echo "git helper: recorded, $helper_note"
		else
			echo "git helper: not recorded as it is now, so it binds nothing: ${helper_note:-its line in $CONSUMERS is not the file there}"
		fi
		echo "fs.suid_dumpable: $(proc_value "$SUID"), $DUMPS_SYSCTL $([ -f "$DUMPS_SYSCTL" ] && echo here || echo absent), apport's drop-in $([ -f "$APPORT_DROPIN" ] && echo here || echo absent)"
		st_later=$(later_dump_files)
		[ -z "$st_later" ] || echo "fs.suid_dumpable at boot: these set it after $DUMPS_SYSCTL, so the last wins: $(printf '%s' "$st_later" | tr '\n' ' ')"
		st_n=1
		while [ -n "$(helper_kept "gitconfig_${st_n}_file")" ]; do
			echo "git configuration changed: $(helper_kept "gitconfig_${st_n}_file"), $(helper_kept "gitconfig_${st_n}_keys"), its copy as it was kept for uninstall"
			st_n=$((st_n + 1))
		done
		[ "$st_n" -gt 1 ] || echo "git configuration changed: none"
		st_why=$(helper_blocked)
		if [ -z "$st_why" ]; then
			echo "git helper binding: git over HTTPS with stored credentials binds now, at any ptrace_scope"
		else
			echo "git helper binding: it binds nothing now:"
			printf '%s\n' "$st_why" | sed 's/^/  /'
		fi
	fi
	ssh_agent=$(conf_agent)
	ssh_protection=$(conf_value ssh_protection)
	[ -n "$ssh_protection" ] || ssh_protection=yes
	if [ "$ssh_protection" = no ]; then
		echo "ssh's protection: off (--no-ssh-protection)"
	elif ! agent_on "$ssh_agent"; then
		echo "ssh's protection: on, but made only once Guard's SSH agent is"
	else
		st_over=$(ssh_override)
		if [ -f "$SSH_RESTORE" ] && [ ! -r "$SSH_RESTORE" ]; then
			st_found="in $SSH_RESTORE, root's alone to read, so run status through sudo to see it"
		else
			st_found=$(ssh_kept found)
		fi
		echo "ssh's protection: on: $SSH_CLIENT is $(stat -c '%U %G %a' -- "$SSH_CLIENT" 2> /dev/null), dpkg's override ${st_over:-none}, as found ${st_found:-not recorded}"
		[ "$(conf_value git_helper)" = yes ] || echo "fs.suid_dumpable: $(proc_value "$SUID"), $DUMPS_SYSCTL $([ -f "$DUMPS_SYSCTL" ] && echo here || echo absent), apport's drop-in $([ -f "$APPORT_DROPIN" ] && echo here || echo absent)"
		st_why=$(ssh_blocked)
		if [ -z "$st_why" ]; then
			echo "ssh's protection: holds now: no other process of yours can attach to a session's ssh, copy its connection or write its memory, at any ptrace_scope"
		else
			echo "ssh's protection: it does not hold now, and guardd-linux refuses every session's ssh the agent:"
			printf '%s\n' "$st_why" | sed 's/^/  /'
		fi
	fi
	st_why=$(binding_blocked)
	st_but=""
	[ "$(conf_value git_helper)" != yes ] || st_but=" but the git helper"
	if [ -z "$st_why" ]; then
		echo "binding: a recorded tool can bind now"
	else
		echo "binding: no tool$st_but binds now:"
		printf '%s\n' "$st_why" | sed 's/^/  /'
	fi
	st_left=$(leftovers)
	if [ -n "$st_left" ]; then
		echo "left by runs cut short, which uninstall removes: $(printf '%s' "$st_left" | tr '\n' ' ')"
	fi
	if [ -f "$RESTORE" ]; then
		echo "kept for uninstall to put back, in $RESTORE:"
		grep -v '^#' "$RESTORE" | sed 's/^/  /'
	fi
	st_held=""
	[ ! -e "$HELD_DIR" ] && [ ! -L "$HELD_DIR" ] || st_held=$(unsafe_folder "$HELD_DIR")
	if [ -f "$HELD.failed" ]; then
		echo "HELD FILES: guardd-linux cannot read its record $HELD, so it holds every file in a place that runs code later from every process, reads included, but its own and those root needs to become root. Key login over SSH meanwhile fails for every account that keeps its keys in ~/.ssh/authorized_keys or authorized_keys2, sshd's default, so repair then needs a console; git's configuration, systemd's units, cron's tables, udev's rules and modprobe's settings are held too. Run guard-setup.sh repair-holds. Why: $(head -n 1 "$HELD.failed")"
	elif [ -n "$st_held" ]; then
		echo "HELD FILES: $st_held, so guardd-linux cannot read its record of held files there; run guard-setup.sh repair-holds"
	elif [ -f "$HELD" ] && [ -r "$HELD" ]; then
		echo "held files: $(($(wc -l < "$HELD") - 1)) recorded in $HELD"
	elif [ -e "$HELD" ]; then
		echo "held files: recorded in $HELD, which only root may read"
	else
		echo "held files: none recorded"
	fi
	if [ -f "$REGISTER" ]; then
		echo "canaries: a register is kept at $REGISTER (sudo guard canaries list)"
	else
		echo "canaries: off, none planted"
	fi
	# Running the developer's Node.js as them needs root.
	if [ "$(id -u)" = 0 ]; then
		node_flag_status
	fi
}

# Restart guardd-linux as an upgrade does, a stand-in refusing sessions
# meanwhile, which systemctl restart alone would not have.
cmd_restart() {
	[ $# -eq 0 ] || usage "restart takes no argument"
	preflight
	[ -f "$UNIT_FILE" ] || die "Guard is not installed: no $UNIT_FILE"
	restart_daemon || die "cannot start $UNIT"
	wait_started
	case $? in
	0) ;;
	2) die "guardd-linux is alive, but has not said within $START_WAIT s that it started; guard status says once it has" ;;
	*) die "guardd-linux did not start: journalctl -u $UNIT has its last words" ;;
	esac
	say "guardd-linux restarted, pid $(systemctl show -p MainPID --value "$UNIT")"
}

# What repair-holds does with the record's folder, from why unsafe_folder
# finds it unsafe, nothing for a safe one: keep; aside, for a symbolic link
# or a file, which holds no decision log of Guard's, what a link names left
# as it is; or fix, for a folder of the wrong owner or mode, put right in
# place, so the decision log in it, decisions.jsonl, stays where it is.
held_dir_repair() {
	case $1 in
	'') echo keep ;;
	*" is a symbolic link" | *" is not a folder") echo aside ;;
	*) echo fix ;;
	esac
}

cmd_repair_holds() {
	[ $# -eq 0 ] || usage "repair-holds takes no argument"
	preflight
	rh_stamp=$(date -u +%Y%m%dT%H%M%SZ)
	rh_above=$(unsafe_folder "$(dirname "$HELD_DIR")")
	[ -z "$rh_above" ] || die "the folders above $HELD_DIR must be root's alone first: $rh_above"
	if [ -e "$HELD_DIR" ] || [ -L "$HELD_DIR" ]; then
		rh_why=$(unsafe_folder "$HELD_DIR")
		case $(held_dir_repair "$rh_why") in
		aside)
			mv -- "$HELD_DIR" "$HELD_DIR.bad-$rh_stamp" || die "could not move $HELD_DIR aside"
			say "moved $HELD_DIR aside, to $HELD_DIR.bad-$rh_stamp: $rh_why"
			;;
		fix)
			# A folder, not a link, checked just now: put right where it is,
			# so the decision log beside the record stays in place.
			chown root:root -- "$HELD_DIR" && chmod 0700 -- "$HELD_DIR" || die "could not make $HELD_DIR root's alone"
			say "made $HELD_DIR root's alone, mode 700, in place: $rh_why; the decision log in it is left where it is"
			;;
		esac
	fi
	install -d -m 0700 -o root -g root "$HELD_DIR" || die "cannot make $HELD_DIR"
	# The record alone, by name, never decisions.jsonl beside it.
	if [ -e "$HELD" ] || [ -L "$HELD" ]; then
		mv -- "$HELD" "$HELD_DIR/held.bad-$rh_stamp" || die "could not move $HELD aside"
		say "moved the record of held files aside, to $HELD_DIR/held.bad-$rh_stamp, kept for reading"
	else
		say "no record of held files at $HELD"
	fi
	for rh_f in $HELD_FILES; do
		[ "$rh_f" = held ] || rm -f -- "${HELD_DIR:?}/$rh_f"
	done
	if systemctl is-enabled --quiet "$UNIT" 2> /dev/null || systemctl is-active --quiet "$UNIT" 2> /dev/null; then
		restart_daemon || die "could not start $UNIT again"
		wait_started
		case $? in
		0) say "guardd-linux started again with no record of held files, so none is held" ;;
		2) say "asked $UNIT to start again; it is alive, but has not said within $START_WAIT s that it started; guard status says once it has" ;;
		*) say "asked $UNIT to start again; IT DID NOT START: journalctl -u $UNIT has its last words" ;;
		esac
	else
		say "$UNIT is not running here; when it starts, it holds nothing"
	fi
	say "what a session put in place while the record could not be read is not known: look at the places, and at what guardd-linux refused, in journalctl -u $UNIT"
}

# hushed COMMAND: record_tools or record_agent_clients, run in this shell, its
# words shown without the tools that are as they were, and, where nothing
# recorded changed, without those that are not installed. One that fails its
# checks is named each time. A fault goes to standard error all the same.
hushed() {
	make_work
	hushing=yes
	"$@" > "$work/apt-said"
	hushing=""
	hs_absent=': not recorded, so .* is not installed$'
	[ "$consumers_changed$agent_clients_changed" = nono ] || hs_absent=': unchanged: '
	grep -v -e ': unchanged: ' -e "$hs_absent" "$work/apt-said"
	return 0
}

# Run by apt after each run of dpkg, as root: record each tool again, and
# have guardd-linux read them again when any changed. It never fails apt.
# With quiet, as the apt hook gives it, a tool that is as it was is not
# named; every warning still is.
cmd_apt_hook() {
	ah_run=""
	case ${1:-} in
	'') ;;
	quiet) ah_run=hushed ;;
	*) usage "apt-hook takes quiet or nothing" ;;
	esac
	preflight
	[ -f "$CONF" ] || exit 0
	ah_why=$(unsafe_folder "$ETC")
	[ -n "$ah_why" ] || ah_why=$(unsafe_file "$CONSUMERS")
	if [ -n "$ah_why" ]; then
		say "nothing recorded again: $ah_why"
		exit 0
	fi
	agent_clients_changed=no
	$ah_run record_tools
	ssh_agent=$(conf_agent)
	ah_agent_why=$(unsafe_file "$AGENT_CLIENTS")
	if [ -n "$ah_agent_why" ]; then
		say "ssh not recorded again for the SSH agent: $ah_agent_why"
		agent_clients_changed=no
	else
		$ah_run record_agent_clients
	fi
	if [ "$consumers_changed" = yes ] || [ "$agent_clients_changed" = yes ]; then
		logger -t guard-setup "the consumers in $CONSUMERS, or ssh in $AGENT_CLIENTS, were recorded again after dpkg ran" 2> /dev/null
		if systemctl is-active --quiet "$UNIT"; then
			reload_daemon || say "could not ask guardd-linux to read its consumers again"
		fi
	fi
	# dpkg applies its override again at each upgrade of openssh-client, so
	# this tells only of what else may have undone it.
	if [ -f "$SSH_RESTORE" ]; then
		ah_why=$(ssh_blocked)
		if [ -n "$ah_why" ]; then
			say "warning: ssh's protection is on, but it does not hold now, and no session's ssh uses the agent:"
			printf '%s\n' "$ah_why" | sed 's/^/guard-setup:   /'
			printf '%s\n' "$ah_why" | while IFS= read -r ah_line; do
				logger -p user.warning -t guard-setup "ssh's protection is on, but it does not hold now: $ah_line" 2> /dev/null
			done
		fi
	fi
	if [ "$(conf_value git_helper)" = yes ]; then
		ah_why=$(helper_blocked)
		if [ -n "$ah_why" ]; then
			say "warning: the git helper is on, but it binds nothing now:"
			printf '%s\n' "$ah_why" | sed 's/^/guard-setup:   /'
			printf '%s\n' "$ah_why" | while IFS= read -r ah_line; do
				logger -p user.warning -t guard-setup "the git helper is on, but it binds nothing now: $ah_line" 2> /dev/null
			done
		fi
	fi
	if [ "$(sed -n 's/^bind_tools=//p' "$CONF")" = yes ]; then
		ah_why=$(binding_blocked)
		if [ -n "$ah_why" ]; then
			say "warning: Guard was installed with --bind-tools, but no tool binds now; end the agent sessions running, since a tool one let through before could now be made to give up what it read:"
			printf '%s\n' "$ah_why" | sed 's/^/guard-setup:   /'
			# apt's output may go to a log no one reads, as under unattended
			# upgrades, so the journal is told too.
			printf '%s\n' "$ah_why" | while IFS= read -r ah_line; do
				logger -p user.warning -t guard-setup "Guard was installed with --bind-tools, but no tool binds now: $ah_line; end the agent sessions running" 2> /dev/null
			done
		fi
	fi
	exit 0
}

# Read as a library by packaging/linux/test-guard-setup.sh, on the host and
# without root, with GUARD_SETUP_LIB=1: nothing is run. Only then: run as a
# program under its own name, as root, or with any other value, it stops
# and fails, saying so, rather than report success having done nothing.
if [ -n "${GUARD_SETUP_LIB:-}" ]; then
	case ${0##*/} in
	guard-setup.sh | guard-setup) gs_lib=no ;;
	*) gs_lib=yes ;;
	esac
	if [ "$gs_lib" = yes ] && [ "$GUARD_SETUP_LIB" = 1 ] && [ "$(id -u)" != 0 ]; then
		return 0 2> /dev/null
	fi
	echo "guard-setup: GUARD_SETUP_LIB is set, which is only for the host test's reading of this script as a library, so nothing was done; unset it" >&2
	exit 1
fi

# What was run, for the words that say to run it again.
ran=$(as_typed "$@")
cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
check) cmd_check "$@" ;;
install) cmd_install "$@" ;;
upgrade) cmd_upgrade "$@" ;;
uninstall) cmd_uninstall "$@" ;;
status) cmd_status "$@" ;;
ssh-agent) cmd_ssh_agent "$@" ;;
set) cmd_set "$@" ;;
network) cmd_network "$@" ;;
restart) cmd_restart "$@" ;;
repair-holds) cmd_repair_holds "$@" ;;
node-flag) cmd_node_flag "$@" ;;
apt-hook) cmd_apt_hook "$@" ;;
*) usage ;;
esac
