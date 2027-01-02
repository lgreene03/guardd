#!/bin/sh
# guard-setup: install Guard on this Mac, remove it, or say what is there.
# Run as root.
#
#   guard-setup install (--from DIR [--expect-sums HEX] | --release DIR)
#                       [--allow-older] [--handover auto|off]
#                       [--root SPEC... | --no-root] [--consumer SPEC... | --no-consumer]
#                       [--broker-cdhash HEX]
#                       [--bind-tools | --no-bind-tools]
#                       [--filter-cdhash HEX]
#                       [--log-max-bytes N] [--log-keep K] [--run ID]
#                       [--log-level decisions|sessions|all]
#                       [--forward-blocks | --no-forward-blocks]
#                       [--remote-sessions off|told|refused [--remote-over-ssh]]
#                       [--content-sessions off|told|refused --handler SPEC...]
#                       [--exposed-sessions off|told|refused]
#                       [--network off|told|on [--network-agents told|refused]
#                        [--network-remote off|told|refused]]
#                       [--other-process off|told|refused
#                        [--other-process-read off|told|refused]]
#                       [--volumes off|told|refused] [--volume-own MOUNT]... [--no-volume-own]
#                       [--session-root off|told|refused]
#                       [--path-lookalike off|told|refused]
#                       [--session-tools off|told] [--disguise off|told]
#                       [--traces off|told|refused]
#                       [--tripwire off|told|paused|stopped [--tripwire-threshold N] [--tripwire-window-s SECONDS]]
#                       [--grant-full-disk-access-in-vm]
#                       [--ssh-agent | --no-ssh-agent] [--ssh-agent-upstream PATH]
#                       [--developer USER] [--canaries | --no-canaries]
#                       [--analyse | --no-analyse]
#                       [--analyse-detector DETECTOR=off|shadow|told|hold]...
#                       [--analyser-action off|told|paused [--analyser-hold DETECTOR]...
#                        [--analyser-per-day N]] [--broker | --no-broker]
#   guard-setup uninstall [--receipt-dir DIR] [--export-history DIR | --no-export]
#                         [--owner UID] [--from-app]
#   guard-setup bind-tools [--gh] [--yes]
#   guard-setup status
#
# install copies DIR, a payload made by packaging/make-payload.sh, into a
# folder only root can write, checks every file there against the payload's
# SHA256SUMS and installs only from that copy. That proves the copy is whole,
# not who made it: anyone who can write DIR can write a matching SHA256SUMS.
# --expect-sums HEX, the SHA-256 of SHA256SUMS as make-payload.sh printed it,
# obtained some other way, checks the origin too. A Developer ID check for
# signed releases is planned, not made. Run again, install ends in the same
# state. Over an earlier install it is an upgrade: the guards file, the
# decision logs and the block history stay as they are, and so does every
# setting it is not given, those that are not the usual ones named at its end.
# --broker-cdhash, --filter-cdhash and --run alone are for the one run. To
# have the default of every setting, uninstall and install. Turning a part off
# drops what only it uses: --network off, --tripwire off, --content-sessions
# off and --analyser-action off drop the options that go with each, and
# --no-analyse the analyser's configuration. Every file goes
# into position before anything running is stopped, so a failure that far
# changes nothing and leaves the earlier version untouched; the earlier
# version is then kept aside until the new guardd not only answers but
# refuses the self-test's probe, counted as enforcing rather than merely
# answering. If it does not, within 30 s or at all, the earlier version is
# put back and started. Where whether it enforces cannot be shown either way,
# it is left running if it was started in the earlier one's place, and never
# takes over from an earlier one that still runs (exit 6 in both).
# An upgrade hands guardd over where it can, so that nothing stops enforcing:
# the new guardd is placed in the slot the active one is not in, started as a
# shadow in a job of its own, shown to enforce by guard self-test --daemon, and
# told to take over (kill -USR1); active-slot is then written and the old job
# removed, and the new daemon is watched for a few seconds, handed back from if
# it fails. It needs the active daemon to say it is the primary, which only a
# build with the handover does, so the first upgrade onto it stops and starts
# as before; the notifier, the app, guard-broker and the analyser are stopped
# and started as before too. --handover off keeps the stop and start; auto,
# the default, hands over where it can and says why where it cannot.
# --release DIR takes a signed release instead: DIR holds keys.json,
# manifest.json and archive.tar.gz, each a key list, a manifest or an
# archive as crates/guard/src/update/format.rs has them, with each's
# FILE.sig beside it. It is verified with the guard already installed
# (guard update verify), from a copy inside Guard's own folder, before
# anything is stopped or changed; only then is the archive unpacked and
# checked exactly as a --from payload is. --expect-sums is not combined
# with --release: the release's own signatures already prove where it came
# from. Only the stable channel exists yet. Once installed, the release's
# sequence and its key list's are recorded, so the same release, or an
# older one, is refused next time, even if this one is later rolled back.
# A release's expiry is judged by the later of the system clock and
# update-clock.json, the latest time any release check saw: root's alone,
# mode 600, written only by guard update verify, never moved back, so
# setting the clock back does not extend a release. One that cannot be
# read refuses the release; with the clock right, root removes it.
# Either way in, the payload's VERSION must not be older than the version
# manifest.txt names as installed. Both are MAJOR.MINOR.PATCH, compared by
# number, and each may end in a plus sign and a build, which has no order,
# so a payload of the same version is a reinstall. A version of any other
# form, or a manifest.txt that is there but cannot be trusted or read, is
# refused too; none there means nothing is installed to go below.
# --allow-older, for root, installs it all the same and says so. It does
# not lower a signed release's sequence.
# --root and --consumer add to the built-in rules, in guardd's forms. An
# upgrade keeps what they added; either given replaces the whole list it added,
# and --no-root and --no-consumer clear it. kubectl, the Docker CLI and
# Homebrew's gh are looked for anew each time, so a --consumer that names one
# is for the one run.
# --broker installs the credential broker, off unless given: guard-broker,
# root's own LaunchDaemon, local.guard.broker, started once guardd answers,
# and guard-cred, the helper git and AWS tools run. Each one's code
# directory hash is read from the checked copy about to be placed:
# guard-broker's goes into guardd's broker_cdhash, so its answer socket
# admits that program alone and R-008 lets it read the broker store,
# and guard-cred's into guard-broker's own configuration, broker.json. An
# upgrade keeps it, each hash read anew. --no-broker stops the job
# and removes both programs, the job's files and broker.json, and writes no
# broker_cdhash, so guardd refuses every asker, and guard-broker the store.
# The store and the grants file stay until uninstall.
# --broker-cdhash HEX, 40 hex digits, never all zero, is for tests alone:
# guardd admits as guard-broker the program with that hash instead of the
# one read, or with no --broker at all, and the install says so. Not kept
# across an upgrade.
# --filter-cdhash HEX, 40 hex digits, never all zero, needs --network told or
# on: guardd's channel for the content filter then admits, beside its
# identifier, only a filter with that code directory hash, so that another ad
# hoc program given the identifier is refused. The installer installs no
# filter and cannot read the hash itself, so it is for tests and for the day
# a filter is packaged. Written only when given, not kept across an upgrade,
# which then admits the identifier alone, as without it.
# --forward-blocks has guardd also write one line for each block and told
# change to macOS's unified log, subsystem local.guard, category blocks, for
# a log collector; every administrator account can read that log. Off unless
# given. An upgrade keeps what the installed configuration
# says unless --forward-blocks or --no-forward-blocks is given.
# --remote-sessions sets a foothold switch: what an
# SSH login runs becomes a session of its own, its refusals told, or
# refused as any session's are, R-008's refused either way. Told unless
# given. An upgrade keeps the installed setting
# unless it is given, off included; one from before told was the default,
# which wrote no switch that was off, takes told. The switch is written as
# the install's last step, once guardd answers without it. Run from an SSH
# login, known by the run's own audit session, which sshd marks remote and
# tmux, screen, mosh and sudo keep, install refuses to turn it on, by
# default too, since the login
# would then be a session and Guard could be changed only at the Mac,
# unless --remote-over-ssh says to all the same or --remote-sessions off
# leaves it off; and while it is on, install refuses to run from one at
# all. --exposed-sessions does the same for what a program guardd's listing
# finds listening beyond loopback starts; guardd lists once a minute while
# it is on. --content-sessions, off unless given, does the same
# for what a content handler starts that is not its own code, for the
# handlers --handler names in guardd's form, NAME=own:IDENTITY or
# NAME=child:IDENTITY, at least one, each checked by the guardd being
# installed before anything is stopped; --handler with the content switch
# off is refused. An upgrade keeps the installed handlers unless --handler
# is given.
# --network judges where a session's connections and sends go, told on a
# fresh install, which refuses none: guardd reads its sessions' sockets four
# times a second, and looks up the listed hosts' addresses by the system's
# resolver so as not to tell of them. An install over one whose configuration
# holds no switches keeps the layer off, as it was. --network-agents
# refused refuses an agent's own session's other destinations, told by
# default; --network-remote says a remote login's, told by default too,
# off leaving it untold and refused keeping it refused. Either needs
# --network told or on, which also makes guardd serve the filter's channel,
# local.guard.network, in its configuration and its launchd job, and off
# writes neither; the filter that would enforce it is not part of this
# install either way. An upgrade keeps each installed switch that is not
# given.
# --other-process says what guardd does with a session's request for the
# task control port of a process outside it, or to suspend one: refuse it,
# which is the default, let it through and tell it (told), or leave it alone
# (off); --other-process-read says the same of the task read port, as
# --other-process unless given and never stricter. Each can be changed here
# without a new build. An upgrade keeps each installed setting that is not
# given, so that stating one never changes the other, except that a read port
# kept is held to the rest as it is now. What is told is never counted as a
# refusal: while the read port is told, a tool of Apple's such as ps, which
# asks for the read port of each process it lists, has what it asks of
# programs of Apple's told as one record, and every other request is told on a
# record of its own; with it refused, Apple's ps and top are treated so, and
# any other program is refused.
# --volumes says what a session's access to a removable or shared volume,
# outside its project, comes to: told once per session and volume unless
# given, a write by code from outside refused with refused (an install or
# build script's, a CI step's, what a content handler or a listener started),
# nothing judged with off. --volume-own MOUNT, which may repeat, names a volume by its
# absolute mount point, any valid UTF-8 without a control character, as the
# developer's own, which is not judged for any session, and --no-volume-own
# clears the list. --volume-own replaces the whole installed list, it does not
# add to it, so an upgrade names every volume that is to stay. An upgrade keeps
# the installed setting unless --volumes is given, and the installed volumes
# unless --volume-own or --no-volume-own is.
# --session-root says what guardd does with a session's run of sudo, su,
# login or the system's authorisation helpers, and of a program with a
# set-ID bit that Apple did not sign: refuse it, which is the default, let it
# through and tell it (told), or leave it alone (off). The default can
# be changed here without a new
# build, and an upgrade keeps the installed setting unless one is given.
# Refused applies to every kind of session but a remote login's, which is
# told or refused as --remote-sessions says, so the developer's own login to a
# Mac with no screen can run sudo while that is told; off leaves every kind
# alone.
# --path-lookalike says what guardd does with a session's putting a file, a
# folder or a link named guard, guard-launch, guard-setup or
# git-credential-guard in a folder on the PATH that R-013 names, such as
# /opt/homebrew/bin, /usr/local/bin or ~/.local/bin, where a fake one could
# take what is typed into the real one: refuse it, which is the default, let
# it through and tell it once for each session and folder where R-013 does
# not refuse it (told), or leave it to R-013 alone (off). A folder on the PATH
# that R-013 does not name is not judged. The default can
# be changed here without a new build. An upgrade
# keeps the installed setting unless it is given.
# --session-tools says whether guardd tells a session's run of a program of a
# named kind, such as a password cracker, a miner or one that captures the
# screen, and a few acts by a command's arguments and pipes, such as curl piped
# into a shell: told, once for each session, unless off is given. None is
# refused. An upgrade keeps the installed setting unless it is given.
# --traces says what guardd does with a session's change to a record of what
# happened, by a write, a delete or a move: a shell's or tool's command history,
# the record of logins, the audit log, a mail store or a mail rule. Refused
# unless given; told lets it through and tells it; off judges none. An upgrade
# keeps the installed setting unless it is given.
# --disguise says whether guardd tells a file a session makes or runs whose name
# or place is made to be taken for something else, such as a program named like
# a document or a renamed copy of a system program: told unless off is given.
# None is refused. An upgrade keeps the installed setting unless it is given.
# --tripwire sets the probing tripwire, told unless
# given: a session refused --tripwire-threshold different things (5 unless
# given) within --tripwire-window-s seconds (600 unless given) is told to
# the developer, or with paused its processes stopped until guard tripwire
# resume, or with stopped ended; off counts nothing. An upgrade keeps each of
# the three that is not given.
# --bind-tools lets Homebrew's gh, whose build has no team, read its own login
# (R-004) from a session, as its kubectl and Docker CLI read theirs whether it
# is given or not: by the code directory hash of the build found, so that no
# other content is let in. GitHub's own gh, signed by its team, needs none of
# it. An upgrade of Guard keeps it for the same build, unless --no-bind-tools
# is given; another found in its place is left unbound, and it says so. Once
# Homebrew upgrades any of the three it is unbound; guard-setup bind-tools
# binds the build found then, with guardd started again to read it, gh's only
# if Homebrew's gh is bound already or --gh asks for it. It shows each path and
# hash and asks before it writes anything, unless --yes is given.
# Run it after an upgrade of your own, since Homebrew's folders are writable
# from a session.
# Guard's SSH agent is on unless --no-ssh-agent turns it off, which an upgrade
# keeps until --ssh-agent: two jobs in /Library/LaunchAgents, Guard's proxy,
# whose socket is each login's SSH_AUTH_SOCK, and the keys' agent behind it,
# Apple's own ssh-agent -l under Guard's label; Apple's job turned off in the
# developer's login domain, the list of their disabled jobs kept as found;
# both jobs loaded into their running login; and guardd's configuration naming
# them, so that a session's ssh reaches the keys only through the proxy, which
# refuses its forwarding. The developer is the account --developer names, else
# the one the installed configuration names, else whoever ran sudo; with none,
# the agent is left off and install says how to turn it on.
# --ssh-agent-upstream PATH has the proxy front another agent for the
# developer, one R-007 knows by its path, such as 1Password's, instead of
# Apple's. No sudo is needed day to day.
# Decoy credentials are offered and left off unless
# --canaries asks for them: the guard command then plants them as the
# developer, each a new file nothing legitimate reads, records them in
# Guard's register, root's alone, and says where they are. An upgrade keeps
# what is there, recording a decoy found gone or changed as left removed;
# --no-canaries removes every decoy still as planted. guard canaries on and
# off do the same later.
# Off the decision path, a model on this Mac may read the decision log and
# tell of unusual sessions; it blocks nothing and changes nothing enforced.
# Off unless --analyse asks: guard-analyse watch is then run as root, its
# own LaunchDaemon, local.guard.analyse, started and kept running as
# guardd is. Its plist is there only while it is on, since launchd loads
# every LaunchDaemon's plist at boot.
# Its configuration, /Library/Application Support/Guard/analyse.json, is
# written only if nothing is there yet, backend off until the owner names
# a model server in it; an existing one is left as it is. guardd's own
# decision log is raised from its default level, decisions, to all, unless
# --log-level says otherwise, since the analyser reads the opens, creates,
# moves and connects of a session, which the log writes at all alone, and at
# decisions it sees little more than the blocks the developer is already told
# of (more records, so a larger log: rotated and bounded as the log always is).
# An upgrade keeps the log's level, unless it turns the analyser on or off.
# --no-analyse stops it and removes its configuration and plist. An upgrade
# keeps it as it is unless --analyse or --no-analyse is given.
# --analyse-detector DETECTOR=STATE, once for each detector, sets that
# detector's state in the analyser's configuration: off, shadow (written to
# the findings log and offered to no one, what every detector is in unless
# set), told or hold (told, with a request that the session be paused). The
# detectors are the twelve reason ids guardd and the analyser share: a name
# that is not one, or one named twice, is refused. So is told or hold for
# credential_sweep, the detector of what programs outside every session open,
# which is off or shadow and in the configuration only where given, since an
# older analyser refuses a name it does not know. It needs the analyser on,
# --analyse or one installed. Given, it sets that detector and keeps the
# configuration's others; the rest of that file is left as it is, except push,
# the field that has the analyser send each told and hold alert to guardd and
# which the analyser has false unless set. With a detector told or hold the
# installer writes push true; a new file with none has no push, and a kept
# one has push set false, so that lowering every detector stops the sending.
# A kept configuration given no detector option is left as it is, push too.
# --analyser-action says what guardd does with the analyser's request that a
# session be paused: off, which is the default, told or
# paused, each needing --analyser-hold DETECTOR for at least one detector,
# once for each, the only detectors whose requests guardd takes. It writes
# guardd's analyser object, as guardd checks it: --analyser-hold with the
# action off, or told or paused with no detector, is refused here, so
# guardd is never given a configuration it would refuse. --analyser-per-day
# N, 1 to 24, 3 unless given, is the most such requests guardd takes in a
# day. A detector named by --analyser-hold is also written as hold in the
# analyser's configuration, since the analyser asks for a pause only of a
# detector in that state, unless --analyse-detector gives it another, and
# with it push true, as for any detector told or hold. These
# need no --analyse: the analyser may be run by hand, and status says whether
# it is installed. An upgrade keeps each setting that is not given, as it is
# installed; what is given replaces it, the action off included, which also
# drops the list.
# --grant-full-disk-access-in-vm records guardd's Full Disk Access in the TCC
# database, a stand-in for the developer's approval in System Settings, and
# refuses unless System Integrity Protection is off, as it is only in test VMs.
#
# uninstall stops and removes every part, whatever an earlier install left,
# each account's notifier log and the app's notes folder among them, each
# decoy still as planted, removed as the developer, the rest named, puts
# the developer's list of disabled jobs back byte for byte as it was kept,
# loads Apple's own agent into their login again, checks
# that nothing is left and writes a receipt, one line per part. The receipt
# and any history export, which takes the developer's Report as Wrong notes
# too, are built in a folder only root can write, then copied out as the
# developer: --owner UID, or whoever ran sudo. At a terminal with neither
# --export-history nor --no-export, it asks.
# --from-app is the menu bar app's Uninstall Guard: the app, one of the
# things removed, is left running until the receipt is written and opened.
#
# Exit codes: 0 done; 1 refused or failed (for uninstall, something is left);
# 3 installed, but guardd does not enforce: it does not answer (it may need
# Full Disk Access), or it answers but does not refuse the self-test's
# probe; 4 an upgrade failed and the previous version is back and
# enforcing; 5 an upgrade failed and the previous version, put back, does
# not enforce either; 6 guardd answers, but whether it enforces could not
# be shown (no developer account is known, or the self-test's probe
# could not try an open at all), on the version just installed or, after
# an upgrade failed outright, on the previous version put back: either
# way the version now running is left running, and $previous stays kept
# aside, since this is not read as a confirmed failure.
#
# Plain macOS only: sh, perl, plutil, launchctl, codesign, shasum and, for the
# test VMs' stand-in grant, csreq and sqlite3.
set -eu
umask 022

home="/Library/Application Support/Guard"
bin="$home/bin"
config="$home/guardd.json"
guards="$home/guards.json"
manifest="$home/manifest.txt"
# The analyser's own configuration: crate analyse's config::CONFIG.
analyse_config="$home/analyse.json"
logs=/Library/Logs/Guard
# The broker store's key's folder, outside Guard's own: control::paths::BROKER_KEY's.
broker_key_dir=/var/db/guard
socket_dir=/var/run/guard
socket="$socket_dir/guardd.sock"
# The control service, the socket's answers over XPC: control::paths::SERVICE.
# Each slot's guardd registers it with the slot's name after it.
service=local.guard.control
# The content filter's channel, which guardd serves on a Mach service of its own:
# control::paths::NETWORK_SERVICE, each slot's with the slot's name after it.
network_service=local.guard.network
# guardd runs in one of two slots, a and b, each with a bundle of its own,
# $home/slots/SLOT/guardd.app, since only a bundle can hold the provisioning
# profile its entitlement needs. Its job is local.guard.guardd.SLOT, and
# $home/active-slot names the slot that enforces. An earlier version ran the
# bare program $home/slots/SLOT/guardd, with a copy at $bin/guardd, and one
# before slots ran $bin/guardd by one job, local.guard.guardd; an install over
# either puts the bundle in the slot, or in slot a, and removes what it replaced.
# daemon_label and daemon_plist are the working slot's.
legacy_label=local.guard.guardd
slot=a
daemon_label=local.guard.guardd.a
# The bundle in a payload and in a slot, its program, and its identifier, the
# same in both slots (crates/es-client/guardd-Info.plist).
daemon_app=guardd.app
daemon_exe=Contents/MacOS/guardd
daemon_id=org.example.guard.guardd
agent_label=local.guard.notify
analyse_label=local.guard.analyse
daemon_plist="/Library/LaunchDaemons/$daemon_label.plist"
agent_plist="/Library/LaunchAgents/$agent_label.plist"
analyse_plist="/Library/LaunchDaemons/$analyse_label.plist"
rotate_conf="/etc/newsyslog.d/$legacy_label.conf"
analyse_rotate_conf="/etc/newsyslog.d/$analyse_label.conf"
# The credential broker's job, installed only with --broker, and its files:
# control::paths::BROKER_CONFIG and BROKER_GRANTS.
broker_label=local.guard.broker
broker_plist="/Library/LaunchDaemons/$broker_label.plist"
broker_rotate_conf="/etc/newsyslog.d/$broker_label.conf"
broker_config="$home/broker.json"
broker_grants="$home/broker-grants.json"
claude_dir="/Library/Application Support/ClaudeCode"
dropin_dir="$claude_dir/managed-settings.d"
dropin="$dropin_dir/50-guard.json"
# Codex trusts hooks in its managed requirements without asking each user.
# Guard writes the file only where none is, marked as Guard's on its first
# line, and removes only its own.
codex_dir=/etc/codex
codex_req="$codex_dir/requirements.toml"
codex_mark="# Guard's Codex hook, written by guard-setup and removed when Guard is uninstalled."
# The menu bar app, started in each login session by its own LaunchAgent.
# Quitting it is the developer's choice, so the job does not restart it.
app_dir=/Applications/Guard.app
app_exe="$app_dir/Contents/MacOS/Guard"
app_label=local.guard.menu
app_plist="/Library/LaunchAgents/$app_label.plist"
link_dir=/usr/local/bin
links="guard guard-launch"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
programs="guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse guard-broker guard-cred"
# In every payload, but placed only with --broker.
broker_programs="guard-broker guard-cred"
# Guard's SSH agent: a proxy,
# guard-ssh-agent, run by a job of Guard's in each login, whose socket is the
# login's SSH_AUTH_SOCK; and behind it the keys' agent, Apple's own
# ssh-agent -l under a second job of Guard's, its socket named in a variable
# of Guard's own. Apple's job is turned off in the developer's login domain,
# its list of disabled jobs kept as found, and put back by uninstall.
ssh_agent_label=local.guard.ssh-agent
ssh_keys_label=local.guard.ssh-keys
ssh_agent_plist="/Library/LaunchAgents/$ssh_agent_label.plist"
ssh_keys_plist="/Library/LaunchAgents/$ssh_keys_label.plist"
apple_agent_label=com.openssh.ssh-agent
apple_agent_plist=/System/Library/LaunchAgents/com.openssh.ssh-agent.plist
keys_variable=GUARD_SSH_KEYS_SOCK
# launchd's lists of each account's disabled jobs, and Guard's copy of the
# developer's, as found at install.
disabled_db=/private/var/db/com.apple.xpc.launchd
saved_dir="$home/ssh-agent"
# guardd's answer socket for the proxy (control::agent::SOCKET).
agent_socket="$socket_dir/agent.sock"
# The earlier version, kept aside during an upgrade.
previous="$home/previous"
# A handover (handover_to): whether it is used, the longest each wait of it is
# given, in seconds, and how long the new daemon is watched once it has taken
# over. Bounded, so that a daemon that never answers ends the upgrade.
handover=auto
ho_ready_s=60
ho_swap_s=30
watch_s=15
# How often the new daemon's self-test is run while its verdict is unknown, and
# the pause before it is run again, in seconds. Each run is ended after
# self_test_timeout_s, so all of them take about 3 x 120 + 2 x 2 = 364 s at
# most, and the old daemon enforces throughout. A rollback's own self-test of
# the earlier version has the same bound, so both together take 728 s at most.
ho_tries=3
ho_pause_s=2
# yes from the first self-test of the new daemon until a verdict says whether it
# enforces, so that roll_back, which reads it, says of a run that was stopped or
# showed nothing that it could not be shown: never yes for one shown not to.
ho_unshown=no
# What the last self-test of the new daemon to end said, in its own words.
ho_last=""
ho_mode=no
ho_old=""
ho_new=""
ho_state=none
ho_keep=no
ho_pid=""
# The old daemon's pid when the handover was chosen: the same at the end of a
# rollback says that it never stopped.
ho_old_pid=""
ho_began=""
ho_taken=""
ho_remote_first=no
# yes while the daemon in the active slot is left running by what stops the
# rest (stop_all, start_all), as in a handover.
keep_guardd=no
stp_slot=""
# The highest release and key list sequences accepted from a signed
# release (--release), and the root key in force then: release_sequence,
# key_list_sequence and root, a plain JSON object of guard-setup's own,
# not guard update verify's output (which plutil, valid_json's check,
# cannot parse: it carries a JSON null unless a release changes the root).
update_state="$home/update.json"
# The latest time a release check saw (crates/guard/src/update/clock.rs):
# written only by guard update verify, which is given this path.
update_clock="$home/update-clock.json"
# yes if --allow-older was given: install a version older than the one
# installed, or one that cannot be compared with it.
allow_older=no

say() { echo "guard-setup: $*"; }
# TEXT kept to one line: each control character, the C1 ones and Unicode's
# line and paragraph separators included, becomes "?", so no name can start
# a line of its own in the output or a receipt. Where perl cannot run, tr
# does the ASCII ones.
clean() {
	printf '%s' "$1" | /usr/bin/perl -C0 -0777 -pe 's/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\xa8\xa9]/?/g' 2> /dev/null \
		|| printf '%s' "$1" | LC_ALL=C tr '[:cntrl:]' '?'
}
die() {
	printf 'guard-setup: %s\n' "$(clean "$*")" >&2
	exit 1
}
[ "$(id -u)" -eq 0 ] || die "run as root, with sudo"
# Uninstall runs again from a copy of itself, passing the copy's path and the
# folder it was first run from. Each is taken only in the form this script
# made it: the copy is this very script, named by mktemp in /private/tmp, and
# the folder is an absolute path to a folder.
self_copy=""
start_dir=""
case "${GUARD_SETUP_COPY:-}" in
/private/tmp/guard-setup.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9])
	if [ "$GUARD_SETUP_COPY" = "$0" ] && [ -f "$0" ] && [ ! -L "$0" ]; then
		self_copy="$0"
		case "${GUARD_SETUP_START:-}" in
		/*) [ ! -d "$GUARD_SETUP_START" ] || start_dir="$GUARD_SETUP_START" ;;
		esac
	fi
	;;
esac
# Relative paths on the command line are taken from where it was run.
[ -n "$start_dir" ] || start_dir="$(pwd -P 2> /dev/null || echo /)"
cd /
absolute() {
	case "$1" in
	/*) printf '%s\n' "$1" ;;
	*) printf '%s/%s\n' "$start_dir" "$1" ;;
	esac
}

# Root's private folders for this run, and what to do if it ends early.
staging=""
work=""
# The payload's SHA256SUMS as stage_payload checked it, held in memory.
checked_sums=""
# The poller that asks the control socket from the moment guardd's job is
# bootstrapped (start_poller): its pid, and the file it writes its one line to.
poll_pid=""
poll_file=""
poll_by=0
poll_tries=""
poll_at=""
# yes once the slot program's Full Disk Access was recorded before anything was
# stopped (grant_fda_early).
slot_granted=no
# yes from stopping the running version until the new one answers.
replacing=no
upgrading=no
spare_app=no
# self_test_passes's own verdict (enforcing, not_enforced or unknown), set
# fresh on every real call; defaults to not_enforced so that under set -u
# a caller or a test double that replaces self_test_passes entirely and
# never sets this is read the same way a confirmed failure always was.
stp_verdict=not_enforced
# sudo's own real path, read once: await_or_end's three callers each
# background a sudo job, and give this to pid_still_the_job to confirm,
# once a job's own timeout has passed, that the pid it is about to act on
# is still genuinely that job, not some unrelated process the kernel has
# since given the very same number.
sudo_bin="$(command -v sudo 2> /dev/null)" || sudo_bin=/usr/bin/sudo
# yes once the programs and the configuration have actually been renamed
# into place: the point of no return. Before that, nothing live has
# changed, whatever has been staged as a .new file beside it.
placed=no
# yes once the commit loop that renames every program and the
# configuration into place has started, no once it has finished (placed
# turns yes) or if it never ran at all: on_exit must never read a set -e
# exit from partway through that loop, which a failed mv -f could cause
# as much as a signal, the same way it reads one from before the loop
# ever began, since some files may by then be the new version and some
# the old, not "as it was", and the backup this run kept aside may by
# then already be the one thing that still holds a known-good version.
committing=no
# yes only when keep_previous made $previous fresh this run, never when
# it found one already there, kept from an earlier upgrade that did not
# finish: that one is a real backup of a known-good version, and must
# never be removed just because this run also failed early.
previous_fresh=no
cleanup() {
	stop_poller
	[ -z "$staging" ] || rm -rf "$staging"
	[ -z "$work" ] || rm -rf "$work"
	[ -z "$self_copy" ] || rm -f "$self_copy"
	if [ "$placed" = no ]; then
		# Nothing was renamed into place yet, so every staged copy is
		# dropped rather than left beside the file it was checked against.
		for cu_p in $programs; do rm -f "$bin/$cu_p.new"; done
		rm -rf "$(slot_bundle a).new" "$(slot_bundle b).new"
		rm -f "$config.new"
	fi
}
on_exit() {
	status=$?
	# A signal now would end the rollback before the previous version is
	# started again, leaving nothing enforcing.
	trap '' INT TERM HUP
	trap - EXIT
	set +e
	# Before any rollback: a poller left running would ask the guardd the
	# rollback is stopping.
	stop_poller
	if [ "$replacing" = yes ]; then
		replacing=no
		if [ "$upgrading" = yes ]; then
			roll_back
			status=$?
		else
			echo "guard-setup: the install stopped part way; run it again, or guard-setup uninstall to remove what it put in place" >&2
		fi
	elif [ "$committing" = yes ] && [ "$placed" = no ]; then
		# Ended part way through the commit loop itself, by a failed mv -f
		# under set -e rather than a signal (which the loop already holds
		# off): some programs, or the configuration, may by now be the new
		# version and some the old, never simply "as it was", and the
		# backup kept aside, if any, is left exactly as it is rather than
		# dropped, since it may by now be the only known-good version left.
		echo "guard-setup: the install stopped while putting the new programs or the configuration in place; some may be the new version, some the old; run it again, or guard-setup uninstall to remove what it put in place" >&2
	elif [ "$placed" = no ] && [ "$upgrading" = yes ] && [ "$previous_fresh" = yes ] && [ -d "$previous" ]; then
		# Staged, never placed: the live install was never touched, so the
		# backup this run made of it is no longer needed either.
		drop_previous
		echo "guard-setup: the install stopped before anything was changed; it is still installed, as it was" >&2
	fi
	cleanup
	exit "$status"
}
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A value written into JSON or a property list, kept to characters that
# need no escaping in either, so no value can bend the file.
safe() {
	case "$1" in
	*[!A-Za-z0-9\ _.:/@+=-]*) die "unexpected character in $2: $1" ;;
	esac
}
sip_off() { csrutil status 2> /dev/null | grep -q "disabled"; }
console_uid() { stat -f %u /dev/console; }
# True if only root can change what is at PATH: its nearest existing folder
# and every folder above it are root's, with no write for group or others.
root_only() {
	ro_path="$1"
	while [ ! -e "$ro_path" ]; do ro_path="$(dirname "$ro_path")"; done
	[ -d "$ro_path" ] || return 1
	# The folders as they are on disk, so a link such as /tmp is judged by
	# what it leads to.
	ro_path="$(cd "$ro_path" && pwd -P)" || return 1
	while :; do
		set -- $(stat -f '%u %Lp' "$ro_path")
		[ "$1" -eq 0 ] && [ $((0$2 & 022)) -eq 0 ] || return 1
		[ "$ro_path" != / ] || return 0
		ro_path="$(dirname "$ro_path")"
	done
}
# True if PATH belongs to root.
owned_by_root() { [ "$(stat -f %u "$1")" -eq 0 ]; }
# True if neither PATH's group nor others may write it.
no_other_writes() { [ $((0$(stat -f %Lp "$1") & 022)) -eq 0 ]; }
# Make the log FILE root's alone, empty if it is not there yet, so that
# launchd appends to it as it is rather than making it under its own umask.
# A link is left alone.
private_log() {
	[ ! -L "$1" ] || return 0
	[ -e "$1" ] || : > "$1"
	chmod 600 "$1"
}
# Every user with a login session, whose notifier may be running.
gui_uids() {
	{
		console_uid
		ps -axo uid=,comm= | awk '$2 ~ /loginwindow$/ {print $1}'
	} | awk '$1 > 0' | sort -u
}
# Every uid whose launchd domain holds Guard's notifier or app, as well as
# every one that looks logged in. Just after a boot the automatic login can
# still be under way, the console and loginwindow still root's, while launchd
# already holds the user's jobs, so who is logged in is not enough.
job_uids() {
	{
		gui_uids
		for uid in $(dscl . -list /Users UniqueID 2> /dev/null | awk '$2 >= 500 {print $2}'); do
			if launchctl print "gui/$uid/$agent_label" > /dev/null 2>&1 || launchctl print "gui/$uid/$app_label" > /dev/null 2>&1 \
				|| launchctl print "gui/$uid/$ssh_agent_label" > /dev/null 2>&1; then
				echo "$uid"
			fi
		done
	} | sort -u
}
daemon_pid() { launchctl print "system/$daemon_label" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }

# True while launchd holds guardd's job. launchctl print ends 0 for a job it
# holds and with an error for one it does not; one ended by a signal tells
# neither (seen once on macOS 26, signal 9, its sender unknown), so it is
# asked again, up to three times, and no answer counts as held: the
# uninstall then keeps asking launchd to unload the job, and counts it as
# left, rather than going on as if it were gone.
daemon_loaded() {
	t=0
	while [ "$t" -lt 3 ]; do
		rc=0
		launchctl print "system/$daemon_label" > /dev/null 2>&1 || rc=$?
		[ "$rc" -ne 0 ] || return 0
		[ "$rc" -gt 128 ] || return 1
		t=$((t + 1))
	done
	return 0
}
# True while launchd holds the analyser's job, read the same way as
# daemon_loaded, for uninstall's check that nothing is left.
analyse_loaded() {
	t=0
	while [ "$t" -lt 3 ]; do
		rc=0
		launchctl print "system/$analyse_label" > /dev/null 2>&1 || rc=$?
		[ "$rc" -ne 0 ] || return 0
		[ "$rc" -gt 128 ] || return 1
		t=$((t + 1))
	done
	return 0
}
# The same for guard-broker's job.
broker_loaded() {
	t=0
	while [ "$t" -lt 3 ]; do
		rc=0
		launchctl print "system/$broker_label" > /dev/null 2>&1 || rc=$?
		[ "$rc" -ne 0 ] || return 0
		[ "$rc" -gt 128 ] || return 1
		t=$((t + 1))
	done
	return 0
}
# True while launchd holds the job LABEL, read as daemon_loaded reads it.
job_loaded() {
	jl_t=0
	while [ "$jl_t" -lt 3 ]; do
		jl_rc=0
		launchctl print "system/$1" > /dev/null 2>&1 || jl_rc=$?
		[ "$jl_rc" -ne 0 ] || return 0
		[ "$jl_rc" -gt 128 ] || return 1
		jl_t=$((jl_t + 1))
	done
	return 0
}
# A slot's own files, below $home so that they follow it: its folder, its
# bundle, the program in that, the bare program an earlier version ran in its
# place, and the file that names the active slot.
slot_dir() { printf '%s/slots/%s' "$home" "$1"; }
slot_bundle() { printf '%s/%s' "$(slot_dir "$1")" "$daemon_app"; }
slot_program() { printf '%s/%s' "$(slot_bundle "$1")" "$daemon_exe"; }
slot_bare() { printf '%s/guardd' "$(slot_dir "$1")"; }
active_file() { printf '%s/active-slot' "$home"; }
slot_label() { printf '%s.%s' "$legacy_label" "$1"; }
# A slot's job's property list: the working slot's is daemon_plist, the other
# slot's lies beside it.
slot_plist() {
	if [ "$1" = "$slot" ]; then
		printf '%s' "$daemon_plist"
	else
		printf '%s/%s.plist' "$(dirname "$daemon_plist")" "$(slot_label "$1")"
	fi
}
# The one job's property list of a Guard installed before slots.
legacy_plist() { printf '%s/%s.plist' "$(dirname "$daemon_plist")" "$legacy_label"; }
# Whether SLOT runs the bare program of an earlier version: its job names it, or
# there is no bundle for the job to run.
slot_runs_bare() {
	[ -d "$(slot_bundle "$1")" ] || return 0
	[ "$(plutil -extract ProgramArguments.0 raw -o - "$(slot_plist "$1")" 2> /dev/null)" = "$(slot_bare "$1")" ]
}
# Whether a guardd is installed, by this version or an earlier one.
daemon_installed() {
	for di_at in "$bin/guardd" "$(slot_program a)" "$(slot_program b)" "$(slot_bare a)" "$(slot_bare b)"; do
		[ ! -x "$di_at" ] || return 0
	done
	return 1
}
# The slot active-slot names, or nothing: a plain file holding a or b, and a
# newline at most, byte for byte.
installed_slot() {
	is_file="$(active_file)"
	[ -f "$is_file" ] && [ ! -L "$is_file" ] || return 0
	for is_name in a b; do
		if printf '%s\n' "$is_name" | cmp -s - "$is_file" || printf '%s' "$is_name" | cmp -s - "$is_file"; then
			printf '%s' "$is_name"
			return 0
		fi
	done
}
# Work on SLOT: its job's label and property list. Only the other slot
# changes them, so every path of a Guard with one slot is as it always was.
use_slot() {
	slot="$1"
	daemon_label="$(slot_label "$slot")"
	daemon_plist="$(dirname "$daemon_plist")/$daemon_label.plist"
}
# Work on the slot active-slot names, if it names the other one.
adopt_slot() {
	as_now="$(installed_slot)"
	[ -z "$as_now" ] || [ "$as_now" = "$slot" ] || use_slot "$as_now"
}
other_slot() {
	case "$1" in
	a) echo b ;;
	*) echo a ;;
	esac
}
# What pgrep and pkill match Guard's own programs by: those in bin and in the
# slots.
ours_pattern() {
	if [ "$keep_guardd" = yes ]; then
		printf '^%s/' "$bin"
	else
		printf '^(%s|%s/slots)/' "$bin" "$home"
	fi
}
# Root's processes only: any user can start a process that looks like Guard's.
ours_running() { pgrep -U 0 -f "$(ours_pattern)" > /dev/null 2>&1; }
app_running() { pgrep -f "^$app_exe" > /dev/null 2>&1; }
valid_json() { plutil -convert xml1 -o /dev/null "$1" > /dev/null 2>&1; }
valid_plist() { plutil -lint "$1" > /dev/null 2>&1; }
# The installed configuration's forward_blocks: true only if it holds the
# boolean true (plutil's -expect, macOS 12 and later), false otherwise.
installed_forward() {
	if [ -f "$config" ] && [ "$(plutil -extract forward_blocks raw -expect bool -o - "$config" 2> /dev/null)" = true ]; then
		echo true
	else
		echo false
	fi
}
# KEY of FILE, the installed configuration unless given, of plutil's TYPE:
# nothing when it has none. On macOS 15 plutil writes its error where the value
# goes, so its output counts only where it succeeded.
installed_value() {
	[ -f "${3:-$config}" ] || return 0
	iva_v="$(plutil -extract "$1" raw -expect "$2" -o - "${3:-$config}" 2> /dev/null)" || return 0
	printf '%s\n' "$iva_v"
}
# The installed configuration's foothold switch for KIND (guardd's
# footholds.KIND): off, told or refused, and nothing when it has none or
# says anything else, which guardd reads as off.
installed_foothold() {
	v="$(installed_value "footholds.$1" string)"
	case "$v" in
	off | told | refused) echo "$v" ;;
	esac
}
# Sets fc_v to the foothold switch KIND as GIVEN, else as installed, else
# DEFAULT, and fc_how to given, kept or default.
foothold_choice() {
	fc_v="$2"
	fc_how=given
	[ -z "$fc_v" ] || return 0
	fc_v="$(installed_foothold "$1")"
	fc_how=kept
	[ -z "$fc_v" ] || return 0
	fc_v="$3"
	fc_how=default
}
# The install's word on where foothold switch KIND, at SETTING, came from,
# HOW, with the flag that changes it; nothing where it was given.
foothold_said() {
	case "$3:$2" in
	kept:off) echo "   kept from the installed configuration; --$1-sessions told turns it on" ;;
	kept:*) echo "   kept from the installed configuration; --$1-sessions off turns it off" ;;
	default:*) echo "   the default, as none is installed; --$1-sessions off turns it off" ;;
	esac
}
# Status's line for a foothold switch: WHAT, as the installed configuration
# has KIND, beside DEFAULT, install's own, which FLAG gives.
foothold_status() {
	fs_v="$(installed_foothold "$2")"
	if [ -z "$fs_v" ] && [ "$2" = remote ] && [ -n "$(installed_foothold exposed)" ]; then
		# Written with exposed, as only an install since told is the default
		# writes it: left out because guardd did not answer with it on.
		echo "$1: off: guardd did not answer with it on at the last install; the next install tries $3 again unless given $4 off"
	elif [ -z "$fs_v" ] && [ "$3" != off ]; then
		echo "$1: off, installed before $3 was the default; the next install makes it $3 unless given $4 off"
	elif [ "${fs_v:-off}" = "$3" ]; then
		echo "$1: $3, the default"
	else
		echo "$1: $fs_v, as chosen at install; $3 is the default, which $4 $3 gives"
	fi
}
# The installed configuration's tripwire FIELD, of plutil's TYPE: nothing
# when it has none.
installed_tripwire() {
	installed_value "tripwire.$1" "$2"
}
# The installed configuration's analyser FIELD, of plutil's TYPE (action, or
# per_day): nothing when it has none.
installed_analyser() {
	installed_value "analyser.$1" "$2"
}
# The installed configuration's analyser detectors, one a line, at most 64
# read: more than the twelve there are, which the check that follows refuses.
installed_analyser_detectors() {
	[ -f "$config" ] || return 0
	iad_n=0
	while [ "$iad_n" -lt 64 ] && iad_line="$(plutil -extract "analyser.detectors.$iad_n" raw -expect string -o - "$config" 2> /dev/null)"; do
		printf '%s\n' "$iad_line"
		iad_n=$((iad_n + 1))
	done
}
# Whether the analyser's own configuration holds push as the boolean true,
# which is what has guard-analyse watch send each told and hold alert to
# guardd: true or false, false when there is no file or no such field.
installed_analyse_push() {
	if [ -f "$analyse_config" ] && [ "$(plutil -extract push raw -expect bool -o - "$analyse_config" 2> /dev/null)" = true ]; then
		echo true
	else
		echo false
	fi
}
# The twelve detectors' reason ids, as guardd and the analyser share them
# (control::alert::DETECTORS), and whether $1 is exactly one of them.
analyser_detectors="discovery_burst log_and_folder_sweep staging archive_encode database_reads history_cleared slow_destruction masquerade invisible_name resource_fork rare_interpreter server_component"
# The detector of what programs do outside every session
# (control::alert::OUTSIDE_DETECTOR), which is off or shadow: guardd takes no
# alert of it, and no session can be held for it.
outside_detector=credential_sweep
# Each detector the analyser's own configuration gives a state, DETECTOR=STATE
# a line.
installed_analyse_states() {
	for ias_d in $analyser_detectors $outside_detector; do
		ias_v="$(installed_value "detectors.$ias_d" string "$analyse_config")"
		case "$ias_v" in off | shadow | told | hold) echo "$ias_d=$ias_v" ;; esac
	done
}
analyser_detector() {
	for ad_d in $analyser_detectors; do
		[ "$ad_d" != "$1" ] || return 0
	done
	return 1
}
# Refuses a list of detector names, one a line, WHAT's, that holds a name that
# is not one of the twelve, nor ALSO, or one twice. Each line is judged whole, so
# a name with a space in it is one name, and not one of the twelve.
check_analyser_names() {
	can_seen="
"
	while IFS= read -r can_name; do
		[ -n "$can_name" ] || continue
		if [ "$can_name" = "$outside_detector" ]; then
			[ "${3:-}" = "$outside_detector" ] || die "$2 names $can_name, which watches what runs outside every session, so no session can be held for it; it is off or shadow, by --analyse-detector"
		elif ! analyser_detector "$can_name"; then
			die "$2 names $can_name, which is not a detector; the detectors are $(printf '%s' "$analyser_detectors" | sed 's/ /, /g')${3:+, and $3, which is off or shadow}"
		fi
		case "$can_seen" in
		*"
$can_name
"*) die "$2 names $can_name twice" ;;
		esac
		can_seen="$can_seen$can_name
"
	done <<EOF
$1
EOF
}
# The installed configuration's top-level string KEY (other_process,
# other_process_read, session_root, path_lookalike, session_tools or
# disguise or traces): nothing when it has none.
installed_other_process() {
	installed_value "$1" string
}
# The installed configuration's network FIELD, of plutil's TYPE: nothing
# when it has none.
installed_network() {
	installed_value "network.$1" "$2"
}
# The installed configuration's volumes FIELD, of plutil's TYPE: nothing
# when it has none.
installed_volumes() {
	installed_value "volumes.$1" "$2"
}
# Whether $1, named by $2, is a mount point the configuration can hold: an
# absolute path of valid UTF-8, no longer than 1024 bytes, with no control
# byte (0x01 to 0x1f and 0x7f, in every locale alike), that is not the root.
# Everything else is allowed, an apostrophe, curly or not, a bracket or a
# letter of any language, as macOS names its volumes; the value is only ever
# written into JSON by json_strings, and never put in a command.
volume_mount_ok() {
	case "$1" in /*) ;; *) die "$2 takes an absolute mount point" ;; esac
	case "$1" in *[!/]*) ;; *) die "$2 names the root of the file system, which is no volume to name as one's own" ;; esac
	vm_bytes="$(printf '%s' "$1" | LC_ALL=C wc -c | tr -d ' ')"
	vm_kept="$(printf '%s' "$1" | LC_ALL=C tr -d '\001-\037\177' | LC_ALL=C wc -c | tr -d ' ')"
	[ "$vm_bytes" = "$vm_kept" ] || die "$2 holds a control character"
	[ "$vm_bytes" -le 1024 ] || die "$2 is longer than 1024 bytes"
	printf '%s' "$1" | iconv -f UTF-8 -t UTF-8 > /dev/null 2>&1 || die "$2 is not valid UTF-8"
}
# The installed configuration's own volumes, one a line, each as
# volume_mount_ok checks every line given, a trailing line break in an entry
# included; an empty entry names no volume and is dropped. An entry that is no
# string, or a list that is none, is refused, not left out.
installed_volume_own() {
	[ -f "$config" ] || return 0
	iv_nl='
'
	if ! iv_count="$(plutil -extract volumes.own raw -expect array -o - "$config" 2> /dev/null)"; then
		if plutil -extract volumes.own raw -o - "$config" > /dev/null 2>&1; then
			die "the own volumes in $config are not a list"
		fi
		return 0
	fi
	iv_n=0
	while [ "$iv_n" -lt "${iv_count:-0}" ]; do
		iv_raw="$(plutil -extract "volumes.own.$iv_n" raw -expect string -o - "$config" 2> /dev/null && printf x)" || die "an installed own volume in $config is not a string"
		iv_raw="${iv_raw%x}"
		iv_line="${iv_raw%"$iv_nl"}"
		if [ -n "$iv_line" ]; then
			volume_mount_ok "$iv_line" "an installed own volume"
			printf '%s\n' "$iv_line"
		fi
		iv_n=$((iv_n + 1))
	done
}
# Sets sr_release and sr_keys to the highest release and key list
# sequences this Mac has accepted from a signed release: 0 and 0 if
# nothing at all is at update_state, which counts as never having taken
# one. Returns 1, with neither set, if anything is there but a plain file
# whose sequences can both be read, a folder, a link or a pipe among it, so
# the caller refuses rather than treating it as "nothing installed", which
# would accept a downgrade.
read_update_state() {
	if [ ! -e "$update_state" ] && [ ! -L "$update_state" ]; then
		sr_release=0
		sr_keys=0
		return 0
	fi
	[ -f "$update_state" ] && [ ! -L "$update_state" ] || return 1
	sr_release="$(plutil -extract release_sequence raw -expect integer -o - "$update_state" 2> /dev/null)" || return 1
	sr_keys="$(plutil -extract key_list_sequence raw -expect integer -o - "$update_state" 2> /dev/null)" || return 1
}
# Sets pv_major, pv_minor and pv_patch from VERSION, a version as
# make-payload.sh writes it: MAJOR.MINOR.PATCH, each plain decimal digits,
# no leading zero and at most nine, then optionally a plus sign and a build
# of letters, digits, dots and hyphens, which tells payloads of one version
# apart and has no order. Returns 1 for anything else: a pre-release, a
# leading v, an empty part, a sign, a space, a control or a non-ASCII
# character, a text over 128 characters. The characters are listed, never
# ranged, so that no locale can widen them.
parse_version() {
	pv_text="$1"
	pv_set='0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.+-'
	[ "${#pv_text}" -le 128 ] || return 1
	case "$pv_text" in
	'' | *[!$pv_set]*) return 1 ;;
	esac
	pv_core="${pv_text%%+*}"
	case "$pv_text" in
	*+*)
		pv_build="${pv_text#*+}"
		case "$pv_build" in
		'' | *+* | .* | *. | *..*) return 1 ;;
		esac
		[ "${#pv_build}" -le 64 ] || return 1
		;;
	esac
	case "$pv_core" in
	*[!0123456789.]*) return 1 ;;
	*.*.*) ;;
	*) return 1 ;;
	esac
	pv_major="${pv_core%%.*}"
	pv_rest="${pv_core#*.}"
	pv_minor="${pv_rest%%.*}"
	pv_patch="${pv_rest#*.}"
	case "$pv_patch" in *.*) return 1 ;; esac
	for pv_n in "$pv_major" "$pv_minor" "$pv_patch"; do
		case "$pv_n" in
		0) ;;
		'' | 0*) return 1 ;;
		esac
		[ "${#pv_n}" -le 9 ] || return 1
	done
}
# How version NEW stands to OLD, by MAJOR, then MINOR, then PATCH, as numbers:
# less, equal or greater. The build is not compared. Returns 1, saying
# nothing, if either is not a version parse_version takes.
version_compare() {
	parse_version "$1" || return 1
	vc_new_major="$pv_major"
	vc_new_minor="$pv_minor"
	vc_new_patch="$pv_patch"
	parse_version "$2" || return 1
	for vc_pair in "$vc_new_major $pv_major" "$vc_new_minor $pv_minor" "$vc_new_patch $pv_patch"; do
		set -- $vc_pair
		if [ "$1" -lt "$2" ]; then
			echo less
			return 0
		fi
		if [ "$1" -gt "$2" ]; then
			echo greater
			return 0
		fi
	done
	echo equal
}
# Refuses an install of version NEW that is older than the version recorded
# in manifest.txt, whose first line reads "Guard VERSION, installed TIME", or
# that cannot be compared with it, unless allow_older is yes, which says so
# instead. Nothing recorded, no manifest.txt, means nothing is installed to
# go below, and passes. A manifest.txt that is there but is not a plain file
# of root's, in a folder only root can write, with no write for others, or
# that does not read as above, is refused: only an absent record counts as
# none, never one that could not be read, which would accept a downgrade.
check_floor() {
	cf_new="$1"
	cf_old=""
	cf_why=""
	[ -e "$manifest" ] || [ -L "$manifest" ] || return 0
	cf_mode="$(stat -f %Lp "$manifest" 2> /dev/null)" || cf_mode=777
	if [ -L "$manifest" ] || [ ! -f "$manifest" ]; then
		cf_why="it is not a plain file"
	elif ! owned_by_root "$manifest"; then
		cf_why="it is not root's"
	elif [ $((0$cf_mode & 022)) -ne 0 ]; then
		cf_why="another account can write it"
	elif ! root_only "$home"; then
		cf_why="$home is not root's alone"
	else
		cf_line="$(head -n 1 "$manifest" 2> /dev/null)" || cf_line=""
		case "$cf_line" in
		"Guard "*", installed "*)
			cf_old="${cf_line#Guard }"
			cf_old="${cf_old%%, installed *}"
			;;
		*) cf_why="its first line is not \"Guard VERSION, installed TIME\"" ;;
		esac
	fi
	if [ -n "$cf_why" ]; then
		cf_problem="the installed version cannot be read from $manifest: $cf_why, so Guard $cf_new cannot be checked against it"
	elif cf_order="$(version_compare "$cf_new" "$cf_old")"; then
		[ "$cf_order" = less ] || return 0
		cf_problem="this payload is Guard $cf_new, older than the Guard $cf_old installed here"
	else
		cf_problem="Guard $cf_new cannot be compared with the Guard $cf_old installed here: each must be MAJOR.MINOR.PATCH, then optionally a plus sign and a build"
	fi
	if [ "$allow_older" = yes ]; then
		echo "   NOTE: $(clean "$cf_problem"); --allow-older was given, so it is installed all the same"
		return 0
	fi
	die "$cf_problem; nothing was changed. --allow-older installs it all the same"
}
# The installed configuration's content handlers, one a line, each as safe
# checks every line given.
installed_handlers() {
	[ -f "$config" ] || return 0
	ih_n=0
	while ih_line="$(plutil -extract "footholds.handlers.$ih_n" raw -expect string -o - "$config" 2> /dev/null)"; do
		safe "$ih_line" "an installed handler"
		echo "$ih_line"
		ih_n=$((ih_n + 1))
	done
}
# The last of Guard's own entries in the configuration's roots and consumers,
# which --root's and --consumer's follow: a new one goes before it.
own_last() {
	case "$1" in
	roots) echo "self_test:path:$bin/guard-probe" ;;
	consumers) echo terraform:team:D38WU7D763:terraform ;;
	esac
}
# The installed configuration's entries added to Guard's own in the list KEY,
# one a line. The tools find_consumers looks for anew at each install are not
# among them.
installed_added() {
	[ -f "$config" ] || return 0
	ia_n=0
	ia_past=no
	while ia_line="$(plutil -extract "$1.$ia_n" raw -expect string -o - "$config" 2> /dev/null)"; do
		case "$1:$ia_line" in consumers:kubectl:* | consumers:docker:* | consumers:gh:cdhash:*) ia_n=$((ia_n + 1)) && continue ;; esac
		[ "$ia_past" = no ] || printf '%s\n' "$ia_line"
		[ "$ia_line" != "$(own_last "$1")" ] || ia_past=yes
		ia_n=$((ia_n + 1))
	done
}
# Each setting the installed configuration holds that a first install would
# not make, as the option that gives it, a line each. Absent, a setting is its
# usual one, but for the network layer, which is off.
unusual_settings() {
	[ -f "$config" ] || return 0
	us_level=decisions
	[ ! -f "$analyse_config" ] || us_level=all
	while IFS=: read -r us_key us_type us_usual us_opt; do
		us_v="$(installed_value "$us_key" "$us_type")"
		[ "$us_key" != network.network ] || us_v="${us_v:-off}"
		[ -n "$us_v" ] && [ "$us_v" != "$us_usual" ] || continue
		case "$us_type:$us_v:$us_opt" in
		bool:true:*) echo "--$us_opt" ;;
		bool:*) ;;
		*) echo "--$us_opt $us_v" ;;
		esac
	done <<EOF
log_max_bytes:integer:52428800:log-max-bytes
log_keep:integer:5:log-keep
log_level:string:$us_level:log-level
forward_blocks:bool:false:forward-blocks
footholds.remote:string:told:remote-sessions
footholds.exposed:string:told:exposed-sessions
footholds.content:string:off:content-sessions
network.network:string:told:network
network.agents_refused:bool:false:network-agents refused
network.remote:string:told:network-remote
other_process:string:refused:other-process
other_process_read:string:refused:other-process-read
volumes.setting:string:told:volumes
session_root:string:refused:session-root
path_lookalike:string:refused:path-lookalike
session_tools:string:told:session-tools
disguise:string:told:disguise
traces:string:refused:traces
tripwire.setting:string:told:tripwire
tripwire.threshold:integer:5:tripwire-threshold
tripwire.window_s:integer:600:tripwire-window-s
analyser.action:string:off:analyser-action
analyser.per_day:integer:3:analyser-per-day
ssh_agent.off:bool:false:no-ssh-agent
ssh_agent.accounts.0.upstream:string::ssh-agent-upstream
EOF
	installed_handlers | sed 's/^/--handler /'
	installed_analyser_detectors | sed 's/^/--analyser-hold /'
	installed_volume_own | sed 's/^/--volume-own /'
	installed_added roots | sed 's/^/--root /'
	installed_added consumers | sed 's/^/--consumer /'
	! gh_bound || echo "--bind-tools"
	[ ! -f "$broker_plist" ] || echo "--broker"
	if [ -f "$analyse_config" ]; then
		echo "--analyse"
		installed_analyse_states | sed -e '/=shadow$/d' -e 's/^/--analyse-detector /'
	fi
	[ "$(installed_value on bool "$home/canaries.json")" != true ] || echo "--canaries"
}
# What an install says at its end of those BEFORE holds, from
# unusual_settings, that are so still.
unusual_kept() {
	uk_all="$(unusual_settings | while IFS= read -r uk_line; do
		! printf '%s\n' "$1" | grep -q -x -F -e "$uk_line" || printf '%s, ' "$uk_line"
	done)"
	[ -n "$uk_all" ] || return 0
	echo "   kept from before, and not the usual setting: $(clean "${uk_all%, }")"
	echo "   for the usual settings throughout, uninstall Guard, which deletes its logs and exceptions, then install it again"
}
# Whether the guardd being installed takes LINE as a content handler's
# line, as its configuration would, saying why not if not (guardd
# --check-handler): asked of each before anything is stopped.
check_handler() { "$src/$daemon_app/$daemon_exe" --check-handler "$1"; }
# Whether the guardd being installed takes PATH as the agent the SSH agent
# proxy fronts (guardd --check-ssh-upstream), saying why not if not.
check_upstream() { "$src/$daemon_app/$daemon_exe" --check-ssh-upstream "$1"; }
# Why this run counts as from an SSH login, or nothing, by evidence no
# process of the account can make: its own audit session, which only root
# can change, is one Apple's sshd made for a remote login, as the staged
# payload's guard reads it, so a shell in tmux, screen or mosh started from
# that login, and sudo within it, count too; or Apple's sshd-session,
# at its path and signed as Apple's own, is among its ancestors. Each
# ancestor's program is the file it runs, as lsof names it, not the title ps
# shows, which sshd-session rewrites; the SSH_ variables are not trusted
# either, since sudo may drop them and anyone may set them.
parent_of() { ps -o ppid= -p "$1" 2> /dev/null | tr -d ' '; }
program_of() { lsof -a -p "$1" -d txt -Fn 2> /dev/null | sed -n 's/^n//p' | head -n 1; }
session_guard() { if [ -n "${src:-}" ]; then echo "$src/bin/guard"; else echo "$bin/guard"; fi; }
login_session() {
	ls_guard="$(session_guard)"
	[ -x "$ls_guard" ] && "$ls_guard" login-session 2> /dev/null
}
# ssh_login_why [WORD]: WORD is login_session's answer where already read.
ssh_login_why() {
	case "${1-$(login_session)}" in
	"remote "*)
		echo "its own audit session is one Apple's sshd made for a remote login"
		return 0
		;;
	esac
	fs_pid=$$
	fs_n=0
	while [ "$fs_pid" -gt 1 ] && [ "$fs_n" -lt 64 ]; do
		if [ "$(program_of "$fs_pid")" = /usr/libexec/sshd-session ] && sshd_session_is_apples; then
			echo "Apple's sshd-session is among its own ancestors"
			return 0
		fi
		fs_pid="$(parent_of "$fs_pid")"
		case "$fs_pid" in '' | *[!0-9]*) break ;; esac
		fs_n=$((fs_n + 1))
	done
}
# Install's refusal where this run counts as from an SSH login
# (ssh_login_why, its reason left in ssh_why, the audit session as read in
# ssh_session): always while the remote switch is on, and where install
# would turn it on, unless --remote-over-ssh asks for it all the same.
remote_from_ssh() {
	ssh_session="$(login_session || true)"
	case "$ssh_session" in
	"remote "* | "local "*) ;;
	*)
		ssh_session=""
		echo "   NOTE: this run's audit session could not be read with $(session_guard), as a guard older than this installer cannot; only its ancestors were checked"
		;;
	esac
	ssh_why="$(ssh_login_why "$ssh_session")"
	[ -n "$ssh_why" ] || return 0
	if [ "$remote_was" != off ]; then
		die "the remote switch is on, so every SSH login is a session and Guard can be changed only at the Mac, and this run counts as from an SSH login, since $ssh_why; run this there, or through Screen Sharing; nothing was changed"
	elif [ "$over_ssh" = no ]; then
		die "this runs in an SSH login, since $ssh_why: once the remote switch is on, as it is by default, every SSH login is a session, and Guard can then be changed, upgraded or removed only at the Mac. Run it there, give --remote-sessions off to leave it off, or give --remote-over-ssh to turn it on from here all the same, as the install's last step; nothing was changed"
	fi
	echo "   NOTE: the remote switch is turned on from an SSH login, as --remote-over-ssh asks: after this install, Guard can be changed only at the Mac"
}
# The SSH logins and mosh sessions of the account that ran sudo still open,
# "PID PATH" a line: what any process of that account could imitate, so only
# ever said, never a reason to refuse.
ssh_logins_open() {
	case "${SUDO_UID:-}" in '' | 0 | *[!0-9]*) return 0 ;; esac
	lsof -a -u "$SUDO_UID" -d txt -Fpn 2> /dev/null | awk '/^p/ {p = substr($0, 2)} /^n/ {n = substr($0, 2); if (n == "/usr/libexec/sshd-session" || n ~ /\/mosh-server$/) print p, n}' | sort -u
}
# When PID began, as the kernel itself keeps it (ps's own lstart), which an
# exec never changes: read once right after a job is backgrounded, and
# again later to tell the same job from whatever the kernel has since made
# of that same number, once it has been reaped and given out again
# (pid_still_the_job).
started_at() { ps -o lstart= -p "$1" 2> /dev/null; }
sshd_session_is_apples() { codesign --verify -R='anchor apple and identifier "com.apple.sshd-session"' /usr/libexec/sshd-session > /dev/null 2>&1; }
# Codex's requirements are TOML, which nothing in plain macOS parses; the
# text is fixed, so it is compared whole: rules someone added to it are never
# replaced or removed. codex_req_text EVENT...: the text, a hook for each. An
# earlier version hooked the end of a call alone, so a change to the text must
# keep the old one here.
codex_req_text() {
	printf '%s\n[features]\nhooks = true\n' "$codex_mark"
	for ct_e in "$@"; do
		printf '\n[[hooks.%s]]\nmatcher = "*"\n\n[[hooks.%s.hooks]]\ntype = "command"\ncommand = "%s hook codex"\ntimeout = 5\n' "$ct_e" "$ct_e" "'$bin/guard'"
	done
}
guards_codex_req() {
	[ -f "$1" ] || return 1
	codex_req_text PreToolUse PostToolUse | cmp -s - "$1" || codex_req_text PostToolUse | cmp -s - "$1"
}
codex_req_is_guards() { guards_codex_req "$codex_req"; }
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
# Whether a file of someone's own still runs Guard's Codex hook, or may.
codex_req_hooked() { [ -f "$codex_req" ] && [ "$(hook_state "$codex_req" codex)" != no ]; }
# What an install says of one it keeps.
codex_req_kept() {
	case $([ ! -f "$codex_req" ] || hook_state "$codex_req" codex) in
	runs) echo "   kept $codex_req, which was changed since Guard wrote it and still has Guard's hook in it" ;;
	unclear) echo "   kept $codex_req, which has Guard's hook in it in a form this cannot read, so whether Codex is told why it was blocked is not known" ;;
	*) echo "   kept $codex_req, which is not Guard's: Codex is not told why it was blocked" ;;
	esac
}
# Whether anything of what Guard writes there is in it, its mark or its hook,
# in a comment too.
codex_req_was_guards() { [ -f "$codex_req" ] && grep -qF -e "$codex_mark" -e "'$bin/guard' hook codex" "$codex_req"; }
# Codex's requirements as the previous version had them: its own, or none. One
# with rules added since is left as it is.
restore_codex_req() {
	if [ -e "$codex_req" ] && ! codex_req_is_guards; then
		if [ -f "$previous/codex-requirements.toml" ]; then
			echo "   kept $codex_req, which was changed since Guard wrote it"
		elif codex_req_was_guards; then
			echo "   kept $codex_req, which was changed since Guard wrote it, though the version put back had none"
		fi
	elif [ -f "$previous/codex-requirements.toml" ]; then
		cp -p "$previous/codex-requirements.toml" "$codex_req"
	elif codex_req_is_guards; then
		rm -f "$codex_req"
		rmdir "$codex_dir" 2> /dev/null
	fi
}
# Seconds since the epoch, to the millisecond where perl is there.
now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f\n", time' 2> /dev/null || date +%s; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN {printf "%.1f", b - a}'; }
# stamp WHAT: on an upgrade, how long after the earlier guardd was stopped
# the install is, so that a run says where the gap's time went.
stamp() {
	[ "$upgrading" = yes ] || return 0
	echo "   timing: $1 at +$(elapsed "$stop_started" "$(now)") s"
}

# Every living pid descended from PID, direct or not, found from ps's own
# parent links read fresh for this one call: a process that has since
# exited cannot have spawned a child since this last looked. PID itself is
# not included.
descendants_of() {
	do_all="$(ps -axo pid=,ppid= 2> /dev/null)"
	do_frontier="$1"
	do_found=""
	while [ -n "$do_frontier" ]; do
		do_next=""
		for do_p in $do_frontier; do
			for do_k in $(printf '%s\n' "$do_all" | awk -v p="$do_p" '$2 == p { print $1 }'); do
				case " $do_found " in
				*" $do_k "*) ;;
				*)
					do_found="$do_found $do_k"
					do_next="$do_next $do_k"
					;;
				esac
			done
		done
		do_frontier="$do_next"
	done
	printf '%s\n' "$do_found"
}

# Ends PID and everything it has spawned, direct or not, as root: every
# descendant it has THIS MOMENT, by the kernel's own parent links
# (descendants_of), not by a process group, which sudo or whatever it
# execs into may since have moved itself into one of its own. SIGKILL
# cannot be deferred, ignored or blocked by a stopped process or a
# running one, and root may always send it, whatever uid owns the
# target: that is what makes this a real end for a developer-uid child,
# unlike a signal the target's own process would first have to be
# running to act on.
end_process_tree() {
	for ep_p in "$1" $(descendants_of "$1"); do
		kill -KILL "$ep_p" 2> /dev/null || true
	done
}

# Whether PID is still genuinely the job put in await_or_end's care.
# jobs -p and program_of alone are not enough: jobs -p only ever lists a
# background job THIS shell itself started with & and has not yet reaped,
# so a pid the kernel has since reused for an unrelated process cannot
# also be in it, whatever that process is or who started it, and
# program_of confirms the executable actually running there still looks
# like PROGRAM, where one is given (read from the kernel by way of lsof's
# own text segment, not from ps's own title, which a process may
# rewrite); but a pid the kernel reuses within
# about a second can land on a process that happens to share the SAME
# program path too, such as the developer's own next sudo prompt arriving
# in that exact window, which would pass both of those checks and so be
# wrongly ended. STARTED_AT, read once right after the job was
# backgrounded (started_at), closes that: it must still match this pid's
# start time now, which an exec never changes and the kernel never gives
# to two different processes still running at once, so only a pid this
# exact shell is still tracking, running the expected program if one is
# named, AND still dated when it actually began, is ever treated as the
# same job.
#
# $$ itself cannot stand in for "this shell" here: bash keeps naming the
# original shell in $$ even from inside a ( ) subshell of it, so a job
# started from inside that subshell gets the SUBSHELL's own, different
# pid as its real parent, never $$'s. A freshly started process reading
# its own true parent DOES see it correctly, in $PPID, but that value
# never comes back here right either way it is asked for: even a single,
# PLAIN command substitution
# ($(sh -c 'echo $PPID')) gives a fresh subshell's OWN pid every time,
# never the job's real parent, at top level and inside a subshell alike,
# as admin and as root. A COMPOUND command substitution ($(cmd1; cmd2 ...), which this
# file never uses anywhere) fails the same way and for the same reason:
# command substitution always forks its own subshell to run what is
# inside it, plain or compound, so $PPID there names that temporary
# subshell, not the shell that asked. jobs -p is used instead because it
# alone needs nothing to fork to ask the question at all; neither form of
# $PPID read back through a substitution should be relied on here.
pid_still_the_job() {
	ptj_jobs="$(jobs -p)"
	printf '%s\n' "$ptj_jobs" | grep -qx "$1" || return 1
	{ [ -z "$2" ] || [ "$(program_of "$1")" = "$2" ]; } || return 1
	[ -z "$3" ] || [ "$(started_at "$1")" = "$3" ]
}

# Waits up to TIMEOUT_S seconds for the background job PID to finish on
# its own; once that long has passed and it has not, ends it and
# everything it spawned (end_process_tree) directly, as root, rather than
# trusting a developer-uid child, which a session may hold stopped, to
# end on a signal sent to itself. PID's own start time is read now, right
# after it was backgrounded, since it must still be this one job, not yet
# reaped and replaced by anything else, at the moment this is called.
# Once the timeout passes, confirms PID is still genuinely that job
# (pid_still_the_job), checked against PROGRAM where one is given and
# against that same start time always; where it is not, the job is
# treated as already gone rather than risking an end sent to whatever the
# kernel has since made of that same number, which has nothing to do with
# anything this started. Gives PID's own exit status if it finished on
# its own, 137, as a SIGKILL's own exit status is, once this had to end
# it, or 125 where the pid could no longer be confirmed as the same job,
# so was left alone instead.
await_or_end() {
	aoe_pid="$1"
	aoe_timeout_s="$2"
	aoe_program="${3:-}"
	aoe_started="$(started_at "$aoe_pid")"
	aoe_n=0
	while kill -0 "$aoe_pid" 2> /dev/null; do
		aoe_n=$((aoe_n + 1))
		[ "$aoe_n" -lt "$aoe_timeout_s" ] || break
		sleep 1
	done
	if kill -0 "$aoe_pid" 2> /dev/null; then
		if pid_still_the_job "$aoe_pid" "$aoe_program" "$aoe_started"; then
			end_process_tree "$aoe_pid"
			wait "$aoe_pid" 2> /dev/null
			return 137
		fi
		return 125
	fi
	wait "$aoe_pid"
}

# Record Full Disk Access for the working slot's guardd, in the test VMs only. An
# ad hoc signature's requirement is its code directory hash, so the grant covers
# the builds it names and no other. An earlier version's entries, by the paths of
# its bare programs, are not touched, so a rollback to it needs none again.
grant_fda() {
	[ "$slot_granted" != yes ] && [ -x "$(slot_program "$slot")" ] || return 0
	grant_fda_from "$(slot_program "$slot")"
}
# The same before anything is stopped, where no slot has a bundle, so that
# nothing runs now by either entry. Over an install that has one, the running
# guardd may be the very file whose entry would change for it before it is
# stopped, so there it stays in step 4. The requirement is read from the staged
# bundle, the bytes that are renamed there.
grant_fda_early() {
	[ "$grant" = yes ] || return 0
	[ ! -e "$(slot_bundle a)" ] && [ ! -e "$(slot_bundle b)" ] || return 0
	grant_fda_from "$(slot_bundle "$slot").new/$daemon_exe" || die "could not record Full Disk Access for $(slot_program "$slot")"
	slot_granted=yes
}
# The designated requirement of the program at $1, or nothing.
requirement_of() { codesign -d -r - "$1" 2>&1 | sed -n 's/^#* *designated => //p'; }
# Record Full Disk Access for the working slot's program, by the requirement of
# the file at $1: an entry by its path, and one by the bundle's identifier. Both
# slots share the identifier and so that entry, whose requirement therefore names
# the other slot's program too, or granting one slot would take the other's away.
# Which of the two entries macOS reads for a launch daemon is not known.
grant_fda_from() {
	gf_req="$(requirement_of "$1")"
	[ -n "$gf_req" ] || { echo "   no designated requirement for $1" >&2; return 1; }
	gf_both="$gf_req"
	gf_other="$(slot_program "$(other_slot "$slot")")"
	if [ -x "$gf_other" ]; then
		gf_more="$(requirement_of "$gf_other")"
		[ -z "$gf_more" ] || [ "$gf_more" = "$gf_req" ] || gf_both="($gf_req) or ($gf_more)"
	fi
	grant_fda_for "$(slot_program "$slot")" 1 "$gf_req" && grant_fda_for "$daemon_id" 0 "$gf_both" || return 1
	killall tccd 2> /dev/null || true
}
# Record Full Disk Access for CLIENT, of TYPE (1 a path, 0 an identifier), held to
# REQUIREMENT.
grant_fda_for() {
	tmp="$(mktemp /private/tmp/guardd-req.XXXXXX)" || return 1
	csreq -r="$3" -b "$tmp" || { rm -f "$tmp"; return 1; }
	hex="$(xxd -p "$tmp" | tr -d '\n')"
	rm -f "$tmp"
	sqlite3 "$tcc" "insert or replace into access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, flags) values ('kTCCServiceSystemPolicyAllFiles', '$1', $2, 2, 4, 1, X'$hex', 0);" || return 1
	echo "   recorded in the TCC database (test VM stand-in) for $1, bound to: $3"
}

# Start the daemon, guard-broker where it is installed, the
# analyser if it is on, and every login session's notifier and menu bar
# app. An earlier version may have left the analyser's plist while it is
# off, so its configuration is what says it is on; a version put back
# without guard-analyse has nothing for its job to run.
start_all() {
	[ "$keep_guardd" = yes ] || launchctl bootstrap system "$daemon_plist"
	[ ! -f "$broker_plist" ] || launchctl bootstrap system "$broker_plist" || echo "   could not start guard-broker"
	if [ -f "$analyse_plist" ] && [ -f "$analyse_config" ] && [ -x "$bin/guard-analyse" ]; then
		launchctl bootstrap system "$analyse_plist" && echo "   started the analyser" || echo "   could not start the analyser; guard-setup status says what is loaded"
	fi
	for uid in $(gui_uids); do
		launchctl bootstrap "gui/$uid" "$agent_plist" && echo "   started the notifier for uid $uid" || echo "   could not start the notifier for uid $uid; it starts at the next login"
		if [ -f "$app_plist" ]; then
			launchctl bootstrap "gui/$uid" "$app_plist" && echo "   started the menu bar app for uid $uid" || echo "   could not start the menu bar app for uid $uid; it starts at the next login"
		fi
	done
}

# Wait up to 30 s for guardd to answer, asking the control socket alone, the
# way that needs no other service and no second request, every fifth of a
# second; false if it does not. A refused ask costs nothing, so the instant
# it answers is read to within a fifth of a second, and the 30 s is the
# clock's, whatever each ask takes. With an argument, the asks are counted
# and timed, after an upgrade, in the lines `timing:` says.
answering() {
	an_start="$(now)"
	an_end=$(($(date +%s) + 30))
	an_tries=0
	until GUARD_CHANNEL=socket "$bin/guard" status --json > /dev/null 2>&1; do
		an_tries=$((an_tries + 1))
		[ "$(date +%s)" -lt "$an_end" ] || return 1
		sleep 0.2
	done
	[ "$#" -eq 0 ] || [ "$upgrading" != yes ] || echo "   timing: the control socket answered the $((an_tries + 1))th ask, $(elapsed "$an_start" "$(now)") s after the first, at +$(elapsed "$stop_started" "$(now)") s"
	return 0
}

# The control socket asked for in the background from the moment guardd's job
# is bootstrapped, which the steps after it run beside, so that the instant it
# first answers is taken when it happens and not when step 11 gets to look. It
# asks as answering does, the socket alone with a short status, every fifth of
# a second for 30 s by the clock, and writes one line, "ASKS INSTANT" or
# "ASKS none", to $poll_file once, whole, when it has an answer or the clock has
# run out. It is one more `guard status --json` from root outside every
# session: that reads guardd's status and makes no other call, and charges
# nothing. A TERM ends it at once, the ask or the wait it is in too, and it
# never runs the installer's own exit.
start_poller() {
	poll_file="$(mktemp "${staging:-/private/tmp}/answered.XXXXXX")" || {
		poll_file=""
		return 0
	}
	rm -f "$poll_file"
	poll_by=$(($(date +%s) + 35))
	(
		trap - EXIT
		set +e
		pl_c=""
		trap 'kill "$pl_c" 2> /dev/null; exit 0' TERM
		pl_end=$(($(date +%s) + 30))
		pl_n=0
		while :; do
			pl_n=$((pl_n + 1))
			GUARD_CHANNEL=socket "$bin/guard" status --json > /dev/null 2>&1 &
			pl_c=$!
			if wait "$pl_c"; then
				printf '%s %s\n' "$pl_n" "$(now)" > "$poll_file.part" && mv -f "$poll_file.part" "$poll_file"
				exit 0
			fi
			if [ "$(date +%s)" -ge "$pl_end" ]; then
				printf '%s none\n' "$pl_n" > "$poll_file.part" && mv -f "$poll_file.part" "$poll_file"
				exit 0
			fi
			sleep 0.2 &
			pl_c=$!
			wait "$pl_c"
		done
	) > /dev/null 2>&1 &
	poll_pid=$!
}
# End the poller if it is running, and take away what it wrote.
stop_poller() {
	if [ -n "$poll_pid" ]; then
		kill "$poll_pid" 2> /dev/null || true
		wait "$poll_pid" 2> /dev/null || true
		poll_pid=""
	fi
	[ -z "$poll_file" ] || rm -f "$poll_file" "$poll_file.part"
	poll_file=""
}
# Whether the poller got an answer, waiting for it where it has not finished,
# by its own 30 s clock and a few seconds beyond; sets poll_tries and poll_at.
poller_answered() {
	# With no poller, for want of a file to give it, ask here as before.
	if [ -z "$poll_file" ]; then
		answering || return 1
		poll_tries=1
		poll_at="$(now)"
		return 0
	fi
	while [ ! -s "$poll_file" ]; do
		[ "$(date +%s)" -lt "$poll_by" ] || break
		sleep 0.1
	done
	if [ -s "$poll_file" ]; then
		read -r poll_tries poll_at < "$poll_file" || true
	fi
	stop_poller
	case "${poll_at:-none}" in
	none | *[!0-9.]*) return 1 ;;
	esac
	return 0
}

# After an upgrade, what settles where its gap went: when guardd made its
# control socket, how often its job has run and how it last exited, and its
# own line for its start.
window_facts() {
	[ "$upgrading" = yes ] || return 0
	wf_made="$(/usr/bin/perl -MTime::HiRes=stat -e '@s = stat shift; print $s[10]' "$socket" 2> /dev/null)"
	[ -z "$wf_made" ] || echo "   timing: guardd made its control socket at +$(elapsed "$stop_started" "$wf_made") s"
	launchctl print "system/$daemon_label" 2> /dev/null | grep -E '^[[:space:]]*(runs|last exit code|pid) =' | sed 's/^[[:space:]]*/   timing: the job, /'
	grep -F 'guardd: run ' "$logs/guardd.err" 2> /dev/null | tail -n 1 | cut -c 1-200 | sed 's/^/   timing: its start line: /'
}

# Whether the guardd that just answered also refuses the self-test's
# probe: guard self-test (crates/guard/src/selftest.rs), run as the
# developer agent_developer resolves with no argument (the installed
# configuration's account, or else whoever ran sudo, as the SSH agent
# and the uninstall receipt fall back too), so that an install counts as
# succeeding only once enforcement is shown, not merely that the control
# socket answers. guard
# self-test exits 0 only once every open it tried was denied.
#
# Run with sudo's -H, so HOME is the developer's own, not whoever is
# running this install: without it, sudo -u keeps the caller's HOME, so
# the probe's sentinels would be placed under the wrong account's home
# entirely (often unreadable to the developer, 0700), and a healthy
# install would be judged not enforcing and rolled back.
#
# Sets stp_verdict to enforcing, not_enforced or unknown. unknown covers
# every case a caller must never treat as a confirmed failure: no
# developer account is known at all, so the probe could not be run as
# one; it ran but tried no open at all (selftest.rs's "No file open was
# tried"), which a session that occupied every sentinel ahead of the probe
# can force; an open it tried failed for some reason guardd itself never
# reported blocking (selftest.rs's "could not be confirmed denied",
# counted apart from a real failure for exactly this reason); or the
# whole run was ended by await_or_end below before it could say either.
# not_enforced covers only what is positively shown: the probe found at
# least one open it tried actually succeed, or every open was refused but
# self-protection itself is reported off, which the probe alone would
# miss.
#
# The run is ended, once self_test_timeout_s has passed, from THIS
# process, as root, directly (await_or_end), never by a signal left for
# the developer-uid child to act on itself. Guard's self-protection rule
# (tamper::decide, the Act::Signal arm) judges a signal by the TARGET
# process's own executable: from the moment sudo drops to the developer's
# uid until the moment it execs into guard self-test, the running process
# is sudo, then guard, neither a Guard program yet, so the rule's own
# exception for a session's signal to one does not even apply either way.
# A session can SIGSTOP it in that window, and a signal set to fire
# INSIDE that same process, as an earlier build's self-administered
# alarm() did, cannot help: a SIGALRM delivered to an already-stopped
# process only waits, it does not fire. SIGKILL has no such gap, which is
# why await_or_end sends that, from here, to the whole tree the
# background job below started, rather than trusting that tree to end
# itself on a signal of its own.
self_test_timeout_s=120
self_test_passes() {
	stp_verdict=unknown
	stp_text=""
	# ${agent_who:-}, not a bare "", so a --developer USER given this run
	# reaches the self-test too, not only the SSH agent, even where the
	# agent itself ends up off; empty where this runs outside cmd_install's
	# own scope, as the isolated tests of this function do.
	stp_dev="$(agent_developer "${agent_who:-}")" || stp_dev=""
	if [ -z "$stp_dev" ]; then
		echo "   NOTE: no developer account is known, so the self-test could not run as one; install again with --developer USER, or run guard self-test by hand, to be sure"
		return 1
	fi
	# Written to a file rather than read straight from a pipe with $(): a
	# probe stopped, or the self-test ended by await_or_end below, can
	# still leave an orphaned grandchild of its own holding a pipe's write
	# end open, which a pipe's reader waits on past end of file; a file has
	# no such second writer to wait for.
	stp_tmp="$(mktemp /private/tmp/guard-selftest.XXXXXX)" || { echo "   NOTE: could not make a file to read the self-test's own output from"; return 1; }
	stp_args=""
	[ -z "${stp_slot:-}" ] || stp_args="--daemon $stp_slot"
	# shellcheck disable=SC2086
	sudo -H -u "#$stp_dev" "$bin/guard" self-test --json $stp_args > "$stp_tmp" 2> /dev/null &
	stp_pid=$!
	stp_status=0
	await_or_end "$stp_pid" "$self_test_timeout_s" "$sudo_bin" || stp_status=$?
	stp_out="$(cat "$stp_tmp" 2> /dev/null)"
	rm -f "$stp_tmp"
	# Its summary line if it ran that far; else whichever of not_enforced
	# or inconclusive it last reported, if it got that far. Neither is
	# there at all when the probe itself was killed, stopped, or the
	# whole run ran past self_test_timeout_s before it could say either:
	# read the same way, since there is then no positive evidence either
	# way, never a confirmed failure.
	stp_line="$(printf '%s\n' "$stp_out" | grep '"event":"summary"' | tail -n 1)"
	stp_known=yes
	if [ -z "$stp_line" ]; then
		stp_line="$(printf '%s\n' "$stp_out" | grep '"event":"not_enforced"' | tail -n 1)"
	fi
	if [ -z "$stp_line" ]; then
		stp_line="$(printf '%s\n' "$stp_out" | grep '"event":"inconclusive"' | tail -n 1)"
		stp_known=no
	fi
	stp_text="$(json_str text "$stp_line")"
	printf '   self-test, as uid %s: %s\n' "$stp_dev" "$(clean "${stp_text:-did not run}")"
	if [ "$stp_status" -eq 0 ]; then
		# The credential boundary is a separate mechanism from
		# self-protection (R-008): a build whose self-protection has
		# failed entirely could still refuse every one of the self-test's
		# opens, so that alone is checked here too, from guard status's
		# own plain words, never a build this old enough to say nothing
		# of it at all.
		# shellcheck disable=SC2086
		if "$bin/guard" status $stp_args 2> /dev/null | grep -q "^Self-protection: on\."; then
			stp_verdict=enforcing
			return 0
		fi
		echo "   NOTE: self-protection is off, so this does not count as enforcing even though every probed open was refused"
		stp_verdict=not_enforced
		return 1
	fi
	if [ "$stp_known" = no ] || [ -z "$stp_text" ]; then
		stp_verdict=unknown
		return 1
	fi
	# A summary line carries the Verdict Rust actually computed: read
	# directly, and trusted outright, wherever it parses to one of the
	# three known values, never guessed again from stp_text's own
	# wording once it has: the two can disagree for the very same captured
	# output, and that disagreement must never reach a rollback where this
	# field has already given the real answer. $stp_status is
	# already known non-zero here (the stp_status -eq 0 branch above
	# returns before this point), and is itself a sign that something
	# unusual happened between the job starting and this reading its
	# result, whatever the captured verdict says: an enforcing verdict
	# paired with it is read as unknown, never as a confirmed pass, so
	# that a session which stops this run's own wrapper after the real
	# work underneath it has already finished and written a genuinely
	# enforcing summary cannot force a false pass this way, nor a
	# false rollback of a healthy build. A captured not_enforced, by
	# contrast, is real, confirmed evidence of failure whatever
	# $stp_status says, so it still reads as one; this is read from the
	# event's own tag too, not only the field, since the early
	# not_enforced event never carries the field at all, by design, its
	# own tag already being the confirmed failure.
	#
	# Only where there is no verdict field at all, meaning this is a
	# summary from a build older than the field, does stp_text's own
	# wording still decide, and even then a bad exit status (already
	# known non-zero here) undermines a wording that merely looks like a
	# pass exactly as it undermines a captured enforcing verdict above:
	# "All N file opens denied." on its own is read as unknown, never a
	# confirmed pass, and only the one wording that is itself positive
	# evidence of an open actually succeeding, "N of M file opens not
	# enforced.", is read as a confirmed failure regardless. A verdict
	# field that IS there but reads as none of the three known values,
	# never seen from a real build, is read as unknown outright, with no
	# fallback to stp_text at all: a value this malformed is itself
	# reason enough not to trust anything else this run says.
	stp_field="$(json_val verdict "$stp_line")"
	case "$stp_field" in
	enforcing) stp_verdict=unknown ;;
	not_enforced | unknown) stp_verdict="$stp_field" ;;
	"")
		case "$stp_line" in
		*'"event":"not_enforced"'*) stp_verdict=not_enforced ;;
		*)
			case "$stp_text" in
			*' file opens not enforced.'*) stp_verdict=not_enforced ;;
			*) stp_verdict=unknown ;;
			esac
			;;
		esac
		;;
	*) stp_verdict=unknown ;;
	esac
	return 1
}

# The jobs of guardd that are not the working slot's, found by their property
# lists: the one job of a Guard installed before slots, and the other slot's,
# left by a handover that did not finish. Stopped as the working slot's is,
# and waited for.
stop_stray_jobs() {
	ss_labels=""
	[ ! -f "$(legacy_plist)" ] || ss_labels="$legacy_label"
	for ss_slot in a b; do
		[ "$ss_slot" = "$slot" ] || [ ! -f "$(slot_plist "$ss_slot")" ] || ss_labels="$ss_labels $(slot_label "$ss_slot")"
	done
	for ss_label in $ss_labels; do
		launchctl bootout "system/$ss_label" 2> /dev/null && echo "stopped $ss_label" || true
		stamp "$ss_label asked to stop"
		retry_bootout job_loaded "$ss_label" "$ss_label"
		stamp "$ss_label gone from launchd"
	done
}
# Ask launchd again, once a second and for up to 15 s, to stop the job LABEL
# while CHECK says launchd still holds it, looking every fifth of a second so
# that the wait ends as soon as the job is gone and not at the next whole
# second; SAYS names it in the line said at each retry.
retry_bootout() {
	rb_check=$1
	rb_label=$2
	rb_says=$3
	rb_n=0
	while "$rb_check" "$rb_label" && [ "$rb_n" -lt 75 ]; do
		sleep 0.2
		rb_n=$((rb_n + 1))
		if [ $((rb_n % 5)) -eq 0 ]; then
			launchctl bootout "system/$rb_label" 2> /dev/null && echo "stopped $rb_says, at the try after $((rb_n / 5)) s" || true
		fi
	done
}

# Stop the notifier and the menu bar app in every session, guard-broker and
# the daemon, and wait for them. When the app asked for an uninstall, it is
# spared.
stop_all() {
	for uid in $(job_uids); do
		launchctl bootout "gui/$uid/$agent_label" 2> /dev/null && echo "stopped the notifier for uid $uid" || true
		if [ "$spare_app" = no ]; then
			launchctl bootout "gui/$uid/$app_label" 2> /dev/null && echo "stopped the menu bar app for uid $uid" || true
		fi
	done
	stamp "the notifier and the menu bar app stopped by their jobs"
	# The app may have been opened by hand, outside its job.
	if [ "$spare_app" = no ] && app_running; then
		pkill -f "^$app_exe" 2> /dev/null || true
		sleep 1
		app_running && pkill -KILL -f "^$app_exe" 2> /dev/null || true
		if app_running; then
			echo "could not stop the menu bar app"
		else
			echo "stopped the menu bar app"
		fi
	fi
	# guard-broker, if it is installed, before guardd, whose answers it asks for.
	launchctl bootout "system/$broker_label" 2> /dev/null && echo "stopped guard-broker" || true
	if [ "$keep_guardd" = no ]; then
		launchctl bootout "system/$daemon_label" 2> /dev/null && echo "stopped guardd" || true
	fi
	# The analyser, if it is on: never critical to a session, so its
	# own failure to stop blocks nothing below, but it shares guardd's own
	# race (just below) since its plist is KeepAlive too.
	launchctl bootout "system/$analyse_label" 2> /dev/null && echo "stopped the analyser" || true
	# Just after a boot, launchd may still be starting the job and refuse the
	# bootout; a job still loaded is started again as soon as it is killed, so
	# killing it would leave guardd running. So, while the job is still
	# loaded, ask again, once a second, for up to 15 s, before anything is
	# killed. Seen once on macOS 27 in the uninstall-after-reboot race, and
	# once for the analyser alone right after a fresh install, both races the
	# same shape: the first bootout above answered before launchd had really
	# registered the job, so it did nothing.
	[ "$keep_guardd" = yes ] || retry_bootout daemon_loaded "$daemon_label" guardd
	retry_bootout analyse_loaded "$analyse_label" "the analyser"
	retry_bootout broker_loaded "$broker_label" guard-broker
	stamp "guardd's own job, the broker's and the analyser's stopped"
	[ "$keep_guardd" = yes ] || stop_stray_jobs
	end_ours
	stamp "every process of Guard's has ended"
}

# guardd deletes its client and flushes its log on SIGTERM, which takes a
# moment on a busy run.
end_ours() {
	n=0
	while ours_running && [ "$n" -lt 150 ]; do
		sleep 0.2
		n=$((n + 1))
	done
	if ours_running; then
		pkill -KILL -U 0 -f "$(ours_pattern)" 2> /dev/null || true
		echo "killed Guard processes still running after 30 s"
	fi
}

# Seconds since this Mac started, or nothing if that cannot be read.
up_s() {
	us_boot="$(sysctl -n kern.boottime 2> /dev/null | sed -n 's/^{ sec = \([0-9]*\),.*/\1/p')"
	[ -z "$us_boot" ] || echo "$(($(date +%s) - us_boot))"
}
# True once launchctl print system says its auxiliary bootstrapper, which
# loads the daemons found at boot, is complete. That output is not an
# interface, so without the word this is false.
boot_loaded() { launchctl print system 2> /dev/null | grep -q '^[[:space:]]*auxiliary bootstrapper = .*(complete)$'; }

# Just after a boot, launchd can load guardd and the analyser from property
# lists it read before uninstall removed them, too late for stop_all. Once
# they are removed, any that come are stopped. Within five minutes of a
# boot this keeps looking for 10 s and then until launchd says its
# boot-time loading is complete; never longer than 60 s.
stop_late() {
	sl_up="$(up_s)"
	sl_n=0
	while :; do
		sl_seen=no
		if daemon_loaded; then
			sl_seen=yes
			launchctl bootout "system/$daemon_label" 2> /dev/null && echo "stopped guardd, loaded during the uninstall" || true
		fi
		if analyse_loaded; then
			sl_seen=yes
			launchctl bootout "system/$analyse_label" 2> /dev/null && echo "stopped the analyser, loaded during the uninstall" || true
		fi
		if broker_loaded; then
			sl_seen=yes
			launchctl bootout "system/$broker_label" 2> /dev/null && echo "stopped guard-broker, loaded during the uninstall" || true
		fi
		for sl_label in "$legacy_label" "$(slot_label a)" "$(slot_label b)"; do
			[ "$sl_label" != "$daemon_label" ] || continue
			if job_loaded "$sl_label"; then
				sl_seen=yes
				launchctl bootout "system/$sl_label" 2> /dev/null && echo "stopped $sl_label, loaded during the uninstall" || true
			fi
		done
		if [ "$sl_seen" = no ]; then
			[ -z "$sl_up" ] || [ "$sl_up" -lt 300 ] || break
			[ "$sl_n" -lt 10 ] || ! boot_loaded || break
		fi
		[ "$sl_n" -lt 60 ] || break
		sleep 1
		sl_n=$((sl_n + 1))
	done
	end_ours
}

# A seam only: a real install does nothing extra here. Called once
# everything is checked and before any program or the configuration is
# even staged as a .new file, it lets a test change the staged copy at
# the moment self-protection could lapse, which stage_put's own recheck
# against checked_sums, held in memory since the check, must still
# catch, before any of them is renamed into place.
about_to_place() { :; }

# Stage FILE as TARGET.new, root's and executable, checked against what
# the checked sums give NAME if given, without touching TARGET itself:
# TARGET stays exactly as it is until commit_put renames TARGET.new over
# it, so a failure here, on any later file, or on a signal, leaves every
# TARGET untouched (cleanup removes a staged TARGET.new that was never
# committed).
stage_put() {
	rm -f "$2.new"
	if ! cp "$1" "$2.new"; then
		rm -f "$2.new"
		return 1
	fi
	chown root:wheel "$2.new"
	chmod 755 "$2.new"
	if [ "$#" -gt 2 ] && ! matches_sum "$2.new" "$3"; then
		rm -f "$2.new"
		die "$3 changed after the payload was checked, so it is not installed"
	fi
}
# Rename TARGET.new, already staged by stage_put, over TARGET: the point
# of no return for that one file.
commit_put() { mv -f "$1.new" "$1"; }
# Install FILE as TARGET, root's and executable, in one step: stage_put
# then commit_put at once, for a caller outside the staged batch (for
# example roll_back, itself already a recovery action).
put() { stage_put "$@" && commit_put "$2"; }
# Put the copy kept at FROM back at TO, by a rename, so that a copy that fails,
# as on a full disk, leaves TO as it was. A TO that is the copy kept needs none.
give_back() {
	cmp -s "$1" "$2" && return 0
	cp -p "$1" "$2.new" && mv -f "$2.new" "$2" && return 0
	rm -f "$2.new"
	return 1
}

# True if FILE is a plain file whose SHA-256 is the one the checked sums
# give NAME.
matches_sum() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	ms_want="$(printf '%s\n' "$checked_sums" | MS_NAME="$2" awk 'substr($0, 67) == ENVIRON["MS_NAME"] { print substr($0, 1, 64); exit }')"
	[ -n "$ms_want" ] && [ "$(shasum -a 256 < "$1" | cut -c 1-64)" = "$ms_want" ]
}

# The manifest's line for FILE: the sum the checked sums give NAME, which
# stage_put and app_matches_sums showed FILE holds, so that the files are not
# read again inside the gap; the sum of FILE itself where none is given.
listed_sum() {
	ls_want="$(printf '%s\n' "$checked_sums" | MS_NAME="$2" awk 'substr($0, 67) == ENVIRON["MS_NAME"] { print substr($0, 1, 64); exit }')"
	if [ -n "$ls_want" ]; then
		printf '%s  %s\n' "$ls_want" "$1"
	else
		shasum -a 256 "$1"
	fi
}

# The lines the checked sums give the files under FOLDER, each named from there.
sums_under() {
	printf '%s\n' "$checked_sums" | SU_IN="$1/" awk 'index(substr($0, 67), ENVIRON["SU_IN"]) == 1 { print substr($0, 1, 66) substr($0, 67 + length(ENVIRON["SU_IN"])) }'
}
# True if the bundle at DIR holds exactly the files the checked sums list under
# NAME, each with its sum, and nothing but files and folders.
bundle_matches_sums() {
	[ -d "$1" ] && [ ! -L "$1" ] || return 1
	[ -z "$(find "$1" ! -type f ! -type d | head -n 1)" ] || return 1
	bm_listed="$(sums_under "$2" | cut -c 67- | LC_ALL=C sort)"
	bm_found="$(cd "$1" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)"
	[ -n "$bm_listed" ] && [ "$bm_found" = "$bm_listed" ] || return 1
	sums_under "$2" | (cd "$1" && shasum -a 256 -c --strict -q -) > /dev/null 2>&1
}
app_matches_sums() { bundle_matches_sums "$1" Guard.app; }

# Stage the payload's guardd.app as BUNDLE.new, root's and written by no one
# else, every file of it held against the checked sums, without touching BUNDLE.
stage_bundle() {
	rm -rf "$1.new"
	cp -R "$src/$daemon_app" "$1.new"
	chown -R root:wheel "$1.new"
	chmod -R u=rwX,go=rX "$1.new"
	if ! bundle_matches_sums "$1.new" "$daemon_app"; then
		rm -rf "$1.new"
		die "$daemon_app changed after the payload was checked, so it is not installed"
	fi
}
# Put BUNDLE.new at BUNDLE in one step, so that a stop at any point leaves a
# whole bundle there: a rename where there is none, else the two exchange names
# (renameatx_np, 488, from and to the names as given, -2, with RENAME_SWAP, 2),
# which leaves the one replaced at BUNDLE.new for the caller to remove.
commit_bundle() {
	if [ -e "$1" ] || [ -L "$1" ]; then
		/usr/bin/perl -e 'exit(syscall(488, -2, $ARGV[0], -2, $ARGV[1], 2) == 0 ? 0 : 1)' "$1.new" "$1"
	else
		mv -h "$1.new" "$1"
	fi
}
# BUNDLE as the copy kept at FROM has it. One that is the same already is left
# alone: a daemon may be running from it, and one run from a file since replaced
# has no path the other slot's could know it by.
put_bundle() {
	! diff -rq "$1" "$2" > /dev/null 2>&1 || return 0
	rm -rf "$2.new"
	cp -R -p "$1" "$2.new" && commit_bundle "$2"
	pb_rc=$?
	rm -rf "$2.new"
	return "$pb_rc"
}

# Write TEXT to FILE, root's and mode MODE, in one step, after CHECK passes.
# FILE's folder is one only root can write.
# Stage TEXT as FILE.new, checked and root's at MODE, without touching
# FILE itself: as stage_put, FILE stays exactly as it is until
# commit_write renames FILE.new over it.
stage_write() {
	file="$1"
	mode="$2"
	check="$3"
	rm -f "$file.new"
	printf '%s\n' "$4" > "$file.new"
	if ! "$check" "$file.new"; then
		rm -f "$file.new"
		die "the file written for $file does not parse"
	fi
	chown root:wheel "$file.new"
	chmod "$mode" "$file.new"
}
# Rename FILE.new, already staged by stage_write, over FILE.
commit_write() { mv -f "$1.new" "$1"; }
# Write TEXT to FILE, root's and mode MODE, in one step, after CHECK
# passes: stage_write then commit_write at once, for a caller outside
# the staged batch.
write() {
	stage_write "$@"
	commit_write "$1"
}

# Put APP, a root's copy in a private folder, at /Applications/Guard.app.
# Admin users can write /Applications, so the app is renamed into place,
# never written through a name someone else made, then checked there.
place_app() {
	rm -rf "$app_dir"
	mv -h "$1" "$app_dir"
	[ -d "$app_dir" ] && [ ! -L "$app_dir" ] && [ "$(stat -f %u "$app_dir")" -eq 0 ] \
		&& codesign --verify "$app_dir" 2> /dev/null
}

# JSON array of the lines on standard input.
json_lines() {
	awk 'BEGIN {printf "["} NF {printf "%s\"%s\"", (n++ ? ", " : ""), $0} END {printf "]"}'
}

# JSON array of the lines on standard input, whatever they hold but a control
# character: a backslash and a quotation mark are escaped.
json_strings() {
	sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN {printf "["} length($0) {printf "%s\"%s\"", (n++ ? ", " : ""), $0} END {printf "]"}'
}

# Remove the staging folders left in Guard's folder by installs that did not
# finish, as when one is killed or the power fails, and what drop_previous did
# not finish removing: only folders, named just as mktemp or drop_previous
# names them, never through a link, and a slot's staged bundle. One that cannot be removed is
# said and left. Two installs run at once are not supported: the second
# would remove the first's.
clear_stale_staging() {
	for cs_dir in "$home"/staging.* "$home/previous.done"; do
		case "${cs_dir#"$home"/}" in
		previous.done | staging.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]) ;;
		*) continue ;;
		esac
		[ -d "$cs_dir" ] && [ ! -L "$cs_dir" ] || continue
		if rm -rf "$cs_dir" 2> /dev/null && [ ! -e "$cs_dir" ] && [ ! -L "$cs_dir" ]; then
			echo "   removed $cs_dir, left by an install that did not finish"
		else
			echo "   could not remove $cs_dir, left by an install that did not finish" >&2
		fi
	done
	rm -rf "$(slot_bundle a).new" "$(slot_bundle b).new" 2> /dev/null || true
}

# Copy the payload at FROM into a folder only root can write and check every
# file there against its SHA256SUMS, and SHA256SUMS against EXPECT_SUMS when
# given. The install reads only that copy, so nothing changed in FROM after
# the check is installed. Without EXPECT_SUMS this proves the copy is whole,
# not who made it. Over an installed Guard the copy is made inside Guard's
# own folder, where the running guardd's self-protection (R-008) keeps every
# session, root in one included, from changing it while it is checked;
# /private/tmp has no such guard. That protection ends when the install
# stops guardd, so SHA256SUMS as checked is held in memory, and each program
# is checked against it again as copied, before it is renamed into place,
# and the app once in place, each before it is started. From the stop until
# the new guardd starts, nothing guards the installed files either; the
# install says how long that was. A first install has no Guard running to
# protect anything, and creates nothing of Guard's before every check has
# passed, so it copies into /private/tmp.
stage_payload() {
	[ -d "$from" ] || die "no payload folder at $from"
	if [ -d "$home" ] && root_only "$home"; then
		clear_stale_staging
		staging="$(mktemp -d "$home/staging.XXXXXX")" \
			|| die "could not make a folder in $home to check the payload in (Guard refuses that to every session: an agent's, a script's, or, while the remote switch is on, an SSH login's, tmux, screen or mosh started from one included); nothing changed"
	else
		staging="$(mktemp -d /private/tmp/guard-payload.XXXXXX)" \
			|| die "could not make a folder in /private/tmp to check the payload in; nothing changed"
	fi
	src="$staging/payload"
	mkdir "$src"
	cp -R "$from/" "$src/" || die "could not copy the payload from $from"
	odd="$(find "$src" ! -type f ! -type d | head -n 1)"
	[ -z "$odd" ] || die "the payload holds something that is neither a file nor a folder: ${odd#"$src"/}"
	[ -f "$src/SHA256SUMS" ] || die "the payload in $from has no SHA256SUMS"
	if [ -n "${expect_sums:-}" ]; then
		[ "$(shasum -a 256 "$src/SHA256SUMS" | cut -c 1-64)" = "$expect_sums" ] \
			|| die "the payload's SHA256SUMS is not the one --expect-sums names; nothing changed"
	fi
	check_unpacked "$from"
}

# Check the payload unpacked at $src against its own SHA256SUMS, file by
# file, and its programs and its app, as make-payload.sh lays one out; used
# by stage_payload and stage_release alike, once each has its own copy in
# place. WHAT names where it came from, for a refusal to say.
check_unpacked() {
	what="$1"
	if grep -q -v -E '^[0-9a-f]{64}  [^ ]' "$src/SHA256SUMS"; then
		die "the SHA256SUMS in $what has a line that is not a SHA-256 and a file name"
	fi
	(cd "$src" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort) > "$staging/files"
	sed 's/^[0-9a-f]\{64\}  //' "$src/SHA256SUMS" | LC_ALL=C sort > "$staging/listed"
	cmp -s "$staging/files" "$staging/listed" \
		|| die "the files in $what are not the ones its SHA256SUMS lists; nothing changed"
	(cd "$src" && shasum -a 256 -c --strict -q SHA256SUMS) \
		|| die "a file in $what does not match its SHA256SUMS; nothing changed"
	checked_sums="$(cat "$src/SHA256SUMS")"
	for p in $programs; do
		[ -f "$src/bin/$p" ] && [ -x "$src/bin/$p" ] || die "no $p in $what"
	done
	[ -x "$src/Guard.app/Contents/MacOS/Guard" ] || die "no Guard.app in $what"
	if [ ! -e "$src/$daemon_app" ] && [ -f "$src/bin/guardd" ]; then
		die "$what is from a version whose guardd was not in a bundle, which this installer cannot put in place; nothing changed. To go back to that version run its own bin/guard-setup, which keeps no copy of the version installed now and puts nothing back should it fail: first have the payload of the version installed now to hand, since installing that again is the way back, and stop your agents"
	fi
	[ -f "$src/$daemon_app/$daemon_exe" ] && [ -x "$src/$daemon_app/$daemon_exe" ] || die "no $daemon_app in $what"
	codesign -d --entitlements - "$src/$daemon_app" 2> /dev/null | grep -q "com.apple.developer.endpoint-security.client" \
		|| die "guardd in $what is not signed with the Endpoint Security entitlement"
	[ "$(codesign -dv "$src/$daemon_app" 2>&1 | sed -n 's/^Identifier=//p')" = "$daemon_id" ] \
		|| die "guardd in $what is not signed as $daemon_id, the name its Full Disk Access is kept by; nothing changed"
	for cu_app in "$daemon_app" Guard.app; do
		chown -R root:wheel "$src/$cu_app"
		chmod -R go-w "$src/$cu_app"
		codesign --verify --strict "$src/$cu_app" 2> /dev/null || die "the $cu_app in $what does not verify; nothing changed"
	done
}

# A field FIELD's value in guard update verify's compact JSON TEXT, quotes
# stripped: display only, never read back as code.
json_val() { printf '%s' "$2" | sed -n 's/.*"'"$1"'":"\{0,1\}\([^,"}]*\)"\{0,1\}.*/\1/p'; }

# A string field FIELD's text in compact JSON TEXT, whole up to its closing
# quote, escapes left as they are: display only. json_val stops at a comma.
json_str() { printf '%s' "$2" | sed -nE 's/.*"'"$1"'":"(([^"\\]|\\.)*)".*/\1/p'; }

# guard update verify's accepted JSON for the release last checked, once
# stage_release has accepted one; cmd_install reads release_sequence,
# key_list_sequence and root out of it to write update_state.
release_record=""

# Copy the release at RELEASE (keys.json, manifest.json, archive.tar.gz,
# each with its FILE.sig) into a folder only root can write, and verify it
# with the guard already installed, never the one inside the release
# itself (crates/guard/src/update/): the key list, the manifest, sequence,
# channel, expiry and the archive's hash, before anything is unpacked, then
# the archive, exactly as stage_payload checks a --from payload, and last
# SHA256SUMS against the manifest, once unpacked. Only the stable channel
# exists yet; further channels are not decided yet, so this
# build asks for stable alone. Nothing here stops or changes anything
# installed: cmd_install goes on to use $src exactly as it does for --from.
stage_release() {
	[ -x "$bin/guard" ] && [ ! -L "$bin/guard" ] && [ -f "$bin/guard" ] && owned_by_root "$bin/guard" && no_other_writes "$bin/guard" \
		&& root_only "$bin" \
		|| die "no guard is installed at $bin/guard that only root can change, a plain file in folders only root can write, to verify a release with; install a payload with --from first"
	for f in keys.json keys.json.sig manifest.json manifest.json.sig archive.tar.gz; do
		[ -f "$release/$f" ] || die "the release at $release has no $f"
	done
	[ -d "$home" ] && root_only "$home" || die "$home is not root's alone, so a release cannot be checked there safely; nothing changed"
	clear_stale_staging
	staging="$(mktemp -d "$home/staging.XXXXXX")" \
		|| die "could not make a folder in $home to check the release in (Guard refuses that to every session: an agent's, a script's, or, while the remote switch is on, an SSH login's, tmux, screen or mosh started from one included); nothing changed"
	rel="$staging/signed"
	mkdir "$rel"
	for f in keys.json keys.json.sig manifest.json manifest.json.sig archive.tar.gz; do
		cp "$release/$f" "$rel/$f" || die "could not copy the release from $release"
	done
	read_update_state || die "$update_state exists but is not a plain file whose release_sequence and key_list_sequence can be read; refusing rather than risk a downgrade"
	sr_err="$staging/verify.err"
	if ! "$bin/guard" update verify --keys "$rel/keys.json" --manifest "$rel/manifest.json" --archive "$rel/archive.tar.gz" \
		--channel stable --installed-release "$sr_release" --installed-keys "$sr_keys" --clock-mark "$update_clock" --json \
		> /dev/null 2> "$sr_err"; then
		die "the release at $release is refused: $(tail -n 1 "$sr_err" 2> /dev/null | sed 's/^guard: //')"
	fi
	if tar -t -z -f "$rel/archive.tar.gz" 2> /dev/null | grep -q -E '^/|(^|/)\.\.(/|$)'; then
		die "the release's archive names a path outside itself; nothing changed"
	fi
	# Each member's type as the archive lists it, before anything is
	# unpacked: a link or a device is refused here, not found after.
	if tar -t -v -z -f "$rel/archive.tar.gz" 2> /dev/null | cut -c 1 | grep -q -v '^[-d]$'; then
		die "the release's archive holds something that is neither a file nor a folder; nothing changed"
	fi
	src="$staging/payload"
	mkdir "$src"
	tar -x -z -f "$rel/archive.tar.gz" -C "$src" || die "could not unpack the archive in $release"
	odd="$(find "$src" ! -type f ! -type d | head -n 1)"
	[ -z "$odd" ] || die "the release's archive holds something that is neither a file nor a folder: ${odd#"$src"/}"
	[ -f "$src/SHA256SUMS" ] || die "the release's archive has no SHA256SUMS"
	check_unpacked "the release's archive"
	sr_err2="$staging/verify2.err"
	if ! release_record="$("$bin/guard" update verify --keys "$rel/keys.json" --manifest "$rel/manifest.json" --archive "$rel/archive.tar.gz" \
		--sums "$src/SHA256SUMS" --channel stable --installed-release "$sr_release" --installed-keys "$sr_keys" \
		--clock-mark "$update_clock" --json 2> "$sr_err2")"; then
		die "the release's SHA256SUMS does not match its manifest: $(tail -n 1 "$sr_err2" 2> /dev/null | sed 's/^guard: //')"
	fi
}

# Who makes the links in LINK_DIR: root, in a folder only root can write; the
# folder's owner, in a folder that is one user's own, such as Homebrew's
# /usr/local/bin on an Intel Mac; no one, in a folder several users can write.
link_maker() {
	if root_only "$link_dir"; then
		echo 0
		return
	fi
	if [ -d "$link_dir" ] && [ ! -L "$link_dir" ] && root_only "$(dirname "$link_dir")"; then
		set -- $(stat -f '%u %Lp' "$link_dir")
		if [ $((0$2 & 022)) -eq 0 ]; then
			echo "$1"
			return
		fi
	fi
	echo none
}

# Keep the installed version aside, whole or not at all. One kept by an
# upgrade whose rollback did not finish is the one to put back, so it stays.
keep_previous() {
	# $previous/unknown-exit marks one kept by an upgrade whose own verdict
	# was unknown rather than a confirmed failure: that upgrade was placed
	# and left running, so $previous is already one version stale, not the
	# version actually running now. It is not remade from what is running
	# now all the same: that version is itself unconfirmed either way, so
	# trusting it as the backup would let THIS run discard the one
	# confirmed-good version it could still fall back to on nothing more
	# than reaching a definite verdict for a version that may yet turn out
	# broken. A retry of the same build that this run then fails outright
	# must still roll back to the version before it, not to itself
	# (old to v1 unknown, then v1 to v1 made to
	# fail, must restore old, not v1). $previous, confirmed good or marked
	# unknown, is remade only once it does not exist at all: once a run's
	# own self-test reports Enforcing, the code that calls this removes it
	# outright instead, since nothing then needs a backup, and the next
	# upgrade after that starts the same way, with nothing to keep. An
	# earlier upgrade that genuinely did not finish (no mark, placed
	# stayed no) holds the right version exactly the same way.
	#
	# The one exception is a copy of what is still installed (still_installed),
	# which is made afresh.
	if [ -d "$previous" ] && ! still_installed; then
		was="$(head -n 1 "$previous/$(basename "$manifest")" 2> /dev/null || echo "an unknown version")"
		if [ -f "$previous/unknown-exit" ]; then
			echo "   an earlier upgrade's own enforcement could not be confirmed; $was, kept aside then, stays the version to put back unless this run's own enforcement is confirmed"
		else
			echo "   an earlier upgrade left $was kept aside; it stays the version to put back"
		fi
		return
	fi
	was="$(head -n 1 "$manifest" 2> /dev/null || echo "an unknown version")"
	rm -rf "$previous.new"
	mkdir -p "$previous.new/bin"
	cp -p "$bin"/* "$previous.new/bin/"
	for_kept keep_file
	[ ! -d "$(slot_bundle "$slot")" ] || cp -R -p "$(slot_bundle "$slot")" "$previous.new/slot-$daemon_app"
	[ ! -f "$(slot_bare "$slot")" ] || cp -p "$(slot_bare "$slot")" "$previous.new/slot-guardd"
	[ ! -f "$(slot_dir "$slot")/cdhash" ] || cp -p "$(slot_dir "$slot")/cdhash" "$previous.new/slot-cdhash"
	[ ! -d "$app_dir" ] || cp -R -p "$app_dir" "$previous.new/Guard.app"
	! codex_req_is_guards || cp -p "$codex_req" "$previous.new/codex-requirements.toml"
	# By renames alone, so that a stop at any point leaves $previous whole or
	# absent, never in part. The old copy ends as $previous.new, which the next
	# upgrade clears above.
	[ ! -e "$previous" ] || mv "$previous" "$previous.new/before"
	mv "$previous.new" "$previous"
	[ ! -e "$previous/before" ] || mv "$previous/before" "$previous.new"
	previous_fresh=yes
	echo "   upgrading from $was; it is kept aside until the new guardd answers"
}

# Remove the version kept aside. One rename takes it from the name a rollback
# reads, so that a stop during the removal never leaves part of a copy there;
# clear_stale_staging clears what is left. A link under the other name goes
# first, since mv -h does not follow one but cannot put a folder in its place;
# in a folder left there the copy goes inside, and both are removed. Where the
# rename fails the copy stays whole, under its own name.
drop_previous() {
	[ -e "$previous" ] || return 0
	[ ! -L "$previous.done" ] || rm -f "$previous.done"
	mv -h "$previous" "$previous.done" || return 1
	rm -rf "$previous.done"
}

# guardd's job and slot as the previous version had them: its one job where
# it was installed before slots, with nothing of a slot's left, or in the
# working slot, its job, program and active-slot as they were. A version that
# kept none of them leaves the working slot's as they are. The program goes back
# before the job that names it, and a bundle the version did not have goes last,
# so that a stop at any point leaves a job whose program is there. False, with
# the job and program that are there left, if the earlier program or its job
# cannot be put back.
restore_daemon_job() {
	rd_legacy="$previous/$(basename "$(legacy_plist)")"
	if [ -f "$rd_legacy" ]; then
		rd_to="$(legacy_plist)"
		cmp -s "$previous/bin/guardd" "$bin/guardd" && give_back "$rd_legacy" "$rd_to" || return 1
		rm -f "$(active_file)" "$(slot_plist a)" "$(slot_plist b)"
		rm -rf "$home/slots"
		daemon_label="$legacy_label"
		daemon_plist="$rd_to"
		return
	fi
	[ ! -d "$previous/slot-$daemon_app" ] || put_bundle "$previous/slot-$daemon_app" "$(slot_bundle "$slot")" || return 1
	[ ! -f "$previous/slot-guardd" ] || cmp -s "$previous/slot-guardd" "$(slot_bare "$slot")" \
		|| put "$previous/slot-guardd" "$(slot_bare "$slot")" || return 1
	[ ! -f "$previous/$(basename "$daemon_plist")" ] || give_back "$previous/$(basename "$daemon_plist")" "$daemon_plist" || return 1
	[ ! -f "$previous/slot-cdhash" ] || give_back "$previous/slot-cdhash" "$(slot_dir "$slot")/cdhash"
	[ ! -f "$previous/$(basename "$(active_file)")" ] || give_back "$previous/$(basename "$(active_file)")" "$(active_file)"
	if [ -f "$previous/slot-guardd" ] && [ ! -d "$previous/slot-$daemon_app" ]; then
		rm -rf "$(slot_bundle "$slot")"
	fi
	return 0
}

# The guard to ask what a slot's daemon says: the one staged and checked until
# the programs are placed, then the one installed. Both know --daemon; an
# installed one older than this install does not, which is why the staged one
# is asked first.
ho_guard() { if [ "$placed" = yes ]; then echo "$bin/guard"; else echo "$src/bin/guard"; fi; }

# The word after "Handover: " in what guard status --daemon SLOT says of that
# slot's own daemon (primary, shadow or retired), or none: no answer, or
# words an older daemon never says. Nothing here is read as a role it was not
# told.
slot_role() {
	sr_word="$("$(ho_guard)" status --daemon "$1" 2> /dev/null | sed -n 's/^Handover: \([a-z]*\)[,.].*/\1/p' | head -n 1)"
	printf '%s' "${sr_word:-none}"
}
role_is() { [ "$(slot_role "$1")" = "$2" ]; }
# Whether the daemon in SLOT is a shadow that is seeded and would take an
# order now: the whole of what guard status --daemon says, not a word of it.
slot_ready() { "$(ho_guard)" status --daemon "$1" 2> /dev/null | grep -q '^Handover: shadow, seeded, would take an order now\.$'; }
# The pid launchd holds the job of SLOT's daemon at, or nothing.
slot_pid() { launchctl print "system/$(slot_label "$1")" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }

# CMD ARGS, asked every second until it is true or S seconds have passed.
ho_wait() {
	hw_s="$1"
	shift
	hw_n=0
	until "$@"; do
		hw_n=$((hw_n + 1))
		[ "$hw_n" -le "$hw_s" ] || return 1
		sleep 1
	done
}

# SLOT's job as launchd is given it: its own program, its own control service
# and its own slot, which is how the daemon knows which it is.
slot_job_text() {
	# The filter's service is declared only where the configuration names it.
	sj_mach_network=""
	case "${net:-off}" in
	told | on) sj_mach_network="
		<key>$network_service.$1</key>
		<true/>" ;;
	esac
	printf '%s' "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$(slot_label "$1")</string>
	<key>ProgramArguments</key>
	<array>
		<string>$(slot_program "$1")</string>
		<string>--config</string>
		<string>$config</string>
		<string>--slot</string>
		<string>$1</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>MachServices</key>
	<dict>
		<key>$service.$1</key>
		<true/>$sj_mach_network
	</dict>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>$logs/guardd.err</string>
</dict>
</plist>"
}

# Whether this upgrade hands guardd over, from the slot active-slot names to
# the other: the option allows it, the active slot runs a bundle (an earlier
# version's daemon knows the other slot's only as a bare program, and would
# refuse this one), its job is loaded and its daemon says it is the primary (an older build says nothing of a role, so it
# cannot be handed over from), and the other slot's job is not loaded. Sets
# ho_mode, ho_old and ho_new, and says which way and why.
handover_capable() {
	ho_mode=no
	hc_other="$(other_slot "$slot")"
	if [ "$handover" = off ]; then
		hc_why="--handover off asks for the stop and start"
	elif [ -z "$(installed_slot)" ]; then
		hc_why="no slot is active, so no daemon in a slot is there to hand over from"
	elif slot_runs_bare "$slot"; then
		hc_why="the daemon in slot $slot is from a version whose guardd was not in a bundle, and would not know this one"
	elif ! job_loaded "$(slot_label "$slot")"; then
		hc_why="the job $(slot_label "$slot") is not loaded"
	elif [ "$previous_fresh" != yes ]; then
		hc_why="the version kept aside is from an earlier upgrade, and may not be the one that runs, to hand back to"
	elif [ ! -x "$src/bin/guard" ]; then
		hc_why="the new guard cannot be run to ask the daemon"
	elif [ "$(slot_role "$slot")" != primary ]; then
		hc_why="the daemon in slot $slot does not say it is the primary: it is older than the handover, or does not answer"
	elif job_loaded "$(slot_label "$hc_other")"; then
		hc_why="the job $(slot_label "$hc_other") is loaded, so slot $hc_other is not free"
	else
		hc_why=""
	fi
	if [ -n "$hc_why" ]; then
		echo "   handover: not used: $hc_why; guardd is stopped and started, so nothing enforces for a few seconds"
		return 0
	fi
	ho_mode=yes
	ho_old="$slot"
	ho_new="$hc_other"
	ho_old_pid="$(slot_pid "$ho_old")"
	echo "   handover: the daemon in slot $ho_old is the primary and slot $ho_new is free: the new guardd starts in slot $ho_new as a shadow and takes over, so nothing stops enforcing"
}

# The job LABEL out, asked again each second for up to 15 s while launchd still
# holds it.
job_out() {
	launchctl bootout "system/$1" 2> /dev/null || true
	jo_n=0
	while job_loaded "$1" && [ "$jo_n" -lt 15 ]; do
		sleep 1
		jo_n=$((jo_n + 1))
		launchctl bootout "system/$1" 2> /dev/null || true
	done
}

# The job of the daemon in slot $ho_new taken out again, with its property list
# and, unless ho_keep says its program is another version's to keep, its
# program and identity.
ho_clean_new() {
	job_out "$(slot_label "$ho_new")"
	rm -f "$(slot_plist "$ho_new")"
	if [ "$ho_keep" != yes ]; then
		rm -rf "$(slot_bundle "$ho_new")"
		rm -f "$(slot_dir "$ho_new")/cdhash"
		rmdir "$(slot_dir "$ho_new")" 2> /dev/null || true
	fi
	ho_state=none
}

# A step of the handover that did not go: said, and what was started in the new
# slot taken away, with the daemon in the other slot as it was.
ho_fail() {
	echo "   handover: stopped: $*; the daemon in slot $ho_old is as it was"
	ho_clean_new
}

# Whether SLOT's own daemon is shown to enforce; stp_verdict says what was
# shown if not.
slot_enforces() {
	stp_slot="$1"
	se_rc=0
	self_test_passes || se_rc=1
	stp_slot=""
	ho_last="${stp_text:-did not run}"
	[ "$se_rc" -eq 0 ] && [ "$stp_verdict" = enforcing ]
}

# Hand guardd over to the daemon in slot NEW (the other slot's is the one that
# runs), whose program and identity are in place. The daemon in the other slot
# is not touched until the new one is shown to enforce and has taken over. With
# KEEP, NEW's program is another version's to keep, never removed. In order:
# the new job written and loaded (it starts as a shadow, since active-slot
# names the other slot and that slot's job is loaded); the shadow seeded and
# ready, bounded; guard self-test --daemon NEW enforcing, run again, ho_tries
# times in all, only while its verdict is unknown, since a session can end the
# probe and one such moment must not stop an upgrade; the order, SIGUSR1, to its
# pid; the old daemon retired and the new one primary, bounded;
# active-slot written, which comes before the old job goes, so that a restart
# of the old daemon in between finds a slot that has a job and runs as a
# shadow; the old job out, its program kept. False, with what failed said, if a
# step before the order fails. ho_state says how far it got.
handover_to() {
	ho_new="$1"
	ho_old="$(other_slot "$1")"
	ho_keep="${2:-no}"
	ho_state=none
	ho_unshown=no
	ho_last=""
	ho_began="$(now)"
	# A job still loaded in this slot is a daemon that retired, as after a
	# handover that was interrupted: out before another takes its place.
	if job_loaded "$(slot_label "$ho_new")"; then
		job_out "$(slot_label "$ho_new")"
	fi
	ho_hash="$(cdhash_of "$(slot_program "$ho_new")")"
	[ -z "$ho_hash" ] || write "$(slot_dir "$ho_new")/cdhash" 644 true "$ho_hash"
	write "$(slot_plist "$ho_new")" 644 valid_plist "$(slot_job_text "$ho_new")"
	if ! launchctl bootstrap system "$(slot_plist "$ho_new")"; then
		ho_fail "the job $(slot_label "$ho_new") would not load"
		return 1
	fi
	ho_state=shadow
	if ! ho_wait "$ho_ready_s" slot_ready "$ho_new"; then
		ho_fail "the daemon in slot $ho_new did not say it was seeded and ready to take an order within $ho_ready_s s"
		return 1
	fi
	ho_try=1
	ho_unshown=yes
	until slot_enforces "$ho_new"; do
		if [ "$stp_verdict" != unknown ] || [ "$ho_try" -ge "$ho_tries" ]; then
			[ "$stp_verdict" = unknown ] || ho_unshown=no
			ho_fail "the daemon in slot $ho_new was not shown to enforce: $stp_verdict"
			return 1
		fi
		ho_try=$((ho_try + 1))
		echo "   handover: the self-test did not show whether the daemon in slot $ho_new enforces; run again, $ho_try of $ho_tries"
		if [ "$ho_keep" = yes ]; then
			echo "   this run can take two minutes; until it ends the version being replaced goes on running"
		else
			echo "   this run can take two minutes; until it ends the earlier version goes on protecting this Mac, and notifications are off"
		fi
		sleep "$ho_pause_s"
	done
	ho_unshown=no
	ho_pid="$(slot_pid "$ho_new")"
	case "$ho_pid" in
	'' | *[!0-9]*)
		ho_fail "the pid of $(slot_label "$ho_new") could not be read"
		return 1
		;;
	esac
	# The job's pid read again at the order, so that a daemon that ended since
	# is never the pid some other process has taken.
	if [ "$(slot_pid "$ho_new")" != "$ho_pid" ]; then
		ho_fail "the daemon in slot $ho_new is not the process the order was to go to"
		return 1
	fi
	ho_state=signalled
	if ! kill -USR1 "$ho_pid"; then
		ho_fail "the order could not be sent to pid $ho_pid"
		return 1
	fi
	if ! ho_wait "$ho_swap_s" role_is "$ho_old" retired; then
		# Past the order, so what runs is read, not assumed: the old daemon
		# primary still means the order was not taken.
		if role_is "$ho_old" primary; then
			ho_fail "the daemon in slot $ho_new did not take the order to promote within $ho_swap_s s"
			return 1
		fi
		echo "   handover: the daemon in slot $ho_old is not the primary and did not say it had retired within $ho_swap_s s"
		return 2
	fi
	if ! ho_wait "$ho_swap_s" role_is "$ho_new" primary; then
		echo "   handover: the daemon in slot $ho_old retired but the one in slot $ho_new did not say it was the primary within $ho_swap_s s"
		return 2
	fi
	ho_taken="$(now)"
	write "$(active_file)" 644 true "$ho_new"
	ho_state=taken
	job_out "$(slot_label "$ho_old")"
	rm -f "$(slot_plist "$ho_old")"
	ho_state=done
	return 0
}

# Once the new daemon has taken over, watched for watch_s seconds: it must go
# on saying it is the primary and answer, with the pid it had, which another
# means launchd started it again, which is a gap.
watch_new() {
	wn_n=0
	while [ "$wn_n" -lt "$watch_s" ]; do
		if ! role_is "$ho_new" primary || ! "$bin/guard" status > /dev/null 2>&1; then
			echo "   handover: the daemon in slot $ho_new did not go on saying it was the primary, and answering, within $watch_s s of taking over"
			return 1
		fi
		if [ "$(slot_pid "$ho_new")" != "$ho_pid" ]; then
			echo "   handover: the daemon in slot $ho_new ended within $watch_s s of taking over, and launchd started it again, which leaves nothing enforcing until it does"
			return 1
		fi
		sleep 1
		wn_n=$((wn_n + 1))
	done
}

# What a rollback does about a handover, so that one daemon is primary at its
# end: nothing started in the new slot is left if the old daemon never retired;
# if it retired, the new one is the one running and is handed back from, with
# the old program kept for it; and if neither is, the old job is started again,
# which is a gap but not none. The previous configuration is already in place,
# so a daemon started here has read its own. False only where the old daemon
# could not be put back, with the state said, which rolls nothing more back.
handover_settle() {
	[ "$ho_mode" = yes ] || return 0
	hs_old="$ho_old"
	hs_new="$ho_new"
	if [ "$ho_state" = none ] && ! job_loaded "$(slot_label "$hs_new")"; then
		rm -f "$(slot_plist "$hs_new")"
		use_slot "$hs_old"
		return 0
	fi
	case "$(slot_role "$hs_old")" in
	primary)
		ho_new="$hs_new"
		ho_old="$hs_old"
		ho_keep=no
		# The order was sent, so the old daemon may yet retire, with the new
		# one gone: it is stopped and started, not trusted to go on.
		[ "$ho_state" != signalled ] || keep_guardd=no
		ho_clean_new
		;;
	*)
		if [ "$(slot_role "$hs_new")" = primary ]; then
			echo "   handover: the daemon in slot $hs_new is the one running; handing back to slot $hs_old"
			# active-slot names the one that runs, so that the old daemon, started
			# again, runs as a shadow and not as a second primary.
			write "$(active_file)" 644 true "$hs_new"
			if ! handover_to "$hs_old" yes; then
				echo "guard-setup: the daemon in slot $hs_new is the primary and could not be handed back from; active-slot names $(installed_slot); run guard-setup status" >&2
				return 1
			fi
			rm -rf "$(slot_bundle "$hs_new")"
			rm -f "$(slot_dir "$hs_new")/cdhash"
			rmdir "$(slot_dir "$hs_new")" 2> /dev/null || true
		else
			echo "   handover: neither daemon says it is the primary; the job of slot $hs_old is started again"
			ho_new="$hs_new"
			ho_keep=no
			ho_clean_new
			launchctl bootout "system/$(slot_label "$hs_old")" 2> /dev/null || true
			write "$(active_file)" 644 true "$hs_old"
			write "$(slot_plist "$hs_old")" 644 valid_plist "$(slot_job_text "$hs_old")"
			# A job that would not load is tried again with the others.
			launchctl bootstrap system "$(slot_plist "$hs_old")" || keep_guardd=no
		fi
		;;
	esac
	use_slot "$hs_old"
	return 0
}

# What the new version's last self-test said, before the line that says it could
# not be shown to enforce: a version that refuses nothing gets that line too,
# since the earlier daemon refuses the same opens, and these words tell the two
# apart. Nothing if none ended.
say_last() {
	# Not echo, which would make control characters of a backslash's escapes.
	[ -z "$rb_last" ] || printf 'guard-setup: the last self-test of Guard %s said: %s\n' "$version" "$(clean "$rb_last" | cut -c 1-300)" >&2
}

# Run $1 with each single file that keep_previous keeps under its own name.
for_kept() {
	for fk in "$config" "$manifest" "$daemon_plist" "$(legacy_plist)" "$(active_file)" "$agent_plist" "$app_plist" "$dropin" "$ssh_agent_plist" "$ssh_keys_plist" \
		"$broker_plist" "$broker_rotate_conf" "$broker_config"; do
		"$1" "$fk" || return 1
	done
}
keep_file() { [ ! -f "$1" ] || cp -p "$1" "$previous.new/$(basename "$1")"; }
as_kept() { [ ! -f "$previous/$(basename "$1")" ] || cmp -s "$previous/$(basename "$1")" "$1"; }
# True if everything kept aside is in place as it was kept, so that nothing is
# lost with the copy: a rollback goes on past a step that fails.
all_as_kept() {
	for ak in "$previous"/bin/*; do
		cmp -s "$ak" "$bin/$(basename "$ak")" || return 1
	done
	for_kept as_kept || return 1
	[ ! -d "$previous/slot-$daemon_app" ] || diff -rq "$previous/slot-$daemon_app" "$(slot_bundle "$slot")" > /dev/null 2>&1 || return 1
	[ ! -f "$previous/slot-guardd" ] || cmp -s "$previous/slot-guardd" "$(slot_bare "$slot")" || return 1
	[ ! -f "$previous/slot-cdhash" ] || cmp -s "$previous/slot-cdhash" "$(slot_dir "$slot")/cdhash" || return 1
	[ ! -f "$previous/codex-requirements.toml" ] || cmp -s "$previous/codex-requirements.toml" "$codex_req" || return 1
	[ ! -d "$previous/Guard.app" ] || diff -rq "$previous/Guard.app" "$app_dir" > /dev/null 2>&1
}

# True if what is installed is the version kept aside. roll_back marked it so,
# having found all of it in place and its daemon never stopped, but the mark
# alone does not say it: an installer that does not know the mark leaves it
# beside its own unknown-exit, over another version.
still_installed() {
	[ -f "$previous/still-installed" ] && [ ! -f "$previous/unknown-exit" ] && all_as_kept
}

# Put the version kept aside back and start it: 4 if it enforces, 5 if not, and
# 6 if that could not be shown of it, or of the new version in a handover.
# Runs with errors tolerated, so one failed step does not stop the rest.
roll_back() {
	echo "12. Put the previous version back"
	# Read first: handover_settle may hand back, which sets them afresh.
	rb_unshown="$ho_unshown"
	rb_last="$ho_last"
	# A signal in a self-test of the new daemon leaves its slot named, and the
	# one below is of the earlier daemon.
	stp_slot=""
	# Its configuration first: a daemon started below reads it as it starts, and
	# may not know what the new version wrote. The new version's goes back if
	# its daemon is the one that stays.
	rb_new="$previous/$(basename "$config").new"
	cp -p "$config" "$rb_new"
	give_back "$previous/$(basename "$config")" "$config"
	if ! handover_settle; then
		[ ! -f "$rb_new" ] || mv -f "$rb_new" "$config"
		return 5
	fi
	rm -f "$rb_new"
	stop_all
	for p in "$previous"/bin/*; do
		put "$p" "$bin/$(basename "$p")"
	done
	# Programs the new version added and the old one lacked go too.
	for p in "$bin"/*; do
		[ -e "$previous/bin/$(basename "$p")" ] || rm -f "$p"
	done
	[ ! -f "$previous/$(basename "$manifest")" ] || give_back "$previous/$(basename "$manifest")" "$manifest"
	rb_daemon=yes
	restore_daemon_job || rb_daemon=no
	for f in "$agent_plist" "$dropin"; do
		[ ! -f "$previous/$(basename "$f")" ] || give_back "$previous/$(basename "$f")" "$f"
	done
	# guard-broker's job and configuration as the previous version had them,
	# or none; start_all starts the job if it is back.
	for f in "$broker_plist" "$broker_rotate_conf" "$broker_config"; do
		if [ -f "$previous/$(basename "$f")" ]; then
			give_back "$previous/$(basename "$f")" "$f"
		else
			rm -f "$f"
		fi
	done
	# The menu bar app as the previous version had it: its own, or none. The
	# copy kept aside stays until the previous version answers.
	if [ -d "$previous/Guard.app" ]; then
		restore="$(mktemp -d /private/tmp/guard-app.XXXXXX)"
		cp -R -p "$previous/Guard.app" "$restore/Guard.app" && place_app "$restore/Guard.app" \
			|| echo "   could not put the previous menu bar app back" >&2
		rm -rf "$restore"
	else
		rm -rf "$app_dir"
	fi
	if [ -f "$previous/$(basename "$app_plist")" ]; then
		give_back "$previous/$(basename "$app_plist")" "$app_plist"
	else
		rm -f "$app_plist"
	fi
	# The SSH agent as the previous version had it: its jobs, or none, and
	# then Apple's agent back for the developer.
	if [ -f "$previous/$(basename "$ssh_agent_plist")" ]; then
		give_back "$previous/$(basename "$ssh_agent_plist")" "$ssh_agent_plist"
		[ ! -f "$previous/$(basename "$ssh_keys_plist")" ] || give_back "$previous/$(basename "$ssh_keys_plist")" "$ssh_keys_plist"
	else
		agent_off | sed 's/^/   /'
	fi
	restore_codex_req
	# The analyser's plist only if it is on and the version put back has it,
	# or launchd would start it at the next boot.
	[ -f "$analyse_config" ] && [ -x "$bin/guard-analyse" ] || rm -f "$analyse_plist"
	[ "$grant" = no ] || grant_fda || echo "   could not record Full Disk Access again" >&2
	start_all
	if [ "$rb_daemon" = no ]; then
		echo "guard-setup: Guard $version did not enforce, and $was could not be put back, so the new guardd is still the one installed; $previous holds the earlier version whole. If the disk is full, free some space, then run the install again" >&2
		return 5
	fi
	if answering; then
		rb_try=1
		rb_passed=yes
		until self_test_passes; do
			[ "$stp_verdict" = unknown ] && [ "$rb_try" -lt "$ho_tries" ] || { rb_passed=no; break; }
			rb_try=$((rb_try + 1))
			echo "   whether $was enforces was not shown; the self-test is run again, $rb_try of $ho_tries, which can take two minutes"
			sleep "$ho_pause_s"
		done
		if [ "$rb_passed" = yes ]; then
			if all_as_kept; then
				drop_previous
			else
				echo "   not all of $was besides guardd is back as it was; $previous, which holds it whole, stays kept" >&2
			fi
			if [ "$rb_unshown" = yes ]; then
				say_last
				echo "guard-setup: Guard $version did not take over: whether it enforces could not be shown, so $was is the one running, as pid $(daemon_pid)" >&2
				return 6
			fi
			echo "guard-setup: Guard $version did not enforce, so $was is back and running as pid $(daemon_pid)" >&2
			return 4
		fi
		if [ "$stp_verdict" = unknown ]; then
			# Without the mark the next upgrade could not hand over, and would
			# stop a daemon that this one never did.
			if [ -n "$ho_old_pid" ] && [ "$(daemon_pid)" = "$ho_old_pid" ] && all_as_kept && touch "$previous/still-installed"; then
				echo "   the earlier version was never stopped and all of it is in place, so the next upgrade can hand over from it"
			fi
			if [ "$rb_unshown" = yes ]; then
				say_last
				echo "guard-setup: Guard $version did not take over: whether it enforces could not be shown, so $was is the one running, as pid $(daemon_pid), and whether that one enforces could not be shown either; $previous stays kept, in case it is needed" >&2
				return 6
			fi
			echo "guard-setup: Guard $version did not enforce; $was is back and running as pid $(daemon_pid), but whether it enforces could not be shown; $previous stays kept, in case it is needed" >&2
			return 6
		fi
	fi
	if [ "$rb_unshown" = yes ]; then
		say_last
		echo "guard-setup: whether Guard $version enforces could not be shown, so it did not take over, and $was does not enforce when put back; run guard-setup status" >&2
		return 5
	fi
	echo "guard-setup: Guard $version did not enforce, and neither does $was when put back; run guard-setup status" >&2
	return 5
}

# Where kubectl, the Docker CLI and gh are looked for, and the folders a build
# found there may be bound from, judged by where its links lead.
tool_dirs="/opt/homebrew/bin /usr/local/bin"
brew_dirs="/opt/homebrew/Cellar /opt/homebrew/Caskroom /usr/local/Cellar /usr/local/Caskroom"
apps_dir=/Applications

# PATH with every link in it resolved; false if it cannot be, or if the
# result holds a control character.
real_path() {
	/usr/bin/perl -C0 -MCwd=realpath -e '$p = realpath($ARGV[0]); defined($p) && $p !~ /[\x00-\x1f\x7f]/ or exit 1; print $p' -- "$1"
}

# True if BUNDLE and everything in it are root's, with no write for group or
# others on anything but a link, so no one else can change what it holds.
root_bundle() {
	[ -d "$1" ] && [ ! -L "$1" ] || return 1
	rb_odd="$(find "$1" \( ! -user 0 -o \( ! -type l \( -perm -020 -o -perm -002 \) \) \) -print -quit 2> /dev/null)" || return 1
	[ -z "$rb_odd" ]
}

# kubectl and the Docker CLI may read their own credentials from a session,
# as the builds found now, each judged by where its links lead. Homebrew's
# folders are the developer's own and writable from a session, so binding
# there trusts what is installed at install time. An ad hoc build in
# Homebrew's Cellar or Caskroom is bound by its exact code directory hash,
# the only name such builds have; a team-signed one there is not, since
# whoever wrote it chose the team. A team-signed build is bound by team and
# signing ID only from an application bundle in /Applications that is
# root's alone, as Docker Desktop's bundled CLI may be. Nothing else is
# bound. Upgrading a tool unbinds it until guard-setup bind-tools binds the new
# build. gh is looked for only with bind_gh yes, and is only the build only_gh
# holds the spec of, if it holds one. Sets found_consumers, a spec a line, and
# prints a line for each tool found.
bind_gh=no
only_gh=""
found_word=bound
find_consumers() {
	found_consumers=""
	fc_tools="kubectl docker"
	[ "$bind_gh" != yes ] || fc_tools="$fc_tools gh"
	for fc_tool in $fc_tools; do
		for fc_at in $tool_dirs; do
			[ -x "$fc_at/$fc_tool" ] || continue
			fc_spec=""
			fc_why=""
			fc_place=other
			fc_real="$(real_path "$fc_at/$fc_tool")" || fc_real=""
			for fc_brew in $brew_dirs; do
				case "$fc_real" in "$fc_brew"/?*) fc_place=homebrew ;; esac
			done
			case "$fc_real" in
			"$apps_dir"/?*/?*)
				fc_rest="${fc_real#"$apps_dir"/}"
				fc_bundle="$apps_dir/${fc_rest%%/*}"
				case "$fc_bundle" in
				*.app) if root_bundle "$fc_bundle"; then fc_place=bundle; else fc_place=open-bundle; fi ;;
				esac
				;;
			esac
			if [ -z "$fc_real" ]; then
				fc_why="where it leads cannot be read, or its name holds a control character"
			elif [ "$fc_place" = other ]; then
				fc_why="it leads to $fc_real, which is in neither Homebrew's Cellar or Caskroom nor an application bundle in $apps_dir"
			elif [ "$fc_place" = open-bundle ]; then
				fc_why="it leads into $fc_bundle, which users other than root can change"
			elif ! fc_sig="$(codesign -dv --verbose=4 "$fc_real" 2>&1)"; then
				fc_why="$fc_real is not signed"
			else
				fc_team="$(printf '%s\n' "$fc_sig" | sed -n 's/^TeamIdentifier=//p')"
				fc_id="$(printf '%s\n' "$fc_sig" | sed -n 's/^Identifier=//p')"
				fc_cdhash="$(printf '%s\n' "$fc_sig" | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f')"
				case "$fc_place:$fc_team" in
				bundle:[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9])
					fc_spec="$fc_tool:team:$fc_team:$fc_id"
					fc_how="by team $fc_team and signing ID $fc_id"
					;;
				bundle:*) fc_why="$fc_real, in an application bundle, is not team-signed" ;;
				homebrew:[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9])
					fc_why="$fc_real is team-signed, and a team-signed build is bound only from an application bundle that is root's alone"
					[ "$fc_tool:$fc_team" != gh:VEKTX9H2N7 ] || fc_why="$fc_real is signed by GitHub, whose build every install binds"
					;;
				*)
					if [ "${#fc_cdhash}" -eq 40 ]; then
						fc_spec="$fc_tool:cdhash:$fc_cdhash"
						fc_how="by code directory hash $fc_cdhash, until it is upgraded"
					fi
					;;
				esac
				if [ "$fc_tool" = gh ] && [ -n "$only_gh" ] && [ -n "$fc_spec" ]; then
					case "
$only_gh
" in
					*"
$fc_spec
"*) ;;
					*)
						fc_spec=""
						fc_why="$fc_real is not the build bound before; once you have checked it, guard-setup bind-tools --gh binds it"
						;;
					esac
				fi
			fi
			case "$fc_spec" in
			"" | *[!A-Za-z0-9_.:-]*)
				printf '   %s at %s is not bound: %s\n' "$fc_tool" "$fc_at" "${fc_why:-its signature names it no way Guard can use}"
				;;
			*)
				found_consumers="$found_consumers$fc_spec
"
				printf '   %s %s, %s, %s: it may read its own credentials from a session\n' "$found_word" "$fc_tool" "$fc_real" "$fc_how"
				[ "$fc_tool:$fc_place" != gh:homebrew ] || echo "      gh can print its own login, as gh auth token does, so a session that runs it can have it"
				;;
			esac
			break
		done
	done
}

# The installed configuration's consumers, a spec a line.
installed_consumers() {
	ic_n=0
	while ic_spec="$(plutil -extract "consumers.$ic_n" raw -expect string -o - "$config" 2> /dev/null)"; do
		printf '%s\n' "$ic_spec"
		ic_n=$((ic_n + 1))
	done
}
# The consumers on standard input with SPECS, a spec a line, in the place of
# those that name the same tools by code directory hash.
rebind() {
	rb_given="$1"
	while IFS= read -r rb_old; do
		case "$rb_old" in
		*:cdhash:*) case "
$rb_given" in *"
${rb_old%%:*}:"*) continue ;; esac ;;
		esac
		printf '%s\n' "$rb_old"
	done
	printf '%s' "$rb_given"
}

# Whether Homebrew's gh is bound in the installed configuration.
gh_bound() { installed_consumers | grep -q '^gh:cdhash:'; }

# Whether whoever runs this can be asked, and their answer.
can_ask() { [ -t 0 ]; }
said_yes() {
	printf 'Bind these? [y/N] '
	read -r sy_answer || sy_answer=""
	case "$sy_answer" in [Yy] | [Yy][Ee][Ss]) return 0 ;; esac
	return 1
}

# guardd started again to read the configuration: false, with why, if launchd
# did not, so that the one still running, which has not read it, is not taken
# for one that has.
start_again() {
	if sa_why="$(launchctl kickstart -k "system/$daemon_label" 2>&1)"; then
		sa_why=""
		return 0
	fi
	sa_why="launchctl could not start guardd again: ${sa_why:-it gave no reason}"
	return 1
}

# guard-setup bind-tools [--gh] [--yes]: Homebrew's kubectl and Docker CLI, and
# its gh if that is bound already or asked for, as they are now, bound in the
# installed configuration once whoever runs this has seen each and agreed, and
# guardd started again to read it.
cmd_bind_tools() {
	bt_yes=no
	bind_gh=no
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--gh) bind_gh=yes ;;
		--yes) bt_yes=yes ;;
		*) die "guard-setup bind-tools takes --gh and --yes alone" ;;
		esac
		shift
	done
	[ -f "$config" ] || die "no configuration at $config; install Guard first"
	adopt_slot
	! gh_bound || bind_gh=yes
	echo "The tools found now, each to be held to the content it has:"
	found_word="found"
	find_consumers
	[ "$bind_gh" = yes ] || echo "   Homebrew's gh is not looked for; --gh asks for it"
	[ -n "$found_consumers" ] || die "nothing to bind: no build was found that Guard binds this way; nothing was changed"
	bt_had="$(installed_consumers)"
	bt_have="$(printf '%s\n' "$bt_had" | rebind "$found_consumers" | awk '!seen[$0]++')"
	if [ "$(printf '%s\n' "$bt_had" | sort)" = "$(printf '%s\n' "$bt_have" | sort)" ]; then
		echo "Each is bound already; nothing was changed."
		return 0
	fi
	if [ "$bt_yes" != yes ]; then
		echo "Homebrew's folders are writable from a session: agree only to what you installed yourself."
		can_ask || die "there is no terminal to ask at; --yes binds them without asking; nothing was changed"
		said_yes || die "nothing was changed"
	fi
	bt_was="$(cat "$config")"
	bt_now="$(plutil -replace consumers -json "$(printf '%s\n' "$bt_have" | json_strings)" -r -o - "$config")" || die "$config could not be changed; nothing was"
	stage_write "$config" 644 valid_json "$bt_now"
	commit_write "$config"
	echo "guardd starts again to read it: nothing is enforced for about a second"
	if start_again && answering; then
		echo "Done: once upgraded, a tool is unbound until this is run again."
		return 0
	fi
	bt_why="${sa_why:-guardd did not answer with the tools bound}"
	stage_write "$config" 644 valid_json "$bt_was"
	commit_write "$config"
	start_again || die "$bt_why; the configuration is as it was, but $sa_why; run guard-setup status"
	answering || die "$bt_why, nor with the configuration as it was, which is back; run guard-setup status"
	die "$bt_why, so the configuration is as it was"
}

# The code directory hash codesign reads from FILE, as find_consumers reads
# a tool's: 40 hex digits in lower case, not all zero, or nothing.
cdhash_of() {
	co_h="$(codesign -dv --verbose=4 "$1" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f')"
	case "$co_h" in
	*[!0-9a-f]* | 0000000000000000000000000000000000000000) return 0 ;;
	esac
	[ "${#co_h}" -ne 40 ] || echo "$co_h"
}

# guardd's configuration, from cmd_install's settings, with the remote
# switch REMOTE. Every setting is written, its default too, so that an install
# later, whose default may be another, keeps it; but a remote switch still to
# be written last is left out, as guardd reads off, so that a failure before
# then is not kept as a choice, and so is what guardd refuses beside a part
# turned off. Stages
# $config.new only; a caller still running the earlier version (as
# remote_last is, every time it calls this) commits it at once with
# commit_write; cmd_install's own first call stays staged until the rest
# of the batch is ready to be committed together.
write_config() {
	wc_footholds=""
	case "$1:$remote" in
	off:off) wc_footholds="\"remote\": \"off\", " ;;
	off:*) ;;
	*) wc_footholds="\"remote\": \"$1\", " ;;
	esac
	wc_footholds="$wc_footholds\"content\": \"$content\", "
	[ "$content" = off ] || wc_footholds="$wc_footholds\"handlers\": $(printf '%s\n' "$handlers" | json_lines), "
	wc_footholds_field=",
  \"footholds\": {$wc_footholds\"exposed\": \"$exposed\"}"
	# The network layer's switches.
	case "${net:-off}" in
	off) wc_network_field=",
  \"network\": {\"network\": \"off\"}" ;;
	*)
		wc_agents_refused=false
		[ "${net_agents:-told}" != refused ] || wc_agents_refused=true
		wc_network_field=",
  \"network\": {\"network\": \"${net:-off}\", \"agents_refused\": $wc_agents_refused, \"remote\": \"${net_remote:-told}\"}"
		;;
	esac
	# The filter's channel, named only while the layer is told or on: guardd
	# serves no service for it otherwise, and the filter is not part of this
	# install.
	wc_netservice_field=""
	case "${net:-off}" in
	told | on)
		wc_netservice_field=",
  \"network_service\": \"$network_service\""
		# And the hash the filter is admitted by, only when given.
		[ -z "$filter_cdhash" ] || wc_netservice_field="$wc_netservice_field,
  \"network_filter_cdhash\": \"$filter_cdhash\""
		;;
	esac
	# Another process's task ports (R-033).
	wc_other_field=",
  \"other_process\": \"${other:-refused}\", \"other_process_read\": \"${other_read:-${other:-refused}}\""
	# The volumes, with those named as the developer's own.
	wc_volumes_field=",
  \"volumes\": {\"setting\": \"${vol:-told}\", \"own\": $(printf '%s\n' "$vol_own" | json_strings)}"
	# A session's run of sudo and the rest that would make it root (R-042).
	wc_root_field=",
  \"session_root\": \"${session_root:-refused}\""
	# A file named like Guard's command put on the PATH (R-038).
	wc_lookalike_field=",
  \"path_lookalike\": \"${lookalike:-refused}\""
	# What a session runs (R-103).
	wc_tools_field=",
  \"session_tools\": \"${tools:-told}\""
	# A change to a record of what happened (R-044).
	wc_traces_field=",
  \"traces\": \"${traces:-refused}\""
	# A disguised name or program (R-045).
	wc_disguise_field=",
  \"disguise\": \"${disguise:-told}\""
	# The tripwire.
	case "${trip:-told}" in
	off) wc_trip_field=",
  \"tripwire\": {\"setting\": \"off\"}" ;;
	*) wc_trip_field=",
  \"tripwire\": {\"setting\": \"${trip:-told}\", \"threshold\": ${trip_n:-5}, \"window_s\": ${trip_s:-600}}" ;;
	esac
	# The analyser's hold.
	case "${an_action:-off}" in
	off) wc_analyser_field=",
  \"analyser\": {\"action\": \"off\"}" ;;
	*) wc_analyser_field=",
  \"analyser\": {\"action\": \"$an_action\", \"detectors\": $(printf '%s\n' "$an_hold" | json_lines), \"per_day\": ${an_per_day:-3}}" ;;
	esac
	# Guard's SSH agent: left out where it is wanted and could not be made, so
	# that the next install tries again.
	wc_agent_field=""
	[ "${agent_wanted:-yes}" != no ] || wc_agent_field=",
  \"ssh_agent\": {\"off\": true}"
	if [ "${agent_on:-no}" = yes ]; then
		wc_upstream=""
		[ -z "$agent_upstream" ] || wc_upstream=", \"upstream\": \"$agent_upstream\""
		wc_agent_field=",
  \"ssh_agent\": {\"accounts\": [{\"uid\": $agent_dev$wc_upstream}], \"socket\": \"$agent_socket\"}"
	fi
	# guard-broker's own expected cdhash: read from the program installed, or
	# given by --broker-cdhash, never kept from an earlier install; without
	# one guardd's answer socket refuses every asker, and R-008 refuses
	# guard-broker the store.
	wc_broker_field=""
	[ -z "$broker_cdhash" ] || wc_broker_field=",
  \"broker_cdhash\": \"$broker_cdhash\""
	stage_write "$config" 644 valid_json "{
  \"version\": 1,
  \"mode\": \"enforce\",
  \"log\": \"$logs/decisions.jsonl\",
  \"log_max_bytes\": $max,
  \"log_keep\": $keep,
  \"log_level\": \"$level\",
  \"history\": \"$logs/blocks.jsonl\",
  \"forward_blocks\": $forward,
  \"guards\": \"$guards\",
  \"control_socket\": \"$socket\",
  \"control_service\": \"$service\",
  \"quiet\": true,
  \"guard_cdhash\": \"$guard_cdhash\",
  \"roots\": $roots,
  \"consumers\": $consumers$run_field$wc_footholds_field$wc_network_field$wc_netservice_field$wc_other_field$wc_lookalike_field$wc_tools_field$wc_disguise_field$wc_traces_field$wc_volumes_field$wc_root_field$wc_trip_field$wc_analyser_field$wc_agent_field$wc_broker_field
}"
}

# The install's last step, with the remote switch on: the
# configuration written again with it, and guardd started again to read it.
# Only now does an SSH login become a session, so whatever the switch makes
# of the login running this, the install is whole. Should guardd not
# answer, the switch is taken off again and guardd started without it.
remote_last() {
	echo "12. The remote switch, last"
	write_config "$remote"
	commit_write "$config"
	if start_again && answering; then
		echo "   what an SSH login runs is a session of its own from now on, $remote; Guard is changed only at the Mac while it is on"
		# TCP forwarding to this Mac's own loopback services is made by the
		# login's sshd process as connections Endpoint Security does not see.
		# OpenSSH 10.3 on macOS 26 names its settings in lower case, 10.5 on
		# macOS 27 as its manual does.
		rl_tcp="$(/usr/sbin/sshd -T 2> /dev/null | awk 'tolower($1) == "allowtcpforwarding" {print $2; exit}')"
		echo "   NOTE: a login's TCP forwarding is not judged, as Guard sees no network; sshd's AllowTcpForwarding is ${rl_tcp:-not known}, and AllowTcpForwarding no in a file of /etc/ssh/sshd_config.d closes it"
		return 0
	fi
	echo "   ${sa_why:-guardd did not answer with the remote switch on}, so it is off again; to have it on, install again with --remote-sessions $remote"
	write_config off
	commit_write "$config"
	start_again || echo "   NOTE: $sa_why"
	answering || echo "   NOTE: guardd does not answer with the switch off either"
	return 1
}

# Guard's SSH agent. The installed configuration's developer and fronted
# agent, if it has the section.
installed_agent_uid() {
	installed_value ssh_agent.accounts.0.uid integer
}
installed_agent_upstream() {
	installed_value ssh_agent.accounts.0.upstream string
}

# The developer whose agent goes behind the proxy, as a uid: WHO, a name or
# uid, else the one the installed configuration names, else whoever ran
# sudo. A person's account alone, uid 500 or more. Nothing printed if none
# is named; status 1 if WHO names no such account.
agent_developer() {
	ad_who="$1"
	ad_given=yes
	[ -n "$ad_who" ] || { ad_given=no; ad_who="$(installed_agent_uid)"; }
	[ -n "$ad_who" ] || ad_who="${SUDO_UID:-}"
	[ -n "$ad_who" ] || return 0
	ad_uid="$(id -u "$ad_who" 2> /dev/null)" || ad_uid=""
	case "$ad_uid" in
	'' | *[!0-9]*) [ "$ad_given" = no ] && return 0 || return 1 ;;
	esac
	if [ "$ad_uid" -lt 500 ]; then
		[ "$ad_given" = no ] && return 0 || return 1
	fi
	echo "$ad_uid"
}

# A value launchd's list of disabled jobs holds for LABEL in FILE, by
# PlistBuddy, which takes a label with dots in it as one key.
disabled_value() { /usr/libexec/PlistBuddy -c "Print :$1" "$2" 2> /dev/null; }

# The keys' job: Apple's own, as it is on this macOS, every key it sets
# kept (macOS 27's adds ProcessType and EnablePressuredExit), under Guard's label and
# with its socket named in Guard's variable. Printed; refused, saying why,
# unless Apple's job runs /usr/bin/ssh-agent -l from one socket, Listeners,
# named SSH_AUTH_SOCK, as it ships on macOS 26 and 27.
keys_job_text() {
	kj_tmp="$(mktemp /private/tmp/guard-keys.XXXXXX)" || return 1
	if ! plutil -convert xml1 -o "$kj_tmp" "$apple_agent_plist" 2> /dev/null; then
		rm -f "$kj_tmp"
		echo "Apple's agent's job, $apple_agent_plist, could not be read"
		return 1
	fi
	kj_ok=yes
	[ "$(plutil -extract ProgramArguments.0 raw -o - "$kj_tmp" 2> /dev/null)" = /usr/bin/ssh-agent ] || kj_ok=no
	[ "$(plutil -extract ProgramArguments.1 raw -o - "$kj_tmp" 2> /dev/null)" = -l ] || kj_ok=no
	! plutil -extract ProgramArguments.2 raw -o - "$kj_tmp" > /dev/null 2>&1 || kj_ok=no
	[ "$(plutil -extract Sockets json -o - "$kj_tmp" 2> /dev/null)" = '{"Listeners":{"SecureSocketWithKey":"SSH_AUTH_SOCK"}}' ] || kj_ok=no
	if [ "$kj_ok" = no ]; then
		rm -f "$kj_tmp"
		echo "Apple's agent's job, $apple_agent_plist, no longer runs /usr/bin/ssh-agent -l from one socket named SSH_AUTH_SOCK, as it did on the versions of macOS Guard was shown on"
		return 1
	fi
	if ! plutil -replace Label -string "$ssh_keys_label" "$kj_tmp" || ! plutil -replace Sockets.Listeners.SecureSocketWithKey -string "$keys_variable" "$kj_tmp"; then
		rm -f "$kj_tmp"
		echo "Apple's agent's job could not be copied under Guard's label"
		return 1
	fi
	cat "$kj_tmp"
	rm -f "$kj_tmp"
}

# The proxy's job: guard-ssh-agent in each login, its socket the login's
# SSH_AUTH_SOCK, kept running. With UPSTREAM, the agent it fronts for the
# developer DEV alone; every other account's proxy fronts the keys' job's.
proxy_job_text() {
	pj_args="		<string>$bin/guard-ssh-agent</string>"
	if [ -n "$2" ]; then
		pj_args="$pj_args
		<string>--upstream</string>
		<string>$2</string>
		<string>--upstream-uid</string>
		<string>$1</string>"
	fi
	printf '%s\n' "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$ssh_agent_label</string>
	<key>ProgramArguments</key>
	<array>
$pj_args
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SecureSocketWithKey</key>
			<string>SSH_AUTH_SOCK</string>
		</dict>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>/dev/null</string>
</dict>
</plist>"
}

# Keep the developer DEV's list of disabled jobs as found, before Guard
# changes it, unless one is kept already, as an upgrade finds it: copied,
# or noted as absent. The developer's uid, written last, marks it kept.
save_disabled() {
	[ ! -f "$saved_dir/developer" ] || return 0
	mkdir -p "$saved_dir"
	chown root:wheel "$saved_dir"
	chmod 700 "$saved_dir"
	rm -f "$saved_dir/disabled.plist"
	[ ! -f "$disabled_db/disabled.$1.plist" ] || cp -p "$disabled_db/disabled.$1.plist" "$saved_dir/disabled.plist"
	printf '%s\n' "$1" > "$saved_dir/developer"
}

# Apple's agent back for the developer whose list was kept, unless that list
# had it off already, as a developer who uses 1Password's or Secretive's
# agent may have it: launchd's running list let to
# load it again, as only launchctl enable can, and the job loaded into their
# login, if they are logged in; then launchd's file put back as found, byte
# for byte, or removed where there was none, since enable alone leaves an
# entry where there was none. launchd writes its file a moment after a change, so the copy is
# put back once it has, and looked at again a moment later. launchd keeps
# its own copy of the list too, which it reads from the file at its next
# start (measured on macOS 26, after a reboot).
restore_disabled() {
	[ -f "$saved_dir/developer" ] || return 0
	rd_dev="$(cat "$saved_dir/developer")"
	case "$rd_dev" in '' | *[!0-9]*) echo "the kept list of disabled jobs names no developer, so it is left: $saved_dir"; return 1 ;; esac
	rd_db="$disabled_db/disabled.$rd_dev.plist"
	# An entry not there fails PlistBuddy, which under set -e must not end
	# this.
	rd_was=
	if [ -f "$saved_dir/disabled.plist" ]; then
		rd_was="$(disabled_value "$apple_agent_label" "$saved_dir/disabled.plist")" || rd_was=
	fi
	if [ "$rd_was" = true ]; then
		echo "Apple's own agent was off before Guard, so it is left off for uid $rd_dev"
	else
		launchctl enable "gui/$rd_dev/$apple_agent_label" 2> /dev/null || true
		rd_n=0
		while [ "$rd_n" -lt 40 ] && [ "$(disabled_value "$apple_agent_label" "$rd_db")" != false ]; do
			sleep 0.25
			rd_n=$((rd_n + 1))
		done
		if gui_uids | grep -qx "$rd_dev"; then
			if launchctl bootstrap "gui/$rd_dev" "$apple_agent_plist" 2> /dev/null; then
				echo "Apple's own agent loaded into uid $rd_dev's login again; apps already open keep Guard's old SSH_AUTH_SOCK until the next login"
			else
				echo "Apple's own agent could not be loaded into uid $rd_dev's login now; it loads at the next login"
			fi
		fi
	fi
	if [ -f "$saved_dir/disabled.plist" ]; then
		cp -p "$saved_dir/disabled.plist" "$rd_db"
		sleep 0.5
		cmp -s "$saved_dir/disabled.plist" "$rd_db" || cp -p "$saved_dir/disabled.plist" "$rd_db"
		if cmp -s "$saved_dir/disabled.plist" "$rd_db"; then
			echo "uid $rd_dev's list of disabled jobs put back as found, which launchd reads afresh at its next start"
		else
			echo "uid $rd_dev's list of disabled jobs could not be put back as found: $rd_db; a copy is in $saved_dir"
			return 1
		fi
	else
		rm -f "$rd_db"
		echo "uid $rd_dev's list of disabled jobs removed, as there was none before Guard"
	fi
	rm -rf "$saved_dir"
}

# Every uid whose login holds one of the SSH agent's jobs, and the developer.
agent_uids() {
	{
		job_uids
		[ ! -f "$saved_dir/developer" ] || cat "$saved_dir/developer"
		for au_uid in $(dscl . -list /Users UniqueID 2> /dev/null | awk '$2 >= 500 {print $2}'); do
			if launchctl print "gui/$au_uid/$ssh_agent_label" > /dev/null 2>&1 || launchctl print "gui/$au_uid/$ssh_keys_label" > /dev/null 2>&1; then
				echo "$au_uid"
			fi
		done
	} | awk '/^[0-9]+$/' | sort -u
}

# Turn Guard's SSH agent off: both jobs stopped in every login and their
# files removed, and Apple's agent back for the developer, as found. The
# keys loaded in Guard's agent go with it, as with any agent that ends.
agent_off() {
	for ao_uid in $(agent_uids); do
		! launchctl bootout "gui/$ao_uid/$ssh_agent_label" 2> /dev/null || echo "stopped Guard's SSH agent proxy for uid $ao_uid"
		! launchctl bootout "gui/$ao_uid/$ssh_keys_label" 2> /dev/null || echo "stopped Guard's keys' agent for uid $ao_uid"
	done
	for ao_p in "$ssh_agent_plist" "$ssh_keys_plist"; do
		if [ -e "$ao_p" ] || [ -L "$ao_p" ]; then
			rm -f "$ao_p"
			echo "removed $ao_p"
		fi
	done
	restore_disabled
}

# The agents the proxy will not stand in front of, each named with what puts
# it there: an IdentityAgent in the developer's own SSH
# configuration, read as the developer for at most five seconds, so that a
# pipe or an endless file there holds nothing up, and 1Password's and
# Secretive's sockets. This runs inside cmd_install's own replacing window
# (called from agent_install, before the self-test's own gate), so the
# wait is bounded from THIS process, as root, directly (await_or_end), the
# same way self_test_passes ends its own longer wait, rather than by a
# signal left for the developer-uid child to act on itself, which a
# session holding it stopped could leave this waiting indefinitely.
agents_not_fronted() {
	an_home="$(accounts | awk -v u="$1" '$1 == u { sub(/^[^ ]+ /, ""); print; exit }')"
	[ -n "$an_home" ] || return 0
	an_tmp="$(mktemp /private/tmp/guard-sshconf.XXXXXX)" || return 0
	sudo -u "#$1" /usr/bin/grep -h -i -E '^[[:space:]]*IdentityAgent[[:space:]=]' "$an_home/.ssh/config" "$an_home"/.ssh/config.d/* > "$an_tmp" 2> /dev/null &
	an_pid=$!
	await_or_end "$an_pid" 5 "$sudo_bin" || true
	head -n 5 "$an_tmp" 2> /dev/null | while IFS= read -r an_line; do
		printf '   NOTE: your SSH configuration names an agent: %s. Keys there are not behind Guard'"'"'s proxy, and a session'"'"'s ssh that follows it fails closed; name SSH_AUTH_SOCK there, or give --ssh-agent-upstream PATH\n' "$(clean "$an_line" | sed 's/^[[:space:]]*//')"
	done
	rm -f "$an_tmp"
	for an_sock in "$an_home/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock:1Password" "$an_home/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh:Secretive"; do
		an_path="${an_sock%:*}"
		[ -S "$an_path" ] || continue
		[ "$an_path" != "$agent_upstream" ] || continue
		printf "   NOTE: %s's SSH agent listens at %s; its keys are not behind Guard's proxy unless --ssh-agent-upstream names it\n" "${an_sock##*:}" "$(clean "$an_path")"
	done
}

# Step 7c of install: both jobs written and loaded into the developer's
# running login, Apple's job turned off in their login domain, its list kept
# as found first.
agent_install() {
	echo "7c. Guard's SSH agent, for uid $agent_dev"
	# Another developer's list, kept by an earlier install, goes back first.
	if [ -f "$saved_dir/developer" ] && [ "$(cat "$saved_dir/developer")" != "$agent_dev" ]; then
		restore_disabled | sed 's/^/   /'
	fi
	write "$ssh_keys_plist" 644 valid_plist "$keys_text"
	write "$ssh_agent_plist" 644 valid_plist "$(proxy_job_text "$agent_dev" "$agent_upstream")"
	stamp "the SSH agent's two property lists written"
	save_disabled "$agent_dev"
	stamp "the list of disabled jobs saved"
	if launchctl disable "gui/$agent_dev/$apple_agent_label"; then
		echo "   Apple's own agent, $apple_agent_label, turned off in uid $agent_dev's login domain; uninstall puts its list of disabled jobs back as found"
	else
		echo "   NOTE: Apple's own agent could not be turned off for uid $agent_dev, so a login may name it in SSH_AUTH_SOCK; guard status says which"
	fi
	[ -z "$agent_upstream" ] || echo "   the proxy fronts $agent_upstream for uid $agent_dev, not Apple's agent"
	stamp "Apple's agent turned off"
	if gui_uids | grep -qx "$agent_dev"; then
		for ai_job in "$ssh_keys_label:$ssh_keys_plist" "$ssh_agent_label:$ssh_agent_plist"; do
			ai_label="${ai_job%%:*}"
			if launchctl print "gui/$agent_dev/$ai_label" > /dev/null 2>&1; then
				# Loaded already, as an upgrade finds it: the proxy runs the new
				# program; the keys' agent keeps the keys it holds.
				[ "$ai_label" != "$ssh_agent_label" ] || launchctl kickstart -k "gui/$agent_dev/$ai_label" > /dev/null 2>&1 \
					|| echo "   NOTE: could not start $ai_label again in uid $agent_dev's login; until the next login the program before this one runs"
			else
				launchctl bootstrap "gui/$agent_dev" "${ai_job#*:}" || echo "   NOTE: could not load $ai_label into uid $agent_dev's login; it loads at the next login"
			fi
		done
		stamp "the keys' agent and the proxy loaded or restarted"
		echo "   loaded into uid $agent_dev's running login: what it starts from now on finds Guard's agent in SSH_AUTH_SOCK"
		echo "   NOTE: terminals and apps already open keep the SSH_AUTH_SOCK they started with, Apple's agent, which a session started from them is now refused; log out and in once, so that every program finds Guard's agent, then load your keys with ssh-add"
	else
		echo "   uid $agent_dev is not logged in: both jobs load at its next login"
	fi
	agents_not_fronted "$agent_dev"
}

# Decoy credentials: offered at install and
# off unless --canaries asks; planted by the guard command as the developer
# and recorded in Guard's register. An upgrade keeps what is there, a decoy
# found gone or changed recorded as left removed; --no-canaries removes
# every decoy still as planted. Nothing here stops the install.
canaries_step() {
	cs_dev="$(agent_developer "$agent_who")" || cs_dev=""
	case "$canaries" in
	on)
		if [ -z "$cs_dev" ]; then
			echo "   canaries: NOTE: none planted: no developer is known; install again with --developer USER, or run sudo guard canaries on"
			return 0
		fi
		set -- on --user "$cs_dev"
		;;
	off) set -- off ;;
	*)
		if [ ! -f "$home/canaries.json" ]; then
			echo "   canaries: off: install with --canaries, or run sudo guard canaries on, to plant decoy credentials nothing legitimate reads, whose every touch is told"
			return 0
		fi
		set -- reconcile
		;;
	esac
	if cs_out="$("$bin/guard" canaries "$@" 2>&1)"; then
		printf '%s\n' "$cs_out" | sed 's/^/   canaries: /'
	else
		printf '%s\n' "$cs_out" | sed 's/^/   canaries: /'
		echo "   canaries: NOTE: guard canaries $1 did not finish; guard status says what is watched"
	fi
}

# The state --analyse-detector gave DETECTOR, or nothing.
analyse_state_given() {
	printf '%s\n' "$an_states" | sed -n "s/^$1=//p" | head -n 1
}
# The analyser's detectors map as JSON, or nothing when it names none: each
# detector --analyser-hold names, hold unless --analyse-detector gives it
# another state, then each other detector --analyse-detector names. Every
# name was checked against Guard's own, so none needs escaping.
analyse_detectors_json() {
	adj_seen=" "
	adj_text=""
	while IFS= read -r adj_d; do
		[ -n "$adj_d" ] || continue
		case "$adj_seen" in *" $adj_d "*) continue ;; esac
		adj_seen="$adj_seen$adj_d "
		adj_s="$(analyse_state_given "$adj_d")"
		adj_text="$adj_text${adj_text:+, }\"$adj_d\": \"${adj_s:-hold}\""
	done <<EOF
$an_hold
$(printf '%s\n' "$an_states" | sed -n 's/=.*//p')
EOF
	[ -z "$adj_text" ] || printf '{%s}' "$adj_text"
}
# Whether the detectors map $1 has a detector told or hold, the two states
# whose alerts guard-analyse watch sends to guardd when push is true.
analyse_delivers() {
	case "$1" in
	*'": "told"'* | *'": "hold"'*) return 0 ;;
	esac
	return 1
}
# The detectors map of an analyser configuration already there, set by
# analyse_detectors_json when --analyser-hold or --analyse-detector gave
# one, each detector neither names kept, but one held that a new list of those
# held leaves out. The rest of the file is kept except push, which follows the
# map: true when a detector is told or hold, false when none is. Set on a copy,
# checked, then renamed over it. A file the owner broke is left as it is, and
# said.
analyse_set_detectors() {
	[ "$an_hold_given" = yes ] || [ -n "$an_states" ] || return 0
	for asd_line in $(installed_analyse_states); do
		[ -z "$(analyse_state_given "${asd_line%%=*}")" ] || continue
		! printf '%s\n' "$an_hold" | grep -q -x -e "${asd_line%%=*}" || continue
		case "$asd_line:$an_hold_given$an_action_given" in *=hold:yes* | *=hold:*off) continue ;; esac
		an_states="$an_states$asd_line
"
	done
	asd_json="$(analyse_detectors_json)"
	asd_push=false
	if analyse_delivers "$asd_json"; then asd_push=true; fi
	rm -f "$analyse_config.new"
	if cp "$analyse_config" "$analyse_config.new" && plutil -replace detectors -json "$asd_json" "$analyse_config.new" \
		&& plutil -replace push -bool "$asd_push" "$analyse_config.new" \
		&& valid_json "$analyse_config.new" && chown root:wheel "$analyse_config.new" && chmod 644 "$analyse_config.new" \
		&& mv -f "$analyse_config.new" "$analyse_config"; then
		echo "   analyse: detectors set in $analyse_config: $asd_json; every other detector is shadow"
		if [ "$asd_push" = true ]; then
			echo "   analyse: push is true in it: the analyser sends its told and hold alerts to guardd"
		else
			echo "   analyse: push is false in it: no detector is told or hold, so the analyser sends nothing to guardd"
		fi
	else
		rm -f "$analyse_config.new"
		echo "   analyse: NOTE: the detectors could not be set in $analyse_config, which is as it was; edit its detectors there"
	fi
}

# The analyser, off unless --analyse asks; an upgrade keeps it as
# it is, read from whether $analyse_config exists, unless --analyse or
# --no-analyse is given. stop_all has already stopped it above, so only
# $analyse = on writes its plist and loads it again here; off, its plist
# is removed, since launchd loads every LaunchDaemon's plist at boot. On,
# its configuration is written only if none is there yet, backend off
# until the owner names a model server in it, with push true if a detector
# is told or hold. Off, --no-analyse's own
# request removes it, so a later plain upgrade reads off again. Nothing
# here stops the install.
analyse_step() {
	write "$analyse_rotate_conf" 644 true "$(printf '%s\troot:wheel\t600\t3\t1024\t*\tN' "$logs/guard-analyse.err")"
	if [ "$analyse" = on ]; then
		private_log "$logs/guard-analyse.err" || true
		write "$analyse_plist" 644 valid_plist "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$analyse_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>$bin/guard-analyse</string>
		<string>watch</string>
		<string>--config</string>
		<string>$analyse_config</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>$logs/guard-analyse.err</string>
</dict>
</plist>"
		if [ -f "$analyse_config" ]; then
			echo "   analyse: on, kept: guard-analyse watch reads $analyse_config as root"
			analyse_set_detectors
		else
			as_json="$(analyse_detectors_json)"
			as_field=""
			as_push=no
			if analyse_delivers "$as_json"; then
				as_push=yes
				as_field=",
  \"push\": true"
			fi
			[ -z "$as_json" ] || as_field="$as_field,
  \"detectors\": $as_json"
			write "$analyse_config" 644 valid_json "{
  \"version\": 1,
  \"backend\": \"off\"$as_field
}"
			echo "   analyse: on: a configuration was written at $analyse_config, backend off until a model server is named in it"
			[ -z "$as_json" ] || echo "   analyse: detectors written to it: $as_json; every other detector is shadow"
			[ "$as_push" = no ] || echo "   analyse: push is true in it: the analyser sends its told and hold alerts to guardd"
		fi
		[ "$analyse_kept" = no ] || echo "   analyse: kept on from the installed configuration; --no-analyse turns it off"
		if launchctl bootstrap system "$analyse_plist"; then
			case "$level" in
			all) echo "   analyse: guard-analyse watch runs as root, reading guardd's decision log at level all, which writes every record of a session: a larger log, rotated and bounded as the log always is" ;;
			sessions) echo "   analyse: guard-analyse watch runs as root, reading guardd's decision log at level sessions, so it sees each program a session starts and no open, move, create or connect, which ten of its twelve detectors read; install again with --log-level all for them to see it" ;;
			*) echo "   analyse: guard-analyse watch runs as root, reading guardd's decision log at level $level, so it sees little beyond the blocks; install again with --log-level all for every detector to see what it reads" ;;
			esac
		else
			echo "   analyse: NOTE: guard-analyse watch could not be started; guard-setup status says what is loaded"
		fi
	else
		rm -f "$analyse_plist"
		if [ -f "$analyse_config" ]; then
			rm -f "$analyse_config"
			echo "   analyse: off, as --no-analyse asks: its configuration was removed"
		else
			echo "   analyse: off: install with --analyse to run guard-analyse watch as root, a model reading the decision log that tells of unusual sessions and blocks nothing"
			[ "$analyse_kept" = no ] || echo "   analyse: kept off from the installed configuration"
		fi
	fi
}

# guard-broker, off unless --broker asks, and then until --no-broker.
# With it, the job's files and broker.json, naming guard-cred by the hash
# read in step 1; without it, those and both programs removed, the job
# already stopped by stop_all. Its own store and grants file are the
# developer's and stay until uninstall.
broker_place() {
	if [ "$broker" = yes ]; then
		echo "6b. guard-broker's launchd job, started once guardd answers"
		write "$broker_config" 644 valid_json "{
  \"version\": 1,
  \"helper_cdhash\": \"$helper_cdhash\"
}"
		write "$broker_plist" 644 valid_plist "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$broker_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>$bin/guard-broker</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>ProcessType</key>
	<string>Standard</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>$logs/guard-broker.err</string>
</dict>
</plist>"
		write "$broker_rotate_conf" 644 true "$(printf '%s\troot:wheel\t600\t3\t1024\t*\tN' "$logs/guard-broker.err")"
		private_log "$logs/guard-broker.err"
		echo "   $broker_config names guard-cred by its code directory hash, $helper_cdhash"
		return 0
	fi
	bp_gone=""
	for bp_f in "$broker_plist" "$broker_rotate_conf" "$broker_config" "$bin/guard-broker" "$bin/guard-cred"; do
		if [ -e "$bp_f" ] || [ -L "$bp_f" ]; then
			rm -f "$bp_f"
			bp_gone="$bp_gone $bp_f"
		fi
	done
	[ -n "$bp_gone" ] || return 0
	echo "6b. guard-broker, off"
	echo "   removed$bp_gone"
	[ ! -f "$broker_grants" ] || echo "   kept $broker_grants until uninstall"
}
# Started only once guardd answers, since every request guard-broker
# takes asks guardd who is asking.
broker_start() {
	[ "$broker" = yes ] || return 0
	if launchctl bootstrap system "$broker_plist"; then
		echo "   broker: guard-broker runs as root"
	else
		echo "   broker: NOTE: guard-broker could not be started; guard-setup status says what is loaded"
	fi
}

# The steps step 11 runs once guardd is known to be running, whether it is
# shown to enforce or only not shown to fail: canaries, the
# analyser and guard-broker read nothing from the self-test's own verdict,
# only from what was asked for and what is already installed, and the
# remote switch, written only once guardd already answers without it, is
# no less safe to write with the verdict unknown than with it confirmed.
# Only a confirmed not_enforced, which rolls the install back, skips them:
# there is then no live guardd left running for canaries_step,
# analyse_step or broker_start to act on, and nothing for the remote
# switch to be written onto either. False only when remote_last itself
# could not turn the switch on.
finish_install_steps() {
	canaries_step
	analyse_step
	broker_start
	[ "$remote" != off ] || return 0
	[ "$ho_remote_first" != yes ] || return 0
	remote_last
}

# An option and its --no- opposite, NAME, given in one command.
opposite() { die "--$1 and --no-$1 ask for opposite things"; }

cmd_install() {
	# Set by staging alone: never a program root runs, named by the caller.
	src=""
	from=""
	release=""
	expect_sums=""
	extra_roots=""
	extra_consumers=""
	# Whether Homebrew's gh is bound: as asked, else as installed.
	bind_tools=""
	# guard-broker's own expected cdhash: given this run, or not written
	# at all, never kept from an earlier install.
	broker_cdhash=""
	# The content filter's own expected cdhash: given this run, or not
	# written, never kept from an earlier install.
	filter_cdhash=""
	# The credential broker: as asked, else as installed. The two
	# hashes are read from its programs as staged.
	broker=""
	broker_read=""
	helper_cdhash=""
	no_root=no
	no_consumer=no
	max=""
	keep=""
	# The decision log keeps guardd's decisions and each session's start,
	# unless the analyser is on, which needs sessions to see more than blocks; the test
	# suites that score whole runs ask for all (guardd's record::LogLevel).
	# Left empty until the analyser switch is resolved, below.
	level=""
	# Blocks go to the unified log only when asked (guardd's forward_blocks);
	# with neither option, an upgrade keeps what the installed configuration
	# says.
	forward=""
	# The foothold switches (guardd's footholds), remote and exposed told and
	# content off unless asked for; with none given, an upgrade keeps what the
	# installed configuration says.
	remote=""
	content=""
	handlers=""
	handlers_given=no
	exposed=""
	# The network layer's switches (guardd's network), told on a fresh install
	# and else off unless asked for; with none given, an upgrade keeps what
	# the installed configuration says.
	net=""
	net_agents=""
	net_remote=""
	# Another process's task ports (guardd's other_process), refused, the read
	# port too, unless asked; with none given, an upgrade keeps what the
	# installed configuration says.
	other=""
	other_read=""
	# What a session's access to a removable or shared volume comes to
	# (guardd's volumes), told unless asked otherwise, and the volumes named as
	# the developer's own; with none given, an upgrade keeps what the
	# installed configuration says.
	vol=""
	vol_own=""
	vol_own_given=no
	vol_own_none=no
	# A session's run of sudo and the rest that would make it root (guardd's
	# session_root), refused unless asked; with none given, an upgrade keeps
	# what the installed configuration says.
	session_root=""
	# A file named like Guard's command put on the PATH (guardd's
	# path_lookalike), refused unless asked; with none given, an upgrade
	# keeps what the installed configuration says.
	lookalike=""
	# What a session runs (guardd's session_tools), told unless asked; with
	# none given, an upgrade keeps what the installed configuration says.
	tools=""
	# A disguised name or program (guardd's disguise), the same way.
	disguise=""
	# A change to a record of what happened (guardd's traces), the same way.
	traces=""
	# The probing tripwire (guardd's tripwire), told past
	# 5 within 600 s unless asked; with none given, an upgrade keeps what
	# the installed configuration says.
	trip=""
	trip_n=""
	trip_s=""
	over_ssh=no
	run=""
	grant=no
	version=unknown
	was="an unknown version"
	# Guard's SSH agent, on unless --no-ssh-agent turned it off; decided once
	# the payload is checked, before anything is stopped.
	agent_wanted=""
	agent_kept=no
	agent_who=""
	agent_upstream_given=""
	agent_on=no
	agent_dev=""
	agent_upstream=""
	agent_why=""
	keys_text=""
	# Decoy credentials: on or off when asked, else as they are.
	canaries=""
	# The analyser: on or off when asked, else kept as it is, read
	# from whether its configuration exists.
	analyse=""
	# What guardd does with the analyser's request that a session be paused
	# (guardd's analyser), off unless asked for, and the states of the
	# analyser's detectors, NAME=STATE a line; each not given is kept as
	# installed.
	an_action=""
	an_hold=""
	an_per_day=""
	an_states=""
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--canaries) canaries=on; shift ;;
		--no-canaries) canaries=off; shift ;;
		--analyse) analyse=on; shift ;;
		--no-analyse) analyse=off; shift ;;
		--analyser-action) an_action="${2:?--analyser-action off, told or paused}"; shift 2 ;;
		--analyser-hold) safe "${2:?--analyser-hold DETECTOR}" --analyser-hold; an_hold="$an_hold$2
"; shift 2 ;;
		--analyser-per-day) an_per_day="${2:?--analyser-per-day N}"; shift 2 ;;
		--analyse-detector) safe "${2:?--analyse-detector DETECTOR=off, shadow, told or hold}" --analyse-detector; an_states="$an_states$2
"; shift 2 ;;
		--bind-tools) bind_tools=yes; shift ;;
		--no-bind-tools) bind_tools=no; shift ;;
		--broker) [ "$broker" != no ] || opposite broker; broker=yes; shift ;;
		--no-broker) [ "$broker" != yes ] || opposite broker; broker=no; shift ;;
		--ssh-agent) [ "$agent_wanted" != no ] || opposite ssh-agent; agent_wanted=yes; shift ;;
		--no-ssh-agent) [ "$agent_wanted" != yes ] || opposite ssh-agent; agent_wanted=no; shift ;;
		--no-root) no_root=yes; shift ;;
		--no-consumer) no_consumer=yes; shift ;;
		--ssh-agent-upstream) agent_upstream_given="${2:?--ssh-agent-upstream PATH}"; safe "$agent_upstream_given" --ssh-agent-upstream; shift 2 ;;
		--developer) agent_who="${2:?--developer USER}"; safe "$agent_who" --developer; shift 2 ;;
		--remote-sessions) remote="${2:?--remote-sessions off, told or refused}"; shift 2 ;;
		--content-sessions) content="${2:?--content-sessions off, told or refused}"; shift 2 ;;
		--exposed-sessions) exposed="${2:?--exposed-sessions off, told or refused}"; shift 2 ;;
		--network) net="${2:?--network off, told or on}"; shift 2 ;;
		--network-agents) net_agents="${2:?--network-agents told or refused}"; shift 2 ;;
		--network-remote) net_remote="${2:?--network-remote off, told or refused}"; shift 2 ;;
		--other-process) other="${2:?--other-process off, told or refused}"; shift 2 ;;
		--other-process-read) other_read="${2:?--other-process-read off, told or refused}"; shift 2 ;;
		--volumes) vol="${2:?--volumes off, told or refused}"; shift 2 ;;
		--volume-own)
			volume_mount_ok "${2:?--volume-own MOUNT}" --volume-own
			vol_own="$vol_own$2
"
			vol_own_given=yes
			shift 2
			;;
		--no-volume-own) vol_own_none=yes; vol_own_given=yes; shift ;;
		--session-root) session_root="${2:?--session-root off, told or refused}"; shift 2 ;;
		--path-lookalike) lookalike="${2:?--path-lookalike off, told or refused}"; shift 2 ;;
		--session-tools) tools="${2:?--session-tools off or told}"; shift 2 ;;
		--traces) traces="${2:?--traces off, told or refused}"; shift 2 ;;
		--disguise) disguise="${2:?--disguise off or told}"; shift 2 ;;
		--tripwire) trip="${2:?--tripwire off, told, paused or stopped}"; shift 2 ;;
		--tripwire-threshold) trip_n="${2:?--tripwire-threshold N}"; shift 2 ;;
		--tripwire-window-s) trip_s="${2:?--tripwire-window-s SECONDS}"; shift 2 ;;
		--handler) safe "${2:?}" --handler; handlers="$handlers$2
"; handlers_given=yes; shift 2 ;;
		--remote-over-ssh) over_ssh=yes; shift ;;
		--from) from="$(absolute "${2:?--from DIR}")"; shift 2 ;;
		--release) release="$(absolute "${2:?--release DIR}")"; shift 2 ;;
		--allow-older) allow_older=yes; shift ;;
		--handover) handover="${2:?--handover auto or off}"; shift 2 ;;
		--expect-sums)
			expect_sums="$(printf '%s' "${2:?--expect-sums HEX}" | tr 'A-F' 'a-f')"
			case "$expect_sums" in
			*[!0-9a-f]*) die "--expect-sums takes the SHA-256 of SHA256SUMS, 64 hex digits" ;;
			esac
			[ "${#expect_sums}" -eq 64 ] || die "--expect-sums takes the SHA-256 of SHA256SUMS, 64 hex digits"
			shift 2
			;;
		--root) safe "${2:?}" --root; extra_roots="$extra_roots$2
"; shift 2 ;;
		--consumer) safe "${2:?}" --consumer; extra_consumers="$extra_consumers$2
"; shift 2 ;;
		--broker-cdhash)
			broker_cdhash="$(printf '%s' "${2:?--broker-cdhash HEX}" | tr 'A-F' 'a-f')"
			case "$broker_cdhash" in
			*[!0-9a-f]*) die "--broker-cdhash takes guard-broker's own code directory hash, 40 hex digits" ;;
			esac
			[ "${#broker_cdhash}" -eq 40 ] || die "--broker-cdhash takes guard-broker's own code directory hash, 40 hex digits"
			case "$broker_cdhash" in
			0000000000000000000000000000000000000000) die "--broker-cdhash is all zero, which no real code directory hash is" ;;
			esac
			shift 2
			;;
		--filter-cdhash)
			filter_cdhash="$(printf '%s' "${2:?--filter-cdhash HEX}" | tr 'A-F' 'a-f')"
			case "$filter_cdhash" in
			*[!0-9a-f]*) die "--filter-cdhash takes guard-filter's own code directory hash, 40 hex digits" ;;
			esac
			[ "${#filter_cdhash}" -eq 40 ] || die "--filter-cdhash takes guard-filter's own code directory hash, 40 hex digits"
			case "$filter_cdhash" in
			0000000000000000000000000000000000000000) die "--filter-cdhash is all zero, which no real code directory hash is" ;;
			esac
			shift 2
			;;
		--log-max-bytes) max="${2:?}"; shift 2 ;;
		--log-keep) keep="${2:?}"; shift 2 ;;
		--log-level) level="${2:?}"; shift 2 ;;
		--forward-blocks) forward=true; shift ;;
		--no-forward-blocks) forward=false; shift ;;
		--run) safe "${2:?}" --run; run="$2"; shift 2 ;;
		--grant-full-disk-access-in-vm) grant=yes; shift ;;
		*) die "unknown option $1" ;;
		esac
	done
	case "$handover" in auto | off) ;; *) die "--handover is auto or off" ;; esac
	[ -z "$from" ] || [ -z "$release" ] || die "install takes --from or --release, not both"
	[ -n "$from" ] || [ -n "$release" ] || die "install needs --from DIR or --release DIR"
	[ -z "$expect_sums" ] || [ -z "$release" ] || die "--expect-sums checks a payload's origin; a release's is its own signature, so the two are not combined"
	[ "$agent_wanted" != no ] || [ -z "$agent_upstream_given" ] || die "--no-ssh-agent and --ssh-agent-upstream ask for opposite things"
	[ "$no_root" = no ] || [ -z "$extra_roots" ] || die "--no-root clears the list, so --root may not be given with it"
	[ "$no_consumer" = no ] || [ -z "$extra_consumers" ] || die "--no-consumer clears the list, so --consumer may not be given with it"
	case "$max$keep" in *[!0-9]*) die "--log-max-bytes and --log-keep take numbers" ;; esac
	case "$level" in '' | decisions | sessions | all) ;; *) die "--log-level is decisions, sessions or all" ;; esac
	if [ "$grant" = yes ] && ! sip_off; then
		die "--grant-full-disk-access-in-vm is only for test VMs with System Integrity Protection off; grant it in System Settings instead"
	fi
	# A setting that cannot be read would be taken for one never made.
	[ ! -f "$config" ] || valid_json "$config" \
		|| die "$config is damaged, so the settings in it cannot be kept. Nothing was changed. Put the file back from a backup, or remove Guard and install it again with the settings you want"
	unusual_before="$(unusual_settings 2> /dev/null)"
	max="${max:-$(installed_value log_max_bytes integer)}"
	max="${max:-52428800}"
	keep="${keep:-$(installed_value log_keep integer)}"
	keep="${keep:-5}"
	case "$max$keep" in *[!0-9]*) die "$config holds a log size or number that is not one; give --log-max-bytes and --log-keep" ;; esac
	[ -n "$extra_roots" ] || [ "$no_root" = yes ] || extra_roots="$(installed_added roots)"
	[ -n "$extra_consumers" ] || [ "$no_consumer" = yes ] || extra_consumers="$(installed_added consumers)"
	if [ -z "$broker" ]; then
		broker=no
		[ ! -f "$broker_plist" ] || broker=yes
	fi
	if [ -z "$agent_wanted" ]; then
		agent_wanted=yes
		if [ "$(installed_value ssh_agent.off bool)" = true ]; then
			[ -z "$agent_upstream_given" ] || die "--ssh-agent-upstream names the agent behind Guard's SSH agent, which was turned off; give --ssh-agent too"
			agent_wanted=no
			agent_kept=yes
		fi
	fi
	# The analyser switch: as given, or else kept as it is, read from
	# whether its configuration already exists, as canaries reads its
	# register. Resolved before the log level, below.
	analyse_was=off
	[ ! -f "$analyse_config" ] || analyse_was=on
	analyse_kept=no
	if [ -z "$analyse" ]; then
		analyse="$analyse_was"
		analyse_kept=yes
	fi
	# As installed while the analyser stays as it was, else decisions, or all
	# with the analyser on.
	[ -n "$level" ] || [ "$analyse" != "$analyse_was" ] || level="$(installed_value log_level string)"
	if [ -z "$level" ]; then
		level=decisions
		[ "$analyse" != on ] || level=all
	fi
	case "$level" in decisions | sessions | all) ;; *) die "$config holds the log level $level, which is not decisions, sessions or all; give --log-level" ;; esac
	forward_kept=no
	if [ -z "$forward" ]; then
		forward="$(installed_forward)"
		forward_kept=yes
	fi
	foothold_choice remote "$remote" told
	remote="$fc_v"
	remote_how="$fc_how"
	remote_was="$(installed_foothold remote)"
	remote_was="${remote_was:-off}"
	case "$remote" in off | told | refused) ;; *) die "--remote-sessions is off, told or refused" ;; esac
	# From an SSH login, the remote switch is never turned on
	# unasked, by default included, and Guard is never changed while it is
	# on. Asked only where the switch is or would be on, so an install with
	# it off is as before. While it is on, asked now, through the installed
	# guard, before anything is staged in Guard's folder, which R-008
	# refuses a remote session; the switch turned on now is asked below, and
	# so again is one on already whose audit session could not be read.
	ssh_why=""
	ssh_session=""
	[ "$remote_was" = off ] || remote_from_ssh
	foothold_choice content "$content" off
	content="$fc_v"
	content_how="$fc_how"
	case "$content" in off | told | refused) ;; *) die "--content-sessions is off, told or refused" ;; esac
	# A handler given with the content switch off would mean
	# nothing, so it is refused rather than dropped.
	if [ "$handlers_given" = yes ] && [ "$content" = off ]; then
		die "--handler names a content handler, which means something only with --content-sessions told or refused"
	fi
	# The handlers given, or else those installed; with content off, none.
	[ -n "$handlers" ] || handlers="$(installed_handlers)"
	[ "$content" != off ] || handlers=""
	if [ "$content" != off ] && [ -z "$handlers" ]; then
		die "--content-sessions $content needs --handler NAME=own:IDENTITY for at least one handler"
	fi
	foothold_choice exposed "$exposed" told
	exposed="$fc_v"
	exposed_how="$fc_how"
	case "$exposed" in off | told | refused) ;; *) die "--exposed-sessions is off, told or refused" ;; esac
	# The network switches, each as given, or as installed.
	net_kept=no
	if [ -z "$net" ]; then
		net="$(installed_network network string)"
		net_kept=yes
		if [ -z "$net" ] && [ ! -f "$config" ]; then
			net=told
			net_kept=no
		fi
	fi
	net="${net:-off}"
	case "$net" in off | told | on) ;; *) die "--network is off, told or on" ;; esac
	if [ "$net" = off ] && [ -n "$filter_cdhash" ]; then
		die "--filter-cdhash pins the filter guardd's channel admits; --network needs told or on too"
	fi
	if [ "$net" = off ] && [ -n "$net_agents$net_remote" ]; then
		die "--network-agents and --network-remote say how the network layer judges; --network needs told or on too"
	fi
	# guardd takes neither with the layer off, so turning it off drops both.
	if [ "$net" != off ]; then
		[ -n "$net_agents" ] || [ "$(installed_network agents_refused bool)" != true ] || net_agents=refused
		net_remote="${net_remote:-$(installed_network remote string)}"
	fi
	net_agents="${net_agents:-told}"
	case "$net_agents" in told | refused) ;; *) die "--network-agents is told or refused" ;; esac
	net_remote="${net_remote:-told}"
	case "$net_remote" in off | told | refused) ;; *) die "--network-remote is off, told or refused" ;; esac
	# Another process's task ports: each option as given, or as installed
	# where it is not given, so that stating one never changes the other.
	# Neither given nor installed, both are refused, the read port as the rest
	# where the rest is less strict; a read port kept from the install is held
	# to the rest as it is now, and never stricter, as guardd holds it.
	other_read_given="$other_read"
	other_kept=no
	if [ -z "$other" ]; then
		other="$(installed_other_process other_process)"
		[ -z "$other" ] || other_kept=yes
	fi
	if [ -z "$other_read" ]; then
		other_read="$(installed_other_process other_process_read)"
		[ -z "$other_read" ] || other_kept=yes
	fi
	other="${other:-refused}"
	case "$other" in off | told | refused) ;; *) die "--other-process is off, told or refused" ;; esac
	case "$other_read" in '' | off | told | refused) ;; *) die "--other-process-read is off, told or refused" ;; esac
	if [ -z "$other_read" ]; then
		other_read="$other"
	elif [ -z "$other_read_given" ]; then
		case "$other:$other_read" in
		off:told | off:refused | told:refused) other_read="$other" ;;
		esac
	fi
	case "$other:$other_read" in
	off:told | off:refused | told:refused) die "--other-process-read $other_read is stricter than --other-process $other, which holds the rest of the rule" ;;
	esac
	# The volumes as given, the setting and the list each kept as installed
	# where it is not given.
	[ -n "$vol" ] || vol="$(installed_volumes setting string)"
	vol="${vol:-told}"
	case "$vol" in off | told | refused) ;; *) die "--volumes is off, told or refused" ;; esac
	[ "$vol_own_none" = no ] || [ -z "$vol_own" ] || die "--no-volume-own clears the list, so --volume-own may not be given with it"
	[ "$vol_own_given" = yes ] || vol_own="$(installed_volume_own)"
	vol_own_count="$(printf '%s\n' "$vol_own" | awk 'NF {n++} END {print n + 0}')"
	[ "$vol_own_count" -le 64 ] || die "--volume-own may be given at most 64 times"
	# A session's run of sudo and the rest: as given, or as installed where it
	# is not given, else refused.
	session_root_kept=no
	if [ -z "$session_root" ]; then
		session_root="$(installed_other_process session_root)"
		[ -z "$session_root" ] || session_root_kept=yes
	fi
	session_root="${session_root:-refused}"
	case "$session_root" in off | told | refused) ;; *) die "--session-root is off, told or refused" ;; esac
	# A file named like Guard's command put on the PATH: as given, or as
	# installed where it is not given, else refused.
	lookalike_kept=no
	if [ -z "$lookalike" ]; then
		lookalike="$(installed_other_process path_lookalike)"
		[ -z "$lookalike" ] || lookalike_kept=yes
	fi
	lookalike="${lookalike:-refused}"
	case "$lookalike" in off | told | refused) ;; *) die "--path-lookalike is off, told or refused" ;; esac
	# What a session runs: as given, or as installed where it is not given,
	# else told.
	tools_kept=no
	if [ -z "$tools" ]; then
		tools="$(installed_other_process session_tools)"
		[ -z "$tools" ] || tools_kept=yes
	fi
	tools="${tools:-told}"
	case "$tools" in off | told) ;; *) die "--session-tools is off or told" ;; esac
	# A change to a record of what happened, the same way.
	traces_kept=no
	if [ -z "$traces" ]; then
		traces="$(installed_other_process traces)"
		[ -z "$traces" ] || traces_kept=yes
	fi
	traces="${traces:-refused}"
	case "$traces" in off | told | refused) ;; *) die "--traces is off, told or refused" ;; esac
	# A disguised name or program, the same way.
	disguise_kept=no
	if [ -z "$disguise" ]; then
		disguise="$(installed_other_process disguise)"
		[ -z "$disguise" ] || disguise_kept=yes
	fi
	disguise="${disguise:-told}"
	case "$disguise" in off | told) ;; *) die "--disguise is off or told" ;; esac
	# The tripwire, each of its three as given, or as installed; guardd takes
	# no count with it off, so turning it off drops both.
	trip="${trip:-$(installed_tripwire setting string)}"
	trip="${trip:-told}"
	case "$trip" in off | told | paused | stopped) ;; *) die "--tripwire is off, told, paused or stopped" ;; esac
	if [ "$trip" = off ] && [ -n "$trip_n$trip_s" ]; then
		die "--tripwire-threshold and --tripwire-window-s set the tripwire's count; with --tripwire off nothing is counted"
	fi
	trip_n="${trip_n:-$(installed_tripwire threshold integer)}"
	trip_n="${trip_n:-5}"
	trip_s="${trip_s:-$(installed_tripwire window_s integer)}"
	trip_s="${trip_s:-600}"
	# No leading zero, which the configuration's JSON
	# cannot hold, so the install never stops guardd to write one.
	case "$trip_n" in '' | *[!0-9]* | 0*) die "--tripwire-threshold is a whole number of refusals from 1 to 64" ;; esac
	[ "${#trip_n}" -le 2 ] && [ "$trip_n" -ge 1 ] && [ "$trip_n" -le 64 ] || die "--tripwire-threshold is a whole number of refusals from 1 to 64"
	case "$trip_s" in '' | *[!0-9]* | 0*) die "--tripwire-window-s is a whole number of seconds from 1 to 86400" ;; esac
	[ "${#trip_s}" -le 5 ] && [ "$trip_s" -ge 1 ] && [ "$trip_s" -le 86400 ] || die "--tripwire-window-s is a whole number of seconds from 1 to 86400"
	# The analyser's hold, each option as given, or as installed where it is
	# not given, so that stating one never changes another; the action off
	# given drops the installed list and number with it. Judged as guardd
	# judges its configuration, so that the install never writes one guardd
	# would refuse: absent is the action off, a list needs an action that is
	# not off, and the action told or paused needs a list.
	an_action_given="$an_action"
	an_hold_given=no
	[ -z "$an_hold" ] || an_hold_given=yes
	case "$an_action" in '' | off | told | paused) ;; *) die "--analyser-action is off, told or paused" ;; esac
	check_analyser_names "$an_hold" --analyser-hold
	an_kept=no
	if [ "$an_action_given" != off ]; then
		if [ -z "$an_action" ]; then
			an_action="$(installed_analyser action string)"
			[ -z "$an_action" ] || an_kept=yes
		fi
		if [ -z "$an_hold" ]; then
			an_hold="$(installed_analyser_detectors)"
			[ -z "$an_hold" ] || an_kept=yes
			check_analyser_names "$an_hold" "the installed configuration's analyser"
		fi
		if [ -z "$an_per_day" ]; then
			an_per_day="$(installed_analyser per_day integer)"
			[ -z "$an_per_day" ] || an_kept=yes
		fi
	fi
	case "$an_action" in
	'' | off | told | paused) ;;
	*) die "the installed configuration's analyser action is $an_action, not off, told or paused; give --analyser-action to replace it" ;;
	esac
	an_action="${an_action:-off}"
	if [ "$an_action" = off ] && [ -n "$an_hold$an_per_day" ]; then
		die "--analyser-hold and --analyser-per-day mean something only with --analyser-action told or paused; the action is off, so nothing is held"
	fi
	if [ "$an_action" != off ] && [ -z "$an_hold" ]; then
		die "--analyser-action $an_action needs --analyser-hold DETECTOR for at least one detector, the only ones whose requests guardd takes"
	fi
	if [ -n "$an_per_day" ]; then
		case "$an_per_day" in *[!0-9]* | 0*) die "--analyser-per-day is a whole number from 1 to 24" ;; esac
		[ "${#an_per_day}" -le 2 ] && [ "$an_per_day" -ge 1 ] && [ "$an_per_day" -le 24 ] || die "--analyser-per-day is a whole number from 1 to 24"
	fi
	an_per_day="${an_per_day:-3}"
	# The detectors' states given, each DETECTOR=STATE, a detector once.
	an_state_names=""
	while IFS= read -r an_line; do
		[ -n "$an_line" ] || continue
		case "$an_line" in
		*=*) ;;
		*) die "--analyse-detector takes DETECTOR=STATE, not $an_line" ;;
		esac
		case "$an_line" in
		"$outside_detector=told" | "$outside_detector=hold") die "$outside_detector watches what runs outside every session, so it is off or shadow, not ${an_line#*=}" ;;
		esac
		case "${an_line#*=}" in
		off | shadow | told | hold) ;;
		*) die "--analyse-detector $an_line: the state is off, shadow, told or hold" ;;
		esac
		an_state_names="$an_state_names${an_line%%=*}
"
	done <<EOF
$an_states
EOF
	check_analyser_names "$an_state_names" --analyse-detector "$outside_detector"
	if [ -n "$an_states" ] && [ "$analyse" != on ]; then
		die "--analyse-detector sets a detector in the analyser's own configuration, which only --analyse writes; the analyser is off"
	fi

	# Every check comes before anything running is stopped.
	if [ -n "$release" ]; then
		stage_release
	else
		stage_payload
	fi
	version="$(cat "$src/VERSION" 2> /dev/null || echo unknown)"
	safe "$version" VERSION
	check_floor "$version"
	# Each handler, given or kept, judged by the guardd being
	# installed as its configuration will be, so that one it would refuse
	# stops the install here, before anything running is stopped.
	ch_ifs="$IFS"
	IFS='
'
	for ch_line in $handlers; do
		check_handler "$ch_line" || die "guardd would refuse the handler $ch_line, so nothing was changed"
	done
	IFS="$ch_ifs"
	# The switch turned on now, or on already but its audit session unread
	# through an older installed guard, asked once the payload whose guard
	# reads it is staged, before anything running is stopped.
	if { [ "$remote_was" = off ] && [ "$remote" != off ]; } || { [ "$remote_was" != off ] && [ -z "$ssh_session" ]; }; then
		remote_from_ssh
	fi
	if [ "$remote" != off ] && [ -z "$ssh_why" ]; then
		ssh_open="$(ssh_logins_open)"
		if [ -n "$ssh_open" ]; then
			# Paths a session can choose: cleaned, and at most three named.
			ssh_named="$(printf '%s\n' "$ssh_open" | head -n 3 | paste -s -d ',' - | sed 's/,/, /g')"
			ssh_more=$(($(printf '%s\n' "$ssh_open" | wc -l) - 3))
			[ "$ssh_more" -le 0 ] || ssh_named="$ssh_named, and $ssh_more more"
			printf '   NOTE: %s\n' "$(clean "an SSH login or mosh session of uid $SUDO_UID, who ran sudo, is open ($ssh_named); it does not stop this install, but with the remote switch on each SSH login is a session, so a shell reached through one cannot change Guard")"
		fi
	fi
	# Guard's SSH agent: for whom, the keys' job from Apple's own, and the
	# agent fronted, judged by the guardd being installed.
	if [ "$agent_wanted" = yes ]; then
		agent_dev="$(agent_developer "$agent_who")" || die "--developer $agent_who is not a person's account on this Mac, so nothing was changed"
		if [ -z "$agent_dev" ]; then
			agent_why="no developer could be named, as when install runs from a root shell; install again with --developer USER to turn it on"
		elif keys_text="$(keys_job_text)"; then
			agent_on=yes
			agent_upstream="${agent_upstream_given:-$(installed_agent_upstream)}"
			if [ -n "$agent_upstream" ]; then
				safe "$agent_upstream" "the SSH agent's upstream"
				check_upstream "$agent_upstream" || die "guardd would refuse $agent_upstream as the agent its proxy fronts, so nothing was changed"
			fi
		else
			agent_why="$keys_text"
		fi
	fi
	say "installing Guard $version"
	if [ -n "$release" ]; then
		echo "   it is a release the key list and manifest in $release name, verified against them by $bin/guard update verify"
	else
		echo "   every file in $from matches its SHA256SUMS"
		if [ -n "$expect_sums" ]; then
			echo "   and SHA256SUMS is the one --expect-sums names"
		else
			echo "   NOTE: where the payload came from is not checked; --expect-sums would check it"
		fi
	fi
	# Managed settings are written as root only into folders only root can
	# write; anywhere else, the step is left out and says so.
	hooks_claude=yes
	root_only "$dropin_dir" || hooks_claude=no
	hooks_codex=yes
	root_only "$codex_dir" || hooks_codex=no
	link_user="$(link_maker)"
	# Over an install in slot b, it is slot b that is replaced.
	adopt_slot

	# An install never changes what the guards file or the logs hold.
	if [ -d "$previous" ] || { daemon_installed && [ -f "$config" ]; }; then
		upgrading=yes
		keep_previous
		[ ! -f "$guards" ] || echo "   the guards file stays as it is: $(grep -o '"inode"' "$guards" | wc -l | tr -d ' ') exception(s)$(grep -q '"pause_until_unix": *[0-9]' "$guards" && echo ', and a pause')"
	fi
	# Over a daemon that can be handed over from, the new guardd goes in the
	# other slot and the old is left running until the new has taken over.
	if [ "$upgrading" = yes ]; then
		handover_capable
	fi
	if [ "$ho_mode" = yes ]; then
		use_slot "$ho_new"
		keep_guardd=yes
		# The remote switch is written last so that an install run from an SSH
		# login is whole whatever the switch makes of the login; a restart to
		# read it is a gap, so from anywhere else it is in the first
		# configuration, which the new daemon must answer with.
		if [ "$remote" != off ] && [ -z "$ssh_why" ]; then
			ho_remote_first=yes
		fi
	fi
	# The programs and the configuration are staged as .new files, beside
	# what is already there, checked whole before any of them is renamed
	# into place: a failure on any one of them, or a signal, leaves every
	# TARGET exactly as it was, with nothing to roll back (on_exit and
	# cleanup drop the staged copies and the backup this run made).
	about_to_place
	echo "1. Programs, root's, in $bin"
	mkdir -p "$bin" "$logs"
	chown root:wheel "$home" "$bin" "$logs"
	chmod 755 "$home" "$bin"
	chmod 750 "$logs"
	# Every log root's alone, those an earlier version made readable too.
	find "$logs" -maxdepth 1 -type f -exec chmod 600 {} +
	private_log "$logs/guardd.err"
	# The self-test's own probe target, made once,
	# outside any session, and never recreated: R-008 refuses a session's
	# read of it the same as the canary register, so no session, root
	# included, can occupy or otherwise interfere with the one thing the
	# self-test's own gate needs to be sure of.
	[ -f "$home/selftest-sentinel" ] || write "$home/selftest-sentinel" 644 true "guard self-test sentinel. Not a credential."
	placing=""
	for p in $programs; do
		case " $broker_programs " in *" $p "*) [ "$broker" = yes ] || continue ;; esac
		placing="$placing $p"
	done
	for p in $placing; do
		stage_put "$src/bin/$p" "$bin/$p" "bin/$p"
	done
	# guardd, in the working slot, so that the other slot can hold another
	# version.
	mkdir -p "$(slot_dir "$slot")"
	chown root:wheel "$home/slots" "$(slot_dir "$slot")"
	chmod 755 "$home/slots" "$(slot_dir "$slot")"
	stage_bundle "$(slot_bundle "$slot")"
	# guardd lets this guard, as root outside every session, read and move
	# the broker store and its key, known by its code directory hash, read
	# from the copy just staged and checked, as find_consumers reads a tool's.
	if ! gc_sig="$(codesign -dv --verbose=4 "$bin/guard.new" 2>&1)"; then
		die "$bin/guard.new is not signed, so guardd cannot know it by its code directory hash; it is not installed"
	fi
	guard_cdhash="$(printf '%s\n' "$gc_sig" | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f')"
	case "$guard_cdhash" in
	*[!0-9a-f]* | 0000000000000000000000000000000000000000) guard_cdhash="" ;;
	esac
	[ "${#guard_cdhash}" -eq 40 ] || die "no code directory hash can be read from $bin/guard.new; it is not installed"
	# The broker's two the same way, from the copies about to be placed.
	if [ "$broker" = yes ]; then
		broker_read="$(cdhash_of "$bin/guard-broker.new")"
		helper_cdhash="$(cdhash_of "$bin/guard-cred.new")"
		[ -n "$broker_read" ] || die "codesign reads no code directory hash from the payload's guard-broker, so guardd could not admit it"
		[ -n "$helper_cdhash" ] || die "codesign reads no code directory hash from the payload's guard-cred, so guard-broker could not know it"
	fi

	echo "2. The configuration"
	# OpenCode, and the native binary Copilot CLI's npm loader starts, are
	# signed by their teams. Gemini CLI, Copilot CLI's loader, Cursor's
	# agent, Aider, Cline's launcher and OpenClaw are scripts, named by the
	# end of their script's path whatever the folder npm, Homebrew, uv or
	# pipx put them in and their version. No team is published for Kiro CLI,
	# Amazon Q before it or Cline's native program, so the first two go by
	# their programs' names and the last by its npm package. Neither `q` nor
	# `cline` alone is an agent, nor `kiro`, the editor, nor `kiro-cli-term`
	# and `qterm`, which the developer's own shell runs in.
	roots="$(printf '%s\n' \
		claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code codex:team:2DC432GLL2:codex \
		opencode:team:5NZ4Q7NXJ4:opencode \
		copilot_cli:team:VEKTX9H2N7:copilot \
		"gemini_cli:script:/node_modules/@google/gemini-cli/bundle/gemini.js" \
		"copilot_cli:script:/node_modules/@github/copilot/npm-loader.js" \
		"cursor_agent:script:/.local/share/cursor-agent/versions/*/cursor-agent" \
		"cursor_agent:script:/.local/share/cursor-agent/versions/*/index.js" \
		"cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/cursor-agent" \
		"cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/index.js" \
		"aider:script:/bin/aider" \
		kiro_cli:file:kiro-cli kiro_cli:file:kiro-cli-chat kiro_cli:file:qchat \
		"cline:script:/node_modules/cline/bin/cline" \
		"cline:script:/node_modules/cline/dist/cli.mjs" \
		"cline:path:/**/node_modules/cline/bin/*" "cline:path:/**/node_modules/@cline/*/bin/cline" \
		"openclaw:script:/node_modules/openclaw/openclaw.mjs" \
		"openclaw:script:/node_modules/openclaw/dist/index.js" \
		"openclaw:script:/node_modules/openclaw/dist/entry.js" \
		install_script:npm build_script:cargo build_script:python build_script:ruby "$(own_last roots)" "$extra_roots" | awk '!seen[$0]++' | json_strings)"
	# kubectl, the Docker CLI and, where asked, gh, bound only from where
	# find_consumers says.
	bind_gh="${bind_tools:-no}"
	only_gh=""
	if [ -z "$bind_tools" ]; then
		only_gh="$(installed_consumers | awk '/^gh:cdhash:/')"
		[ -z "$only_gh" ] || bind_gh=yes
	fi
	find_consumers
	case "$only_gh/$found_consumers" in
	?*/*gh:cdhash:*) echo "   Homebrew's gh stays bound, as it was installed; --no-bind-tools unbinds it" ;;
	esac
	installed_consumers | grep -e '^kubectl:' -e '^docker:' | while IFS= read -r co_was; do
		printf '%s\n' "$found_consumers" "$extra_consumers" | grep -q "^${co_was%%:*}:" || echo "   NOTE: $(clean "$co_was") is no longer bound, since no ${co_was%%:*} that Guard binds is found now"
	done
	# ssh is bound for the SSH agent alone: from a session it may connect
	# to the developer's agent (R-007) and link its multiplexing sockets in
	# ~/.ssh, but no tool opens an SSH key from a session, ssh included,
	# since ssh hands a key it reads to an agent its caller names. Sessions
	# use keys through the agent.
	# .netrc's consumers are curl and git's HTTPS helper, by the signing
	# identities seen opening it. Package registry tokens have none:
	# publishing is done from the developer's own terminal. Terraform is
	# signed by its team; the Google Cloud and Azure CLIs are scripts, so
	# nothing in a session reads their credentials.
	consumers="$(printf '%s\n' \
		ssh:platform:com.apple.ssh git:platform:com.apple.git gh:team:VEKTX9H2N7:gh \
		aws:team:94KV3E626L:7d7ae5-aws netrc:platform:com.apple.curl netrc:platform:com.apple.git-remote-http \
		"$(own_last consumers)" "$found_consumers" "$extra_consumers" | awk '!seen[$0]++' | json_strings)"
	run_field=""
	[ -z "$run" ] || run_field=",
  \"run\": \"$run\""
	if [ -n "$broker_cdhash" ]; then
		bo_what="no guard-broker is installed without --broker"
		[ -z "$broker_read" ] || bo_what="the guard-broker installed reads $broker_read"
		echo "   NOTE: TEST-ONLY OVERRIDE: --broker-cdhash has guardd admit as guard-broker only a program with code directory hash $broker_cdhash; $bo_what"
	elif [ "$broker" = yes ]; then
		broker_cdhash="$broker_read"
		echo "   guardd admits as guard-broker only the program installed, code directory hash $broker_cdhash"
	fi
	# The remote switch is written last of all, once guardd answers without
	# it, so that an install run from an SSH login is whole
	# whatever the switch then makes of the login.
	if [ "$ho_remote_first" = yes ]; then
		write_config "$remote"
	else
		write_config off
	fi
	if [ "$ho_remote_first" = yes ]; then
		echo "   what an SSH login runs is a session of its own, $remote (told by default), written with the first configuration, since a restart to read it later would leave nothing enforcing"
	elif [ "$remote" != off ]; then
		echo "   what an SSH login runs is a session of its own, $remote (told by default), written as the install's last step"
	else
		echo "   what an SSH login runs is the developer's, in no session: the remote switch is off (told by default)"
	fi
	foothold_said remote "$remote" "$remote_how"
	if [ "$content" != off ]; then
		echo "   what a named content handler starts is a session of its own, $content (off by default): $(printf '%s\n' "$handlers" | sed -n 's/=.*//p' | sort -u | tr '\n' ' ')"
		[ "$content_how" != kept ] || echo "   kept from the installed configuration; --content-sessions off turns it off"
	fi
	if [ "$exposed" != off ]; then
		echo "   what a program listening beyond loopback starts is a session of its own, $exposed, the listeners listed once a minute (told by default)"
	else
		echo "   what a program listening beyond loopback starts is the developer's, in no session: the exposed switch is off (told by default)"
	fi
	foothold_said exposed "$exposed" "$exposed_how"
	if [ "$net" != off ]; then
		echo "   where a session's connections and sends go is recorded, $net (told by default on a fresh install): agents' other destinations $net_agents, a remote login's $net_remote; guardd reads its sessions' sockets, so one opened and closed at once can be missed, and none is refused: that needs the filter, whose channel guardd serves at $network_service.$slot, and no filter is installed"
		if [ -n "$filter_cdhash" ]; then
			echo "   guardd's channel admits as guard-filter only a program with code directory hash $filter_cdhash, beside the identifier"
		else
			echo "   guardd's channel admits as guard-filter any program signed with the identifier alone, an ad hoc signature being easy to make; --filter-cdhash HEX pins the hash"
		fi
		[ "$net_kept" = no ] || echo "   kept from the installed configuration; --network off turns it off"
	fi
	echo "   a session's request for another process's task control port, or to suspend it: $other; for its task read port: $other_read (both refused by default)"
	[ "$other_kept" = no ] || [ "$other:$other_read" = refused:refused ] || echo "   kept from the installed configuration; --other-process refused --other-process-read refused gives the default"
	case "$vol" in
	off) echo "   a session's access to a removable or shared volume is not judged: --volumes off (told by default)" ;;
	*) echo "   a session's access to a removable or shared volume, outside its project, is $vol once per session and volume (told by default; refused covers a write by code from outside alone); $vol_own_count named as the developer's own" ;;
	esac
	echo "   a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program Apple did not sign: $session_root (refused by default)"
	[ "$session_root_kept" = no ] || [ "$session_root" = refused ] || echo "   kept from the installed configuration; --session-root refused gives the default"
	echo "   a session's putting a file named like Guard's command, guard among them, in a folder on the PATH that R-013 names: $lookalike (refused by default; a folder on the PATH that R-013 does not name is not judged)"
	[ "$lookalike_kept" = no ] || [ "$lookalike" = refused ] || echo "   kept from the installed configuration; --path-lookalike refused gives the default"
	case "$tools" in
	off) echo "   programs a session runs: not told, --session-tools off (told by default)" ;;
	*) echo "   programs a session runs, of a named kind or doing one of a few things: told once for each session, never refused (told by default)" ;;
	esac
	[ "$tools_kept" = no ] || [ "$tools" = told ] || echo "   kept from the installed configuration; --session-tools told gives the default"
	echo "   a session's change to a command history, the record of logins, the audit log, or a mail store or rule: $traces (refused by default)"
	[ "$traces_kept" = no ] || [ "$traces" = refused ] || echo "   kept from the installed configuration; --traces refused gives the default"
	case "$disguise" in
	off) echo "   disguised names and programs: not told, --disguise off (told by default)" ;;
	*) echo "   a file a session makes or runs whose name or place is made to be taken for something else: told, never refused (told by default)" ;;
	esac
	[ "$disguise_kept" = no ] || [ "$disguise" = told ] || echo "   kept from the installed configuration; --disguise told gives the default"
	case "$trip" in
	off) echo "   the probing tripwire: off, so no session's refusals are counted" ;;
	*) echo "   the probing tripwire: $trip, past $trip_n different refusals of a session within $trip_s s (told past 5 within 600 by default)" ;;
	esac
	case "$an_action" in
	off) echo "   the analyser's hold: off, so guardd takes no request of the analyser's that a session be paused (off by default)" ;;
	*)
		echo "   the analyser's hold: $an_action, for $(printf '%s\n' "$an_hold" | sed '/^$/d' | paste -s -d ',' - | sed 's/,/, /g'), at most $an_per_day a day (off by default)"
		[ "$an_kept" = no ] || echo "   kept from the installed configuration; --analyser-action off turns it off"
		;;
	esac
	if [ "$agent_on" = yes ]; then
		echo "   Guard's SSH agent, for uid $agent_dev: from its sessions guardd refuses every SSH agent socket behind Guard's proxy, ssh included, and the proxy refuses a session's forwarding"
	elif [ -n "$agent_why" ]; then
		echo "   NOTE: Guard's SSH agent is not installed: $agent_why"
	elif [ "$agent_kept" = yes ]; then
		echo "   Guard's SSH agent is off, kept from the installed configuration; --ssh-agent turns it on"
	else
		echo "   Guard's SSH agent is off, as --no-ssh-agent asks"
	fi
	if [ "$forward" = true ]; then
		echo "   each block and told change also goes to the unified log, subsystem local.guard, which every administrator can read"
		[ "$forward_kept" = no ] || echo "   kept on from the installed configuration; --no-forward-blocks turns it off"
	fi
	# Which exceptions each developer holds is theirs and root's to know: a
	# guards file an earlier version left readable by all is made root's
	# alone. Its content stays as it is, and a file root does not own is
	# left for guardd to refuse.
	if [ -f "$guards" ] && [ ! -L "$guards" ] && [ "$(stat -f %u "$guards")" = 0 ]; then
		chmod 600 "$guards"
	fi

	# The staged slot program's code directory hash, read before anything is
	# stopped: it is the bytes renamed into place, and reading it later would
	# be time in the gap.
	sp_hash="$(cdhash_of "$(slot_bundle "$slot").new/$daemon_exe")"

	grant_fda_early

	# Every program and the configuration are staged and checked: committed
	# together now, the point of no return, immediately before anything
	# running is stopped. The loop itself takes milliseconds; a signal
	# arriving part way through it, before placed is set, would otherwise
	# leave some programs renamed and others not while on_exit still
	# believed nothing had changed, and would then drop the backup
	# keep_previous just made, though it was by then already needed. Held
	# off for the loop's own short duration, exactly as on_exit holds them
	# off for a rollback, then let through again as before once it ends.
	# committing marks the same window against a failed mv -f under set
	# -e, which a held-off signal cannot cover either, since it is not one.
	trap '' INT TERM HUP
	committing=yes
	for p in $placing; do
		commit_put "$bin/$p"
	done
	commit_bundle "$(slot_bundle "$slot")"
	commit_write "$config"
	committing=no
	placed=yes
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	stop_started="$(now)"
	replacing=yes

	echo "3. Stop whatever runs"
	stop_all
	# The bundle replaced, if there was one, now that nothing runs from it: a
	# copy is kept aside.
	rm -rf "$(slot_bundle "$slot").new" || echo "   NOTE: $(slot_bundle "$slot").new, the guardd replaced, could not be removed; the next install removes it" >&2
	stamp "the earlier guardd and the rest stopped"

	echo "4. Full Disk Access for guardd"
	if [ "$grant" = yes ]; then
		grant_fda || die "could not record Full Disk Access for $(slot_bundle "$slot")"
	else
		echo "   grant it in System Settings, Privacy & Security, Full Disk Access, to Guard Daemon: $(slot_bundle "$slot"), which the job runs"
	fi
	stamp "Full Disk Access done"

	echo "5. The launchd job: start at boot, come back whenever it exits"
	if [ "$ho_mode" = yes ]; then
		ho_rc=0
		handover_to "$ho_new" || ho_rc=$?
		if [ "$ho_rc" -ne 0 ]; then
			echo "   the handover did not complete, so the upgrade is rolled back"
			exit 1
		fi
	else
		write "$daemon_plist" 644 valid_plist "$(slot_job_text "$slot")"
		# Only the working slot's job stays: an earlier layout's, and the other
		# slot's left by a handover that did not finish, go. active-slot names the
		# slot once its job's property list is in place.
		rm -f "$(legacy_plist)" "$(slot_plist "$(other_slot "$slot")")"
		write "$(active_file)" 644 true "$slot"
		# An earlier version's bare programs, which no job names any more, and what
		# a rollback to one, cut short, staged of them.
		rm -f "$bin/guardd" "$(slot_bare a)" "$(slot_bare b)" "$bin/guardd.new" "$(slot_bare a).new" "$(slot_bare b).new"
		# What the other slot's guardd knows this program by: its code directory
		# hash, root's, beside it, read when the other slot's guardd meets this one.
		# Read from the staged program before anything was stopped, the same bytes.
		[ -n "$sp_hash" ] || sp_hash="$(cdhash_of "$(slot_program "$slot")")"
		[ -z "$sp_hash" ] || write "$(slot_dir "$slot")/cdhash" 644 true "$sp_hash"
	fi
	echo "6. Rotate guardd's stderr at 1 MiB, keeping three"
	write "$rotate_conf" 644 true "$(printf '%s\troot:wheel\t600\t3\t1024\t*\tN' "$logs/guardd.err")"
	# Over a handover the new daemon's job is loaded by the handover itself, and
	# is asked for by its watch below; otherwise the job is loaded here and asked
	# of from this moment, in the background.
	if [ "$ho_mode" != yes ]; then
		launchctl bootstrap system "$daemon_plist"
		start_poller
	fi
	broker_place
	stamp "guardd's job bootstrapped"

	echo "7. The notifier, in each login session"
	write "$agent_plist" 644 valid_plist "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$agent_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>$bin/guard</string>
		<string>notify</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>/dev/null</string>
</dict>
</plist>"
	for uid in $(gui_uids); do
		launchctl bootstrap "gui/$uid" "$agent_plist" && echo "   started for uid $uid" || echo "   could not start it for uid $uid; it starts at the next login"
	done
	stamp "the notifier started"

	echo "7b. The menu bar app, in $app_dir, started at each login"
	place_app "$src/Guard.app" || die "the Guard.app put in $app_dir does not verify there"
	app_matches_sums "$app_dir" || die "the Guard.app put in $app_dir changed after the payload was checked"
	write "$app_plist" 644 valid_plist "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>$app_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>$app_exe</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>/dev/null</string>
</dict>
</plist>"
	for uid in $(gui_uids); do
		launchctl bootstrap "gui/$uid" "$app_plist" && echo "   started for uid $uid" || echo "   could not start it for uid $uid; it starts at the next login"
	done

	stamp "the menu bar app started"
	if [ "$agent_on" = yes ]; then
		agent_install
	else
		# A list that could not be put back is said, and stops nothing.
		ao_out="$(agent_off)" || true
		if [ -n "$ao_out" ]; then
			echo "7c. Guard's SSH agent, off"
			printf '%s\n' "$ao_out" | sed 's/^/   /'
		fi
	fi
	stamp "Guard's SSH agent step done"

	echo "8. The Claude Code hook, a drop-in beside any managed-settings.json, which is never touched"
	if [ "$hooks_claude" = yes ]; then
		mkdir -p "$dropin_dir"
		# A drop-in Claude Code cannot parse would stop it starting, so it is
		# checked before it replaces anything.
		write "$dropin" 644 valid_json "{
  \"hooks\": {
    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"'$bin/guard' hook claude\", \"timeout\": 5}]}],
    \"PostToolUseFailure\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"'$bin/guard' hook claude\", \"timeout\": 5}]}],
    \"PostToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"'$bin/guard' hook claude\", \"timeout\": 5}]}]
  }
}"
	else
		echo "   NOTE: not written: users other than root can write $dropin_dir or a folder above it, so Claude Code is not told why it was blocked. Make them root's, writable by no one else, and install again."
	fi

	echo "8b. The Codex hook, in Codex's managed requirements, only where there are none already"
	if [ "$hooks_codex" = no ]; then
		echo "   NOTE: not written: users other than root can write $codex_dir or a folder above it, so Codex is not told why it was blocked. Make them root's, writable by no one else, and install again."
	elif [ -e "$codex_req" ] && ! codex_req_is_guards; then
		codex_req_kept
	else
		mkdir -p "$codex_dir"
		write "$codex_req" 644 guards_codex_req "$(codex_req_text PreToolUse PostToolUse)"
	fi

	stamp "the hooks written"

	echo "9. Links in $link_dir"
	case "$link_user" in
	none)
		echo "   NOTE: not made: several users can write $link_dir; run $bin/guard by its full path"
		;;
	0)
		mkdir -p "$link_dir"
		for l in $links; do
			ln -sfn "$bin/$l" "$link_dir/$l" || echo "   NOTE: could not make $link_dir/$l"
		done
		;;
	*)
		# A folder of one user's own: made as its owner, so root writes
		# nothing there. Bounded the same way self_test_passes bounds its
		# own, much longer, wait (await_or_end): this runs inside
		# cmd_install's own replacing window, before the self-test's own
		# gate, so a session holding this child stopped must not be able
		# to leave it waiting indefinitely either.
		for l in $links; do
			sudo -u "#$link_user" /bin/ln -sfn "$bin/$l" "$link_dir/$l" &
			ln_pid=$!
			ln_status=0
			await_or_end "$ln_pid" 5 "$sudo_bin" || ln_status=$?
			[ "$ln_status" -eq 0 ] || echo "   NOTE: could not make $link_dir/$l"
		done
		;;
	esac

	stamp "the links made"

	echo "10. The manifest"
	{
		echo "Guard $version, installed $(date -u +%Y-%m-%dT%H:%M:%SZ)"
		for p in $placing; do
			listed_sum "$bin/$p" "bin/$p"
		done
		sums_under "$daemon_app" | cut -c 67- | while IFS= read -r im_file; do
			listed_sum "$(slot_bundle "$slot")/$im_file" "$daemon_app/$im_file"
		done
		listed_sum "$app_exe" Guard.app/Contents/MacOS/Guard
	} > "$manifest.new"
	chmod 644 "$manifest.new"
	mv -f "$manifest.new" "$manifest"
	if [ -n "$release" ]; then
		rr_seq="$(json_val release_sequence "$release_record")"
		rr_keys="$(json_val key_list_sequence "$release_record")"
		rr_root="$(json_val root "$release_record")"
		write "$update_state" 644 valid_json "{\"release_sequence\": $rr_seq, \"key_list_sequence\": $rr_keys, \"root\": \"$rr_root\"}"
		echo "   recorded release $rr_seq, key list $rr_keys: a downgrade or replay of it is refused next time"
	fi

	stamp "the manifest written"

	echo "11. Wait for guardd to enforce, not merely answer"
	if poller_answered; then
		# The instant the poller, asking since guardd's job was bootstrapped,
		# first had an answer, not the time of this step; and before the
		# self-test runs, so that its own time is not counted as part of the
		# gap: the gap is the swap, not the proof of it. Over a handover there
		# is no such poller: the daemon that answers is asked here.
		gap_s="$(elapsed "$stop_started" "$poll_at")"
		[ "$upgrading" != yes ] || [ "$ho_mode" = yes ] || echo "   timing: the control socket answered ask number $poll_tries of the poller started with guardd's job, at +$gap_s s"
		# With a handover, the new daemon is watched for a few seconds first,
		# and the self-test run again on it, now the one that answers.
		[ "$ho_mode" = yes ] || window_facts
		watch_ok=yes
		if [ "$ho_mode" = yes ] && ! watch_new; then
			watch_ok=no
			stp_verdict=not_enforced
		fi
		if [ "$watch_ok" = yes ] && self_test_passes; then
			enforcing_s="$(elapsed "$stop_started" "$(now)")"
			replacing=no
			if [ "$ho_mode" = yes ]; then
				echo "   nothing stopped enforcing: slot $ho_new took over after $(elapsed "$ho_began" "$ho_taken") s"
			elif [ "$upgrading" = yes ]; then
				echo "   nothing was enforcing for $gap_s s while one guardd replaced the other"
				echo "   the self-test passed $enforcing_s s after the earlier guardd was stopped"
			fi
			# Both ways in, said apart; the socket is enough to run, so a silent
			# service is reported, not rolled back.
			if GUARD_CHANNEL=service "$bin/guard" status > /dev/null 2>&1; then
				echo "   the control service $service.$slot answers"
			else
				echo "   NOTE: the control service $service.$slot does not answer; guard uses the socket"
			fi
			drop_previous || echo "   NOTE: the earlier version kept aside could not be removed; Guard $version is running all the same" >&2
			finish_install_steps || {
				say "Guard $version is installed and running as pid $(daemon_pid), but with the remote switch off: guardd did not answer with it on"
				exit 1
			}
			echo "   every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
			unusual_kept "$unusual_before"
			say "Guard $version is installed and running as pid $(daemon_pid)"
			return 0
		fi
		if [ "$watch_ok" = no ]; then
			# The exit hands back to the previous version.
			exit 1
		fi
		replacing=no
		if [ "$stp_verdict" = unknown ]; then
			echo "   guardd answers after $gap_s s, but whether it refuses the self-test's probe could not be shown; this is not treated as a failure"
			if [ "$upgrading" = yes ]; then
				echo "   the previous version stays kept aside, in case it is needed: run guard self-test by hand, or install again with --developer USER, to be sure"
				# Marked rather than trusted as is: keep_previous must remake
				# it next time, since the version actually running now, this
				# one, is not the version $previous holds.
				: > "$previous/unknown-exit"
			fi
			finish_install_steps || echo "   NOTE: guardd did not answer with the remote switch on, so it is off, unchanged by whether it enforces"
			unusual_kept "$unusual_before"
			say "Guard $version is installed and running as pid $(daemon_pid), but whether it enforces could not be shown"
			exit 6
		fi
		echo "   guardd answers after $gap_s s, but did not refuse the self-test's probe, so it does not count as enforcing"
		if [ "$upgrading" = no ]; then
			exit 3
		fi
		# replacing is set again so on_exit puts the previous version back.
		replacing=yes
		exit 1
	fi
	echo "   guardd is installed but not answering after 30 s; its last words:"
	tail -n 5 "$logs/guardd.err" 2> /dev/null | sed 's/^/   /' || true
	[ "$grant" = yes ] || echo "   it needs Full Disk Access (step 4) before it can run"
	# Exposed is in the first configuration, unlike remote, so a default
	# guardd will not answer with is named with the way round it.
	if [ "$exposed" != off ] && [ "$exposed_how" = default ]; then
		echo "   NOTE: the exposed switch was $exposed, by default; should guardd not answer with it, install again with --exposed-sessions off"
	fi
	if [ "$upgrading" = no ]; then
		replacing=no
		exit 3
	fi
	# The exit puts the previous version back.
	exit 1
}

# Each account's own files from Guard, under its home folder: the notifier's
# log and the SSH agent proxy's, each with its rotated copies, and the
# folder where the menu bar app keeps its notes and the guard command its
# last self-test.
user_logs="Library/Logs/guard-notify.log Library/Logs/guard-ssh-agent.log"
user_notes="Library/Application Support/local.guard"

# A line for the uninstall's receipt and the terminal, one line whatever the
# names in it. A receipt that cannot be written never stops the uninstall.
note() {
	nt_line="$(clean "$*")"
	printf '%s\n' "$nt_line"
	{ printf '%s\n' "$nt_line" >> "${receipt:-/dev/null}"; } 2> /dev/null || true
}

# Every account that can log in, logged in or not: "UID HOME" a line.
accounts() {
	dscl . -list /Users UniqueID 2> /dev/null | awk '$2 >= 500 {print $1, $2}' | while read -r ac_name ac_uid; do
		# A home folder with a space in it is given on the line after its key.
		ac_home="$(dscl . -read "/Users/$ac_name" NFSHomeDirectory 2> /dev/null | sed -e '1s/^NFSHomeDirectory://' -e 's/^ *//' | grep -m 1 . || true)"
		case "$ac_home" in /?*/?*) printf '%s %s\n' "$ac_uid" "${ac_home%/}" ;; esac
	done
}

# Nothing when PATH, under account UID's HOME, is the account's own: PATH
# and every folder between it and HOME are UID's and none is a link, PATH
# itself a plain file, or a folder when FOLDER is yes. Otherwise why not.
# stat -f reads each path itself, never what a link leads to.
not_own() {
	case "$3" in
	"$2"/?*) ;;
	*) echo "$3 is not under $2"; return ;;
	esac
	no_at="$2"
	no_rest="${3#"$2"/}"
	while [ -n "$no_rest" ]; do
		no_at="$no_at/${no_rest%%/*}"
		case "$no_rest" in
		*/*) no_rest="${no_rest#*/}" ;;
		*) no_rest="" ;;
		esac
		no_want=Directory
		no_word=folder
		if [ -z "$no_rest" ] && [ "$4" != yes ]; then
			no_want="Regular File"
			no_word="plain file"
		fi
		no_is="$(stat -f '%u:%HT' "$no_at" 2> /dev/null || true)"
		case "$no_is" in
		"$1:$no_want") ;;
		"") echo "$no_at cannot be read"; return ;;
		*":Symbolic Link") echo "$no_at is a link"; return ;;
		"$1":*) echo "$no_at is not a $no_word"; return ;;
		*) echo "$no_at belongs to uid ${no_is%%:*}"; return ;;
		esac
	done
}

# Run CMD UID HOME PATH FOLDER for each of every account's files from Guard.
each_user_part() {
	accounts | while read -r up_uid up_home; do
		for up_log in $user_logs; do
			for up_path in "$up_home/$up_log" "$up_home/$up_log".[0-9]*; do
				case "$up_path" in
				*.log) ;;
				*) [ -e "$up_path" ] || [ -L "$up_path" ] || continue ;;
				esac
				"$1" "$up_uid" "$up_home" "$up_path" no
			done
		done
		"$1" "$up_uid" "$up_home" "$up_home/$user_notes" yes
	done
}

# Remove one of an account's own files from Guard. Root checks it; the
# account removes it, so a folder swapped for a link after the check leads
# only to what the account could remove itself, and root writes nothing in
# a user's folders.
user_gone() {
	if [ ! -e "$3" ] && [ ! -L "$3" ]; then
		note "absent $3"
		return
	fi
	ug_why="$(not_own "$@")"
	if [ -n "$ug_why" ]; then
		note "kept $3, which is not Guard's: $ug_why"
	elif sudo -u "#$1" /bin/rm -rf -- "$3" 2> /dev/null && [ ! -e "$3" ] && [ ! -L "$3" ]; then
		note "removed $3"
	else
		note "could not remove $3"
	fi
}

# One of an account's own files from Guard still there, for the count of
# what is left. Anything else at its name was never Guard's to remove.
user_left() {
	if { [ -e "$3" ] || [ -L "$3" ]; } && [ -z "$(not_own "$@")" ]; then
		printf ' %s' "$3"
	fi
}

# Put developer UID's Report as Wrong notes in the export folder DIR, read
# as the developer, so a link there leads only to what they could read.
export_notes() {
	en_home="$(accounts | awk -v u="$1" '$1 == u { sub(/^[^ ]+ /, ""); print; exit }')"
	en_file="$en_home/$user_notes/reported-as-wrong.jsonl"
	[ -n "$en_home" ] && [ -z "$(not_own "$1" "$en_home" "$en_file" no)" ] || return 0
	# The account can swap the file between that check and the read, so the
	# read judges what it opened, not the name: one open that follows no link
	# at the end and, being non-blocking, never waits for a pipe's writer;
	# then fstat of that same descriptor, which must be the developer's own
	# plain file; then at most 64 KiB from it, under a ten second alarm. A
	# swap after the open cannot change what is read. Status 3: there was
	# more than 64 KiB.
	en_status=0
	sudo -u "#$1" /usr/bin/perl -C0 -MFcntl=O_RDONLY,O_NOFOLLOW,O_NONBLOCK -e '
		alarm 10;
		sysopen(my $f, $ARGV[0], O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or exit 1;
		my @s = stat($f);
		@s && -f _ && $s[4] == $> or exit 1;
		my $b = "";
		while (length($b) <= 65536) {
			my $n = sysread($f, $b, 65537 - length($b), length($b));
			defined($n) or exit 1;
			$n or last;
		}
		print(substr($b, 0, 65536)) or exit 1;
		close(STDOUT) or exit 1;
		exit(length($b) > 65536 ? 3 : 0);
	' -- "$en_file" > "$2/reported-as-wrong.jsonl" 2> /dev/null || en_status=$?
	case "$en_status" in
	0 | 3) chmod go= "$2/reported-as-wrong.jsonl" ;;
	*) rm -f "$2/reported-as-wrong.jsonl" ;;
	esac
	[ "$en_status" != 3 ] || note "Report as Wrong notes: only the first 64 KiB exported"
}

cmd_uninstall() {
	receipt_dir=/Library/Logs
	export_dir=""
	asked=no
	owner=""
	from_app=no
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--receipt-dir) receipt_dir="$(absolute "${2:?}")"; shift 2 ;;
		--export-history) export_dir="$(absolute "${2:?}")"; asked=yes; shift 2 ;;
		--no-export) asked=yes; shift ;;
		# Whose the receipt and the export are, when not whoever ran sudo:
		# the developer, when the menu bar app asks through macOS's prompt.
		--owner)
			owner="${2:?}"
			case "$owner" in "" | *[!0-9]*) die "--owner takes a user id" ;; esac
			shift 2
			;;
		--from-app) from_app=yes; shift ;;
		*) die "unknown option $1" ;;
		esac
	done
	# This program is one of the files it removes: run from a copy.
	case "$0" in
	"$bin"/*)
		copy="$(mktemp /private/tmp/guard-setup.XXXXXX)"
		cp "$0" "$copy"
		chmod 700 "$copy"
		set -- uninstall --receipt-dir "$receipt_dir"
		[ -z "$export_dir" ] || set -- "$@" --export-history "$export_dir"
		[ "$asked" = no ] || [ -n "$export_dir" ] || set -- "$@" --no-export
		[ -z "$owner" ] || set -- "$@" --owner "$owner"
		[ "$from_app" = no ] || set -- "$@" --from-app
		trap - EXIT
		GUARD_SETUP_COPY="$copy" GUARD_SETUP_START="$start_dir" exec /bin/sh "$copy" "$@"
		;;
	esac
	# The developer, who gets the receipt and the export; 0 when root ran
	# this itself.
	dev="${owner:-${SUDO_UID:-0}}"
	case "$dev" in "" | *[!0-9]*) dev=0 ;; esac
	[ "$from_app" = no ] || spare_app=yes
	# At a terminal, with neither choice made, offer the export first.
	if [ "$asked" = no ] && [ -t 0 ] && [ -d "$logs" ]; then
		printf 'Export Guard'"'"'s history (its decision logs and exceptions) before it is deleted?\nA folder to put it in, or Return to delete it: '
		read -r export_dir || export_dir=""
		[ -z "$export_dir" ] || export_dir="$(absolute "$export_dir")"
	fi
	# Root writes only into folders only root can write. With a developer,
	# their files are copied out by them; without one, the folders must be
	# root's alone. Checked before anything is stopped.
	if [ "$dev" -eq 0 ]; then
		root_only "$receipt_dir" || die "users other than root can write $receipt_dir: run this with sudo from your own account, or give --owner UID; nothing changed"
		[ -z "$export_dir" ] || root_only "$export_dir" \
			|| die "users other than root can write $export_dir: run this with sudo from your own account, or give --owner UID; nothing changed"
	elif [ -n "$export_dir" ] && ! root_only "$export_dir"; then
		sudo -u "#$dev" /bin/mkdir -p "$export_dir" 2> /dev/null \
			|| die "uid $dev cannot make the export folder $export_dir; nothing changed"
	fi
	# The work folder is opened to others for the hand-over, so its files are
	# made readable by root and their owner only.
	work="$(mktemp -d /private/tmp/guard-uninstall.XXXXXX)"
	name="guard-uninstall-$(date -u +%Y%m%dT%H%M%SZ).txt"
	receipt="$work/$name"
	(umask 077 && : > "$receipt")
	# Copy FILES from the work folder into DEST: as root only into a folder
	# only root can write, the copies then given to the developer; anywhere
	# else as the developer, so root writes nothing in a folder someone else
	# could have prepared.
	deliver() {
		dest="$1"
		shift
		if [ "$dev" -eq 0 ] || root_only "$dest"; then
			mkdir -p "$dest" || return 1
			for f in "$@"; do
				cp "$f" "$dest/" || return 1
				[ "$dev" -eq 0 ] || chown -h "$dev" "$dest/$(basename "$f")" || return 1
			done
			return
		fi
		# The work folder is root's and no one else can write it, so handing
		# its files over cannot be turned into a write anywhere else.
		chmod 711 "$work" || return 1
		for f in "$@"; do
			chmod 711 "$(dirname "$f")" && chown "$dev" "$f" || return 1
		done
		sudo -u "#$dev" /bin/mkdir -p "$dest" || return 1
		[ "$#" -eq 0 ] || sudo -u "#$dev" /bin/cp -p "$@" "$dest/"
	}
	# The receipt, handed over last. If it cannot be written where asked, it
	# is kept in /Library/Logs, and the terminal says so.
	hand_over_receipt() {
		shown="$receipt_dir/$name"
		ho_line="$(clean "receipt: $shown")"
		{ printf '%s\n' "$ho_line" >> "$receipt"; } 2> /dev/null || true
		if deliver "$receipt_dir" "$receipt"; then
			printf '%s\n' "$ho_line"
			return
		fi
		shown="/Library/Logs/$name"
		cp "$receipt" "$shown" 2> /dev/null || true
		[ "$dev" -eq 0 ] || chown -h "$dev" "$shown" 2> /dev/null || true
		ho_line="$(clean "receipt: could not be written to $receipt_dir; kept at $shown")"
		{ printf '%s\n' "$ho_line" >> "$shown"; } 2> /dev/null || true
		printf '%s\n' "$ho_line"
	}

	adopt_slot
	note "Guard uninstall, $(date -u +%Y-%m-%dT%H:%M:%SZ), on macOS $(sw_vers -productVersion)"
	if [ -f "$manifest" ]; then
		note "installed: $(head -n 1 "$manifest")"
	else
		note "installed: no manifest found"
	fi

	stop_all | while read -r line; do note "$line"; done
	daemon_loaded && note "guardd: still loaded" || note "guardd: not loaded"
	analyse_loaded && note "analyse: still loaded" || note "analyse: not loaded"
	broker_loaded && note "broker: still loaded" || note "broker: not loaded"
	# Guard's SSH agent: both jobs stopped and removed, and Apple's own agent
	# back for the developer, their list of disabled jobs as it was kept.
	agent_off | while read -r line; do note "$line"; done
	# Decoy credentials: with guardd stopped, each removed
	# as the developer while still as planted and every other named, before
	# Guard's folder, the register in it, goes.
	if [ -x "$bin/guard" ] && [ -f "$home/canaries.json" ]; then
		"$bin/guard" canaries uninstall 2>&1 | while read -r line; do note "$line"; done
	fi

	# The export, after guardd has stopped so its log is complete, and before
	# anything is removed. History that could not be exported is not deleted.
	if [ -n "$export_dir" ]; then
		mkdir -m 700 "$work/export"
		for f in "$logs"/decisions.jsonl* "$logs"/blocks.jsonl* "$guards" "$manifest"; do
			[ ! -f "$f" ] || { cp -p "$f" "$work/export/" && chmod go= "$work/export/$(basename "$f")"; }
		done
		[ "$dev" -eq 0 ] || export_notes "$dev" "$work/export" || true
		set -- $(find "$work/export" -type f)
		if deliver "$export_dir" "$@"; then
			note "exported history: $# file(s) to $export_dir"
		else
			note "history: NOT exported to $export_dir, so nothing is removed and Guard is started again"
			start_all 2>&1 | while read -r line; do note "$line"; done
			hand_over_receipt
			exit 1
		fi
	else
		note "history: not exported"
	fi

	# The credential broker's own store: every credential still in it is
	# handed back to the developer (`--user "$dev"`, the same developer the
	# receipt and the export, above, already went to; 0 when none was
	# resolved, which the Rust side treats as root's own account), run
	# here, right after the export's own `deliver` step above (the last
	# thing above that can still fail and abort the whole uninstall), and
	# before this function's REAL point of no return, the first `gone`
	# call several lines below. It must not stand right before
	# `gone "$home"`, many `gone` calls later: by
	# then Guard's own launchd jobs (`$agent_plist`, `$daemon_plist` and
	# the rest) are already deleted, so a hand-back failing there would
	# leave `start_all` below trying to `launchctl bootstrap` plist files
	# that no longer exist, unable to actually restart guardd, while this
	# very note claimed Guard was started again. Placed here
	# instead, nothing between this check and the real point of no return
	# can abort, so a failure here still finds every Guard item intact and
	# `start_all` still able to restart guardd for real. Everything above
	# this point that can still fail, the export's own `deliver` step
	# above all, has already either succeeded or left this whole function
	# first (were the hand-back to run BEFORE the export, a plaintext
	# credential copy could
	# already be sitting, unwatched, in the developer's own home folder by
	# the time a later, still-failable step aborted the uninstall and
	# started Guard again). Its own exit status, not only its lines, is
	# checked, unlike canaries' above, which never fails this way: on
	# failure the store must be kept and Guard must not be removed, the
	# same "history that could not be exported is not deleted" rule the
	# export above already follows. A store that exists with no runnable
	# `guard` to hand it back through is a FAILURE too, never a silent
	# skip: an uninstall is exactly the
	# moment a broken install is most likely to be discovered, so this is
	# kept, not destroyed, the same as a hand-back that actually ran and
	# failed.
	if [ -f "$home/broker-store.json" ]; then
		if [ ! -x "$bin/guard" ]; then
			note "broker: a credential store exists but $bin/guard cannot run, so nothing is removed and Guard is started again"
			start_all 2>&1 | while read -r line; do note "$line"; done
			hand_over_receipt
			exit 1
		fi
		# guard-broker reads the store, so stop_all must have stopped it.
		if broker_loaded; then
			note "broker: guard-broker is still loaded, so the store is not handed back, nothing else is removed and Guard is started again"
			start_all 2>&1 | while read -r line; do note "$line"; done
			hand_over_receipt
			exit 1
		fi
		broker_out="$work/broker-uninstall.txt"
		# Mode 600 from the start: without this, the file is created
		# under the script's default umask 022 (mode 644), and
		# `deliver`'s own later chmod to 711 on some folders would then
		# leave it, and the labels it names, readable by any other local
		# account.
		if (umask 077 && "$bin/guard" broker uninstall --user "$dev" > "$broker_out" 2>&1); then
			while read -r line; do note "$line"; done < "$broker_out"
		else
			while read -r line; do note "$line"; done < "$broker_out"
			# Once the store is removed, only its key or the key's folder can
			# be left, as the lines above say.
			if [ -e "$home/broker-store.json" ] || [ -L "$home/broker-store.json" ]; then
				note "broker: the store is still there, as said above, so nothing else is removed and Guard is started again"
			else
				note "broker: the store is removed, but its key or the key's folder is not, as said above, so nothing else is removed and Guard is started again"
			fi
			start_all 2>&1 | while read -r line; do note "$line"; done
			hand_over_receipt
			exit 1
		fi
	fi

	gone() {
		if [ -e "$1" ] || [ -L "$1" ]; then
			rm -rf "$1"
			note "removed $1"
		else
			note "absent $1"
		fi
	}
	gone "$agent_plist"
	gone "$app_plist"
	gone "$app_dir"
	gone "$daemon_plist"
	gone "$(legacy_plist)"
	gone "$(slot_plist "$(other_slot "$slot")")"
	gone "$rotate_conf"
	gone "$analyse_plist"
	gone "$analyse_rotate_conf"
	gone "$broker_plist"
	gone "$broker_rotate_conf"
	stop_late | while read -r line; do note "$line"; done
	gone "$dropin"
	for d in "$dropin_dir" "$claude_dir"; do
		if [ -d "$d" ] && rmdir "$d" 2> /dev/null; then
			note "removed $d, which held only Guard's drop-in"
		elif [ -d "$d" ]; then
			note "kept $d, which holds other settings"
		fi
	done
	if codex_req_is_guards; then
		gone "$codex_req"
		if rmdir "$codex_dir" 2> /dev/null; then
			note "removed $codex_dir, which held only Guard's Codex hook"
		fi
	elif codex_req_hooked; then
		note "kept $codex_req, which was changed since Guard wrote it: take its [[hooks...]] tables that run '$bin/guard' out by hand, since that program is gone"
	elif codex_req_was_guards; then
		note "kept $codex_req, which was changed since Guard wrote it and runs nothing of Guard's now: remove it by hand if you do not want it"
	elif [ -e "$codex_req" ]; then
		note "kept $codex_req, which is not Guard's"
	else
		note "absent $codex_req"
	fi
	for l in $links; do
		target="$(readlink "$link_dir/$l" 2> /dev/null || true)"
		case "$target" in
		"$bin"/*) gone "$link_dir/$l" ;;
		"") note "absent $link_dir/$l" ;;
		*) note "kept $link_dir/$l, which points at $target, not Guard" ;;
		esac
	done
	gone "$home"
	# `guard broker uninstall` above removes the key with the store; this
	# takes a key left with no store, and never one a store still needs.
	if [ -e "$home/broker-store.json" ]; then
		note "kept $broker_key_dir, since the broker store is still there"
	else
		gone "$broker_key_dir"
	fi
	gone "$logs"
	gone "$socket_dir"
	# Every account's, logged in or not. One account's failure is counted
	# below and does not stop the rest.
	each_user_part user_gone || true

	for fda_prog in "$daemon_id" "$(slot_program a)" "$(slot_program b)" "$bin/guardd" "$(slot_bare a)" "$(slot_bare b)"; do
		rows="$(sqlite3 "$tcc" "select count(*) from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = '$fda_prog';" 2> /dev/null || echo "?")"
		case "$rows" in
		0)
			note "absent Full Disk Access entry for $fda_prog"
			;;
		"" | *[!0-9]*)
			note "Full Disk Access entry for $fda_prog: the TCC database could not be read; check System Settings, Privacy & Security, Full Disk Access"
			;;
		*)
			if sip_off && sqlite3 "$tcc" "delete from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = '$fda_prog';" 2> /dev/null; then
				killall tccd 2> /dev/null || true
				note "removed Full Disk Access entry for $fda_prog"
			else
				note "Full Disk Access entry for $fda_prog: remove it in System Settings, Privacy & Security, Full Disk Access"
			fi
			;;
		esac
	done

	left=""
	for p in "$home" "$broker_key_dir" "$logs" "$socket_dir" "$daemon_plist" "$(legacy_plist)" "$(slot_plist "$(other_slot "$slot")")" "$agent_plist" "$app_plist" "$app_dir" "$rotate_conf" "$analyse_plist" "$analyse_rotate_conf" "$dropin" "$ssh_agent_plist" "$ssh_keys_plist"; do
		[ ! -e "$p" ] || left="$left $p"
	done
	# The broker's, those in Guard's folders named too.
	for p in "$broker_plist" "$broker_rotate_conf" "$broker_config" "$broker_grants" "$logs/guard-broker.err" "$bin/guard-broker" "$bin/guard-cred"; do
		[ ! -e "$p" ] || left="$left $p"
	done
	for l in $links; do
		case "$(readlink "$link_dir/$l" 2> /dev/null || true)" in "$bin"/*) left="$left $link_dir/$l" ;; esac
	done
	! codex_req_hooked || left="$left $codex_req"
	left="$left$(each_user_part user_left || true)"
	! daemon_loaded || left="$left system/$daemon_label"
	for l in "$legacy_label" "$(slot_label "$(other_slot "$slot")")"; do
		! job_loaded "$l" || left="$left system/$l"
	done
	! analyse_loaded || left="$left system/$analyse_label"
	! broker_loaded || left="$left system/$broker_label"
	for uid in $(job_uids); do
		# A login under way can load the jobs after stop_all; their property
		# lists are gone now, so stop any that came, then count what is left.
		! launchctl bootout "gui/$uid/$agent_label" 2> /dev/null || note "stopped the notifier for uid $uid, loaded during the uninstall"
		[ "$from_app" = yes ] || ! launchctl bootout "gui/$uid/$app_label" 2> /dev/null || note "stopped the menu bar app for uid $uid, loaded during the uninstall"
		! launchctl print "gui/$uid/$agent_label" > /dev/null 2>&1 || left="$left gui/$uid/$agent_label"
		for l in "$ssh_agent_label" "$ssh_keys_label"; do
			! launchctl print "gui/$uid/$l" > /dev/null 2>&1 || left="$left gui/$uid/$l"
		done
		# Asked by the app, its own job and process end last, below.
		[ "$from_app" = yes ] || ! launchctl print "gui/$uid/$app_label" > /dev/null 2>&1 || left="$left gui/$uid/$app_label"
	done
	! ours_running || left="$left processes"
	[ "$from_app" = yes ] || ! app_running || left="$left menu-bar-app"
	note "left:${left:- none}"
	[ "$from_app" = no ] || note "the menu bar app, which asked for this, ends now"
	note "check: Guard should no longer be listed in System Settings, General, Login Items & Extensions, and $app_dir should be gone"
	ok=0
	[ -z "$left" ] || ok=1

	hand_over_receipt
	# Shown to the developer, since the app that would have shown it is gone.
	# launchctl asuser puts it in their login session; sudo -u makes it theirs.
	if [ -n "$owner" ]; then
		launchctl asuser "$owner" sudo -u "#$owner" /usr/bin/open -e "$shown" 2> /dev/null || true
	fi
	if [ "$from_app" = yes ]; then
		for uid in $(job_uids); do
			launchctl bootout "gui/$uid/$app_label" 2> /dev/null || true
		done
		pkill -f "^$app_exe" 2> /dev/null || true
	fi
	return "$ok"
}

# Status's lines for what guardd does with the analyser's request that a
# session be paused: its action, its list and its number a day, as guardd's
# configuration holds them, and whether the analyser is installed; then each
# place where the analyser's own configuration does not agree, as an install
# cut short between the two files leaves them, and each detector it holds
# while push is not true, so that nothing is sent to guardd. What a file
# holds is cleaned before it is shown.
analyser_status() {
	ast_action="$(installed_analyser action string)"
	ast_hold="$(installed_analyser_detectors)"
	ast_installed="not installed, so it may be run by hand only"
	[ ! -f "$analyse_config" ] || ast_installed="installed"
	case "${ast_action:-off}" in
	off) echo "analyser hold: off, so guardd takes no request of the analyser's that a session be paused; the analyser is $ast_installed" ;;
	told | paused)
		ast_per="$(installed_analyser per_day integer)"
		ast_names="$(printf '%s\n' "$ast_hold" | sed '/^$/d' | paste -s -d ',' - | sed 's/,/, /g')"
		echo "analyser hold: $ast_action, for $(clean "$ast_names"), at most ${ast_per:-3} a day; the analyser is $ast_installed"
		;;
	*) echo "analyser hold: NOTE: guardd's configuration holds the action $(clean "$ast_action"), which is not off, told or paused; install again with --analyser-action" ;;
	esac
	[ -f "$analyse_config" ] || return 0
	ast_push="$(installed_analyse_push)"
	for ast_d in $analyser_detectors; do
		ast_state="$(installed_value "detectors.$ast_d" string "$analyse_config")"
		ast_listed=no
		case "
$ast_hold
" in
		*"
$ast_d
"*) ast_listed=yes ;;
		esac
		if [ "$ast_listed" = yes ] && [ "$ast_state" != hold ]; then
			echo "analyser hold: NOTE: guardd's configuration lists $ast_d, but $analyse_config has it as $(clean "${ast_state:-shadow}"), so the analyser never asks for it to be held; install again with --analyser-hold $ast_d"
		elif [ "$ast_listed" = no ] && [ "$ast_state" = hold ]; then
			echo "analyser hold: NOTE: $analyse_config has $ast_d as hold, but guardd's configuration does not list it, so a request for it is not taken; install again with --analyser-hold $ast_d"
		fi
		if [ "$ast_state" = hold ] && [ "$ast_push" != true ]; then
			echo "analyser hold: NOTE: $analyse_config has $ast_d as hold, but push is not true in it, so the analyser sends no alert to guardd and asks for no pause; install again with --analyse-detector $ast_d=hold, or set push to true in it"
		fi
	done
}

cmd_status() {
	adopt_slot
	if [ -f "$manifest" ]; then
		head -n 1 "$manifest"
	else
		echo "Guard is not installed (no manifest at $manifest)"
	fi
	# A Guard installed before slots has its one job, local.guard.guardd.
	st_label="$daemon_label"
	if [ -n "$(installed_slot)" ]; then
		echo "guardd: in slot $slot, job $daemon_label"
	elif [ -f "$(legacy_plist)" ]; then
		st_label="$legacy_label"
		echo "guardd: in no slot, installed before slots; an install moves it into slot a"
	fi
	launchctl print "system/$st_label" 2> /dev/null | grep -E '^\t(state|pid|runs|last exit code) = ' || echo "guardd not loaded"
	if [ -f "$analyse_config" ]; then
		s="$(launchctl print "system/$analyse_label" 2> /dev/null | grep -E '^\t(state|pid|runs|last exit code) = ' || true)"
		if [ -n "$s" ]; then
			printf '%s\n' "$s" | sed 's/^/analyse /'
		else
			echo "analyse: on, its configuration at $analyse_config, but guard-analyse watch is not loaded"
		fi
		if [ "$(installed_analyse_push)" = true ]; then
			echo "analyse: sends its told and hold alerts to guardd, as push is true in $analyse_config"
		else
			echo "analyse: does not send alerts to guardd, so nothing it finds reaches it: push is not true in $analyse_config; an install with --analyse-detector DETECTOR=told or hold sets it"
		fi
	else
		echo "analyse: off, none configured; install with --analyse to run guard-analyse watch as root"
	fi
	if [ -f "$broker_plist" ]; then
		st_job="$(launchctl print "system/$broker_label" 2> /dev/null || true)"
		st_pid="$(printf '%s\n' "$st_job" | awk '/^\tpid = / {print $3; exit}')"
		if [ -n "$st_pid" ]; then
			echo "broker: installed, guard-broker running as pid $st_pid"
		elif [ -n "$st_job" ]; then
			echo "broker: installed, guard-broker loaded but not running$(printf '%s\n' "$st_job" | awk '/^\tlast exit code = / {sub(/^\tlast exit code = /, ""); printf ", last exit code %s", $0; exit}')"
		else
			echo "broker: installed, guard-broker not loaded"
		fi
	else
		echo "broker: not installed; install with --broker to run guard-broker"
	fi
	for uid in $(gui_uids); do
		s="$(launchctl print "gui/$uid/$agent_label" 2> /dev/null | grep -E '^\t(state|pid) = ' || true)"
		if [ -n "$s" ]; then
			printf '%s\n' "$s" | sed "s/^/notifier uid $uid /"
		else
			echo "notifier not loaded for uid $uid"
		fi
		s="$(launchctl print "gui/$uid/$app_label" 2> /dev/null | grep -E '^\t(state|pid) = ' || true)"
		if [ -n "$s" ]; then
			printf '%s\n' "$s" | sed "s/^/menu bar app uid $uid /"
		else
			echo "menu bar app not loaded for uid $uid"
		fi
		[ -f "$ssh_agent_plist" ] || continue
		for l in "$ssh_agent_label:SSH agent proxy" "$ssh_keys_label:keys' agent"; do
			s="$(launchctl print "gui/$uid/${l%%:*}" 2> /dev/null | grep -E '^\t(state|pid) = ' || true)"
			if [ -n "$s" ]; then
				printf '%s\n' "$s" | sed "s/^/${l#*:} uid $uid /"
			else
				echo "${l#*:} not loaded for uid $uid"
			fi
		done
		# The login's own SSH_AUTH_SOCK, read in its context.
		echo "SSH_AUTH_SOCK in uid $uid's login: $(launchctl asuser "$uid" /bin/launchctl getenv SSH_AUTH_SOCK 2> /dev/null || true)"
	done
	if [ -f "$saved_dir/developer" ]; then
		st_dev="$(cat "$saved_dir/developer")"
		echo "Apple's own ssh-agent for uid $st_dev, Guard's SSH agent being on: $(launchctl print-disabled "gui/$st_dev" 2> /dev/null | grep -F "\"$apple_agent_label\"" | tr -d '\t' || true)"
	fi
	[ ! -x "$bin/guard" ] || "$bin/guard" status 2>&1 | head -n 1 || true
	if [ -f "$home/canaries.json" ]; then
		echo "canaries: a register is kept at $home/canaries.json (sudo guard canaries list)"
	else
		echo "canaries: off, none planted"
	fi
	if [ -f "$config" ]; then
		foothold_status "remote logins" remote told --remote-sessions
		foothold_status "listeners' children" exposed told --exposed-sessions
		foothold_status "content handlers' children" content off --content-sessions
		analyser_status
	fi
}

case "${1:-}" in
install) shift; cmd_install "$@" ;;
uninstall) shift; cmd_uninstall "$@" ;;
bind-tools) shift; cmd_bind_tools "$@" ;;
status) shift; cmd_status ;;
*) die "usage: guard-setup install --from DIR [options] | uninstall [options] | bind-tools [--gh] [--yes] | status" ;;
esac
