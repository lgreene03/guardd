#!/bin/sh
# The Linux release check: every Linux check of the working product, one
# after another, in one VM, ending in one table, as scripts/vm/release-check.sh
# is for the Mac. What a release of Guard on Linux, or a distribution it
# claims, must pass. Ubuntu 24.04 is the one
# claimed, in the VM linux-spike.
#
# Run from the repository root, on the host:
#
#   scripts/linux/release-check.sh [--tier full|branch] VM OUT [CHECK...]
#
# It syncs the tree at HEAD into the guest, as git archive gives it, so
# nothing uncommitted is tested, and runs every check, or each one named,
# alone, through tart exec; a failure stops none of the others but one: build
# always runs first, since every other check runs what it builds, and left
# last, and where build fails every check after it, left but, is not run and
# counts as a failure, so that none is of the programs an earlier build left.
# The build leaves a record beside its programs, the tree's commit and each
# program's hash, which each check that runs them reads back, failing where
# it does not name this tree's commit or a program is not the one hashed; the
# commit and guardd-linux's hash head that check's log.
# --tier full, the default, is the release check. --tier branch, which may
# be given anywhere, is what a branch runs: it leaves deb-life, the .deb's
# life cycle, to the full release
# check, with a skip line saying so, and the summary says the tier on its
# Tier line and in its verdict, so a branch run cannot be taken for a
# release check.
# Each check's whole output is OUT/NAME.log. OUT/summary.txt has the tree,
# the guest and the tier, a line for each check, pass, FAIL or skip, with its
# time and its result, then the verdict. What the checks keep in the guest is
# fetched into OUT/guest/. It needs no sudo on the host: in the guest, a
# check that needs root has it through sudo -n, which tart exec's account
# has there. Each check is benign by construction, stand-in credentials and
# decoys only; the VM runs contained all the same.
#
#   build       the source tree's own target folder removed, whoever made it,
#               so that every earlier build is gone, then linux-client
#               and guard built in release mode as the package is built
#               (packaging/linux/build-env.sh), into target/, each program
#               where cargo's own output names it, so that every check runs
#               the programs the package ships: guardd-linux, guard-session,
#               guard, guard-ssh-agent, guard-bus-proxy, guard-dns and
#               git-credential-guard
#   clippy      clippy on the Linux crates, guard and control among them,
#               warnings as errors
#   tests       the Linux crates' tests, guard's and control's among them
#   bind        daemon-check.sh setup, bind and cleanup
#   closed      daemon-check.sh setup, closed and cleanup
#   selfprotect daemon-check.sh setup, selfprotect and cleanup: R-027,
#               R-008's Linux form and polkit's rule; it needs pkexec
#               installed in the guest
#   lineage     daemon-check.sh setup, lineage and cleanup: each session
#               held by Guard's cgroup hierarchy as well as by lineage, so
#               children made with CLONE_PARENT and orphans stay in it;
#               python3 and unshare, Ubuntu's own
#   sshagent    daemon-check.sh setup, sshagent and cleanup: Guard's SSH
#               agent behind its proxy, guard-ssh-agent, from a session and
#               as the developer; OpenSSH's
#               client and server, Ubuntu's own
#   reads       daemon-check.sh setup, reads and cleanup: what install
#               and build scripts read, R-022, by Linux's places, refused by
#               a file's name and by its identity under another name, an
#               agent's and the developer's own let through, a second
#               account with its home in /var/home, the cost of a script's
#               wait for notes, and late reads; python3, Ubuntu's own
#   attackcred  daemon-check.sh setup, attackcred and cleanup: ATT&CK
#               credentials on Linux, decoys refused to a stand-in
#               session under each row's rule and recorded, read by the
#               developer, near misses let through
#   attackpersist
#               daemon-check.sh setup, attackpersist and cleanup: the
#               browsers' native messaging hosts and installed extensions, and
#               two editors' extensions, in a home, a session's writes refused under R-013 and recorded by
#               the place, the developer's let through; a Chromium profile's
#               settings, no places for now, let through
#   rootsession daemon-check.sh setup, rootsession and cleanup: ATT&CK's
#               places outside the homes, refused to sessions started as
#               root and recorded by the place, root's own writes outside
#               every session let through; the loader's list and cache and
#               dpkg's maintainer scripts, no places for now, let through
#   outside     outside-check.sh: Guard's own BPF programs, which refuse a
#               session's starts outside itself, with the real guardd-linux
#               and real sessions, as root;
#               it starts and stops its own daemons, needs none running and
#               no pin there, and takes away every pin it made before its
#               last line; tmux, screen, python3 and OpenSSH, Ubuntu's own,
#               and Neovim and Flatpak's xdg-dbus-proxy where they are, four
#               cases more, which the VM does not have; R-033's attach and
#               signal programs, off, told and refused, each by its own
#               setting (the lock-order run, lockdep-check.sh, is run by
#               hand and is no part of this check)
#   install     install-check.sh, the self-hosted runner's install
#   session     session-check.sh, guard-session
#   ci-JOB      the CI harness's job JOB, scripts/ci-harness/jobs/JOB.json,
#               then the harness's clean
#   devinstall  devinstall-check.sh, the developer machine's installer
#   sshagent-install
#               sshagent-install-check.sh, the installer's SSH agent
#   cli         cli-check.sh, the guard command and its notifier
#   busproxy    busproxy-check.sh, Guard's filtering proxy for the session
#               bus against the VM's own dbus-daemon session bus: the user
#               manager refused, notifications through, the Secret Service
#               refused by default, ownership and monitoring refused, the way
#               to it by Guard's BPF programs, the session sent there at the
#               bus's usual path and refused the real bus by any other, its
#               socket's place kept, its restart and socket, and uninstall
#               leaving nothing; python3's dbus module and notify-send,
#               Ubuntu's own
#   footholds   footholds-check.sh, what footholds from outside on Linux
#               only tell: guard exposure's listing of stand-in listeners,
#               Ubuntu's own python3 -m http.server and UDP sockets, beyond
#               loopback alone, port 22 as ssh.socket's and sshd's, each account
#               its own, ufw's state and each listing's time; and a loopback SSH
#               login by a disposable account recorded under R-025 from logind,
#               with its end; and what a session can
#               make them do; OpenSSH, iproute2 and python3's dbus module,
#               Ubuntu's own
#   remote      remote-check.sh, the remote kind, its switch on for the
#               check alone: with
#               it off no remote session; the installer refusing it from an
#               SSH login and, with --remote-over-ssh, installing whole;
#               told, a decoy read over SSH and SFTP fetches by internal-sftp
#               and sftp-server let through and told, sudo refused under
#               R-027, a polkit request refused, a forward to the user
#               manager's private socket refused under R-017, a read through
#               tart exec in no session, a stand-in agent's session inside
#               the login's, the login's own forwarded agent reachable from
#               its shell; a stand-in agent started over SSH refused the
#               login's forwarded agent, its shell's environment and its
#               tmux server, with the switch off and on, and its own rename
#               of a .env file let through, its script's refused, its
#               script's tmux server and environment reached; one session
#               for a login whose helper sshd runs as nobody; refused, the read
#               and the fetches refused; two
#               disposable accounts, OpenSSH, sudo, polkit and python3,
#               Ubuntu's own
#   exposed     exposed-check.sh, the exposed kind, its switch on for the
#               check alone: with
#               it off no exposed session; told, a stand-in server on the
#               VM's own address marked at its listen alone, by the address
#               and port read there, its child's decoy read told, its twin on
#               loopback untouched, a server in another network namespace
#               listed, R-022 not applied, an agent's start told, a start
#               file's write and a socket as good as root refused, a user
#               socket unit with Accept=no marked by a listing and its user
#               manager never, a shell over SSH in no exposed session;
#               refused, the read refused and a server as root's child refused
#               and said not to be contained; with the BPF programs off,
#               listeners marked by the listing alone and said so; 1,000
#               children's decisions timed, with the switch off and on; a
#               disposable account, OpenSSH, iproute2 and python3, Ubuntu's own
#   content     content-check.sh, the content kind, its switch on for the
#               check alone, its
#               stand-in handler, helper, listed child, second handler's two
#               images and mediator Ubuntu's own flock, cksum, taskset, b2sum,
#               ionice and chrt: with it off no content session;
#               --check-handler refusing a shell, an interpreter, a general
#               tool and a deputy by exit 3, a file the account can write,
#               one no package owns and a set-user-ID one by exit 1, and the
#               installer refusing such a handler; told, what the handler
#               runs a content root, its reads of a decoy and a .env told and
#               in guard log, the helper's own read in no session but a root
#               with a loader's variable, what the listed child runs a root,
#               a handler starting another in no session, below the mediator
#               every exec a root, an agent's start told, ~/.mailcap, a
#               browser's manifest, a socket as good as root and rootless
#               Docker's socket refused, never told as let through, the
#               developer's own shell untouched, and the first block posted
#               by guard notify; a handler's file replaced under it and
#               guardd-linux restarted, what it starts a root and its own
#               file run again in no session; refused, the reads and the
#               agent's start refused; a disposable account, dbus-daemon and
#               python3, Ubuntu's own
#   network     network-check.sh, the network layer, its switch on for the
#               check alone,
#               with stand-in servers and a stand-in DNS server in a network
#               namespace of the VM's on documentation addresses and .test
#               names, never a public host: a stand-in agent's TCP and UDP to
#               an unlisted address told once and a listed one untold, a
#               stand-in script's refused and let through, by io_uring,
#               sendmmsg, AF_UNSPEC, a mapped address, IPv6 and fast open;
#               the developer's own untouched; this machine's listeners by
#               who holds them, seeded again at a restart; names through
#               guard-dns, a script's exfil.guard.test refused and reaching
#               nothing, a query to any server redirected, 1,000 lookups each
#               followed by a connection, the forwarder stopped and started,
#               an admission ending with the daemon stopped; the
#               probes recorded; a disposable account, iproute2, systemd-
#               resolved and python3, Ubuntu's own
#   tripwire    tripwire-check.sh, the probing tripwire,
#               installed told, paused and stopped in turn: an honest
#               stand-in session refused one thing again and again not
#               tripped; a probing one tripped, told in the decision log,
#               the journal, guard log and guard tripwire; a script's
#               refusals counted in its agent's; paused, a session's
#               processes stopped and held against a SIGCONT, the
#               developer's own untouched, a resume refused to another
#               account and to a session and taken from the session's own,
#               held across a restart; stopped, its processes ended; two
#               disposable accounts and python3, Ubuntu's own
#   signin      signin-check.sh, the SSH new-host tell (R-039): a stand-in
#               agent's sign-in through Guard's proxy to stand-in sshds on
#               127.0.0.1, each with a host key of its own, told once with the
#               key's fingerprint and not again, another server's told, a
#               known one's told once in each later session, the
#               developer's own never, nine new hosts in an hour told eight
#               and one line for the rest, the record of hosts root's, mode
#               600 and kept from a session and from the proxy's account, no
#               refusal made or charged to the tripwire, no answer to an
#               account that is no proxy's, a held question costing the first
#               signature no more than 2.5 s beyond its hold, and the record
#               read again at a restart; and the proxy with its agent stopped,
#               and with a session holding every connection it may; a
#               disposable account, OpenSSH and python3, Ubuntu's own
#   netdefault  netdefault-check.sh, the network layer's default: an install
#               with no --network makes the layer told, with guard-dns's
#               account and service, a stand-in agent's and script's
#               connections to an unlisted address, in a network namespace of
#               the VM's, told and let through, the developer's own untouched,
#               an upgrade keeping it and --network off keeping the old
#               default, and uninstall leaving none of it; a disposable
#               account, iproute2 and python3, Ubuntu's own
#   volume      volume-check.sh, a session's use of a removable disk or a
#               share (R-036): loopback ext4 images made removable by
#               --volume, one mounted before the daemon starts and one after,
#               a write told once for a session and a read told, forgotten at
#               its unmount, an image its disk calls fixed not judged,
#               --volume-own, a loopback NFS share under the default,
#               --volumes off, and --volumes refused refused at
#               the start; it stops unless the guest holds the marker
#               scripts/vm/start-contained.sh leaves, so the VM is started
#               contained; a disposable account, losetup and mkfs.ext4,
#               Ubuntu's own
#   input       input-check.sh, a session's connection to a display, audio or
#               accessibility server (R-035): stand-in listeners at the names
#               a desktop's servers bind, told by default, refused with
#               --input refused and left alone with --input off, the
#               developer's own and the lookalikes let through, a listener the
#               session made not told; it stops unless the guest holds the
#               marker scripts/vm/start-contained.sh leaves; a disposable
#               account
#   rootsock    rootsock-check.sh, --root-sockets (R-027): a session's
#               connection to a socket as good as root told by default,
#               refused to an install script's session with scripts and to
#               every session with all, a descriptor for it passed to a
#               session refused at its receipt, the developer's own let
#               through, observe mode, the setting kept by an install and
#               refused by an upgrade, and uninstall leaving nothing; a
#               disposable account and python3, Ubuntu's own
#   guardfiles  guardfiles-check.sh, --guard-files and --guard-signals
#               (R-008): decoys of Guard's own files and programs, never its
#               real ones, kept from a session's rename, removal and change
#               of mode, owner or size and from its signal, refused, told,
#               off as by default and in observe mode, each program alone,
#               the developer's own operations let through, and the
#               conflicts refused at the start; it starts a guardd-linux of
#               its own; a disposable account and python3, Ubuntu's own
#   phrase      phrase-check.sh, the phrase (T1685.003): four words of
#               Guard's own list for each account, told only to a caller
#               outside every session, by guard phrase and on the report
#               socket, and refused to a session of any kind, to a service's
#               account and to a request that names an account, rotated by
#               guard phrase --rotate, printed first by guard canaries on,
#               the file root's, mode 600, kept by an upgrade and removed by
#               uninstall; disposable accounts and python3, Ubuntu's own
#   traces      traces-check.sh, --traces (R-044): a session's open for
#               writing of a shell's or a tool's history refused, its
#               removal of one told and never undone, told and off as set,
#               the developer's own never judged; a disposable account
#   disguise    disguise-check.sh, --disguise (R-045): a name or a program a
#               session makes or runs under a name or in a place made to look
#               like something else let through and recorded with its tell,
#               the developer's own not; off as set; a disposable account
#   credplaces  credential-places-check.sh, what a session may not open in a
#               home (R-005, R-015, R-019, R-020 and R-100 on Linux) and the
#               history it is told of writing, over decoys; it stops unless
#               the guest holds the marker scripts/vm/start-contained.sh
#               leaves; a disposable account
#   foldermoves folder-moves-check.sh, what a session may not rename, exchange
#               or hard-link in a home (R-006, R-005 and each credential's
#               rule on Linux), as installed, as tracing programs and in
#               observe mode, over decoys; it stops unless the guest holds the
#               same marker; two disposable accounts, whose homes of decoys
#               it puts away in /opt/guard-folder-moves-check-left and takes
#               away there by name
#   sysplaces   system-places-check.sh, the machine's own secrets (R-101) and
#               the administrator's settings (R-013's system places), over
#               decoys, by a guardd-linux of its own; a disposable account
#   evasion     evasion-check.sh, R-046's two BPF programs, a run from an open
#               file and a large user. attribute, off as by default and as
#               set, by a guardd-linux of its own; a disposable account
#   traceprogs  trace-programs-check.sh, R-044's kernel half, the Guard
#               programs' judgement of a session's change to the times, mode,
#               owner or size of a record of what happened, off as by default
#               and as set, by a guardd-linux of its own; a disposable account
#   programs    programs-check.sh, R-103: a session's run of a program of a
#               named kind told once for each session and program, never
#               refused; it stops unless the guest holds the contained marker;
#               a disposable account
#   devices     devices-check.sh, R-102: a session's open of a device node
#               judged by its type and numbers, over nodes the check makes
#               with mknod, capture told and raw refused as by default and as
#               set; it stops unless the guest holds the contained marker; a
#               disposable account and one loop device
#   behave      behave-check.sh, what the analyser (R-040) tells of a Linux
#               session's discovery, collection and execution over a real
#               decision log at --log-level all, the content kind's
#               sessions, and start-up entries put in place outside every
#               session; guard-analyse built with the programs; it stops
#               unless the guest holds the contained marker; a disposable
#               account
#   agentsfound agents-found-check.sh, stand-ins put where each installer
#               puts an agent's program: held, its own login read by it alone,
#               through npm's update and a restart of the daemon; it stops
#               unless the guest holds the contained marker; a disposable
#               account
#   kernelparts kernel-parts-check.sh, R-047: a module the kernel is asked
#               to load for a session from outside, off as by default, told
#               and refused, by a guardd-linux of its own; it stops unless
#               the guest holds the contained marker; a disposable account
#   deb         the package for Ubuntu 24.04 built by
#               packaging/linux/build-deb.sh into a new target folder, and
#               built again into another, then deb-check.sh inspect: what
#               dpkg-deb --info and --contents say, that the programs are the
#               ones the first build made, that the two builds are the same, and lintian
#               where it is installed
#   deb-life   the package, and a later version of it, built, then
#               deb-check.sh life: installed with apt from the local file,
#               status, a session refused a credential, --bind-tools, two
#               upgrades, apt remove, an install by hand that apt purge must
#               leave, an uninstall that cannot finish, and nothing left
#   left        Guard's cgroup hierarchy released first, as uninstall
#               releases it, since session-check.sh and the harness leave it
#               for the next daemon; then what the checks and installers
#               make is gone: the daemons, units, programs, folders, records,
#               accounts, the SSH agent's parts and the hierarchy, each
#               looked for, and the settings
#               --bind-tools changes, apport's unit, the listings of the
#               folders they write in, /home and /var/mail, and the files
#               runs cut short leave, each as the sync recorded it before the
#               first check; and what signin, netdefault, volume, input,
#               rootsock, guardfiles, phrase, traces, disguise, credplaces,
#               foldermoves, sysplaces, evasion, traceprogs, programs, devices, behave, agentsfound and kernelparts
#               make: their programs and work folders, accounts, stand-in
#               sockets, transient unit, namespace and link, the record of
#               signed-in hosts, mount folder, loop devices and the
#               forwarder's account and service
#
# Each check is a line of CHECKS, NAME or NAME:LEAST, LEAST the fewest
# passing cases it must count, and a function check_NAME, its - written _,
# whose last line is "result: pass|FAIL|skip NAME: what it found". The host
# counts a check as passed only with that line saying pass and exit 0. To
# add a check, add both. Every check but left also fails if it leaves one of
# Guard's places, FOOTPRINT, that was not there before it, naming each.
set -u

# Each check's floor is the fewest passes a whole run of it makes, so that a
# case that quietly stops running fails the check. A floor is the count of a
# run that passed on kernel 7.0, or the one its own script sets as FLOOR. That
# of ci-reach-enforce leaves out three cases that need a namespace not every
# kernel gives, and that of tests is far below what the crates have now.
CHECKS="
build
clippy
tests:4700
bind:102
closed:93
selfprotect:76
lineage:29
sshagent:46
persist:181
reads:66
attackcred:85
attackpersist:44
rootsession:127
outside:444
install:61
session:251
ci-ordinary:37
ci-reach-enforce:37
ci-reach-observe:24
ci-reach-own-shell:29
ci-step-own-observe:16
ci-self-hosted:51
devinstall:302
sshagent-install:53
cli:309
busproxy:107
footholds:69
remote:67
exposed:59
content:65
canaries:23
network:252
tripwire:48
signin:39
netdefault:35
volume:36
input:51
rootsock:56
guardfiles:134
phrase:87
traces:50
disguise:40
credplaces:85
foldermoves:190
sysplaces:182
evasion:56
traceprogs:45
programs:117
devices:60
behave:50
agentsfound:110
kernelparts:50
deb:35
deb-life:117
left:231
"
# In the guest: the tree, in the admin account's home, which no other
# account can write; and where the checks
# keep what they make. That is not in an account's home: some checks run
# part of their work as other accounts, the CI runner's ci-runner and the
# notifier's stand-in gcli1, which must reach their own folders in it, and
# the admin account's home is mode 750. So it is a folder below
# /var/tmp/guard-release-check, which the release check makes as root, mode
# 755, and refuses to use unless it is root's, mode 755 and no link, since
# /var/tmp lets any account make a name there first: so no
# other account can write where the host removes, and every account can
# reach what it is given there. The host takes the tree only under the
# admin account's home, and the checks' folder only directly below that
# root-made folder.
SRC=${GUARD_SRC:-/home/admin/guard-src}
OUTS=/var/tmp/guard-release-check
GOUT=${GUARD_OUT:-$OUTS/out}
SELF=scripts/linux/release-check.sh
# What the branch tier leaves to the full release check.
BRANCH_LEAVES="deb-life"

names() { printf '%s\n' "$CHECKS" | sed -n 's/^\([a-z0-9-][a-z0-9-]*\).*/\1/p'; }
known() { [ -n "$1" ] && names | grep -q -x -F -- "$1"; }
# The fewest passing cases the check NAME must count; 1 when CHECKS gives
# none.
least_of() {
	lo_n=$(printf '%s\n' "$CHECKS" | sed -n "s/^$1:\([0-9][0-9]*\)\$/\1/p")
	echo "${lo_n:-1}"
}

# ---- On the host -------------------------------------------------------

die() {
	echo "release-check: $*" >&2
	exit 1
}

# One line of the summary: NAME VERDICT SECONDS NOTE.
line() { printf '%-20s %-5s %5ds  %s\n' "$1" "$2" "$3" "$4" | tee -a "$summary"; }

# A guest folder the host removes in, from its environment, with no quote,
# space or .. in it: the tree under the admin account's home, below it; the
# checks' folder directly below the root-made $OUTS.
guest_path_ok() {
	case $1 in
	*"'"* | *'"'* | *' '* | *'\'* | *..* | *'$'* | *'`'*) return 1 ;;
	esac
	case $2:$1 in
	src:/home/admin/?*) ;;
	out:"$OUTS"/?*) [ "${1#"$OUTS"/}" = "${1##*/}" ] ;;
	*) return 1 ;;
	esac
}

# Clear the guest's tree of all but target/, but only a folder that is empty
# or a Guard tree; copy HEAD's tree in, each file given the time it is
# written rather than the commit's, so that no build left by another tree can
# look newer than its source; put the commit and its time beside it; make the
# folder the checks keep what they make in, the account's own and mode 755,
# below $OUTS, which is made as root, mode 755, if it is not there, and
# must be root's, mode 755 and no link;
# and record the machine, for left to compare with.
sync_tree() {
	echo "== sync: $commit into $vm:$SRC"
	git archive --format=tar -o "$tmp/tree.tar" "$commit" || return 1
	commit_time=$(git log -1 --format=%ct "$commit") || return 1
	tart exec "$vm" sh -c "mkdir -p '$SRC' && cd '$SRC' && { [ -z \"\$(ls -A)\" ] || { [ -f Cargo.toml ] && [ -d crates/linux-client ]; } || { echo '$SRC is neither empty nor a Guard tree, so nothing is cleared'; exit 1; }; } && find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +" || return 1
	tart exec -i "$vm" tar -xmf - -C "$SRC" < "$tmp/tree.tar" || return 1
	tart exec "$vm" sh -c "printf '%s\n' '$commit' > '$SRC/.tree-commit' && printf '%s\n' '$commit_time' > '$SRC/.tree-time'" || return 1
	tart exec "$vm" sh -c "{ [ -L '$OUTS' ] || [ -e '$OUTS' ] || sudo -n install -d -o root -g root -m 0755 '$OUTS'; } && [ ! -L '$OUTS' ] && [ -d '$OUTS' ] && [ \"\$(stat -c '%u %a' '$OUTS')\" = '0 755' ] || { echo '$OUTS is not a folder of root alone, mode 755, so nothing is kept there'; exit 1; }" || return 1
	tart exec "$vm" sh -c "sudo -n rm -rf '$GOUT' && sudo -n install -d -o \"\$(id -u)\" -g \"\$(id -g)\" -m 0755 '$GOUT' && [ \"\$(stat -c '%u %a' '$GOUT')\" = \"\$(id -u) 755\" ]" || return 1
	tart exec "$vm" env GUARD_SRC="$SRC" GUARD_OUT="$GOUT" sh "$SRC/$SELF" record || return 1
}

# Run the check NAME in the guest, alone, and add its line to the summary.
run_check() {
	rc_name=$1
	rc_start=$(date +%s)
	echo "== $rc_name"
	tart exec "$vm" env GUARD_SRC="$SRC" GUARD_OUT="$GOUT" sh "$SRC/$SELF" guest "$rc_name" > "$out/$rc_name.log" 2>&1
	rc_rc=$?
	rc_last=$(tail -n 1 "$out/$rc_name.log")
	case $rc_last in
	"result: pass $rc_name: "* | "result: FAIL $rc_name: "* | "result: skip $rc_name: "*)
		rc_said=${rc_last#result: }
		rc_said=${rc_said%%" $rc_name: "*}
		rc_note=${rc_last#"result: $rc_said $rc_name: "}
		;;
	*)
		rc_said=none
		rc_note="no result line; its last line: $rc_last"
		;;
	esac
	case $rc_rc:$rc_said in
	0:pass) rc_verdict=pass ;;
	0:skip)
		rc_verdict=skip
		skipped="$skipped $rc_name"
		;;
	*)
		rc_verdict=FAIL
		failed=$((failed + 1))
		# A FAIL line ends its check with exit 1, and names the exit of what
		# it ran itself, so only another line's exit is added.
		[ "$rc_rc" = 0 ] || [ "$rc_said" = FAIL ] || rc_note="$rc_note; exit $rc_rc"
		;;
	esac
	line "$rc_name" "$rc_verdict" "$(($(date +%s) - rc_start))" "$rc_note"
}

# The stall-breaker (scripts/linux/stall-breaker.sh) watches the guest
# for the whole run: if a permission daemon stops answering, it kills the
# daemon, so that the guest frees itself rather than needing a restart by
# hand. One already watching is left to watch, and stopped only by
# whoever started it. Only what its log says during this run counts: a stall
# it acted on fails the run.
breaker_start() {
	breaker_ours=no
	breaker_from=0
	[ -f scripts/linux/stall-breaker.sh ] || return 0
	bs_n=$(tart exec "$vm" sh -c "sudo -n cat /dev/shm/stall-breaker/log 2> /dev/null | wc -l" 2> /dev/null | tr -d ' ')
	case $bs_n in '' | *[!0-9]*) bs_n=0 ;; esac
	breaker_from=$bs_n
	if tart exec "$vm" sudo -n bash "$SRC/scripts/linux/stall-breaker.sh" start --for 43200 > "$out/stall-breaker.log" 2>&1; then
		breaker_ours=yes
	elif grep -q 'one already watches' "$out/stall-breaker.log"; then
		echo "release-check: a stall-breaker already watches the guest; it is left to watch" | tee -a "$summary"
	else
		echo "release-check: the stall-breaker did not start, so a hang would need a restart by hand; see $out/stall-breaker.log" | tee -a "$summary"
	fi
}

breaker_end() {
	[ -f scripts/linux/stall-breaker.sh ] || return 0
	tart exec "$vm" sh -c "sudo -n cat /dev/shm/stall-breaker/log 2> /dev/null | tail -n +$((breaker_from + 1))" > "$out/stall-breaker-run.log" 2>&1
	if grep -q ' STALLED: ' "$out/stall-breaker-run.log"; then
		echo "release-check: the guest stalled during the run and the stall-breaker acted; see $out/stall-breaker-run.log" | tee -a "$summary"
		failed=$((failed + 1))
	fi
	if [ "$breaker_ours" = yes ]; then
		tart exec "$vm" sudo -n bash "$SRC/scripts/linux/stall-breaker.sh" stop >> "$out/stall-breaker.log" 2>&1
	fi
}

# What the checks kept in the guest, but any package file, into OUT/guest.
fetch() {
	if tart exec "$vm" sudo -n tar -C "$GOUT" --exclude='*.deb' -cf - . > "$tmp/guest.tar" 2> "$out/fetch.log"; then
		mkdir -p "$out/guest" && tar -xf "$tmp/guest.tar" -C "$out/guest" 2>> "$out/fetch.log"
	else
		echo "release-check: what the checks kept in the guest could not be fetched; see $out/fetch.log" | tee -a "$summary"
	fi
	rm -f "$tmp/guest.tar"
	[ -s "$out/fetch.log" ] || rm -f "$out/fetch.log"
}

# Whether the tier leaves the check NAME to the full release check.
left_by_tier() {
	[ "$tier" = branch ] || return 1
	case " $BRANCH_LEAVES " in *" $1 "*) return 0 ;; esac
	return 1
}

host() {
	# The one option, --tier, wherever it is; the rest kept in order.
	tier=full
	ho_n=$#
	while [ "$ho_n" -gt 0 ]; do
		ho_a=$1
		shift
		ho_n=$((ho_n - 1))
		case $ho_a in
		--tier)
			if [ "$ho_n" -eq 0 ]; then
				echo "release-check: --tier needs a value, full or branch" >&2
				exit 2
			fi
			tier=$1
			shift
			ho_n=$((ho_n - 1))
			;;
		--tier=*) tier=${ho_a#--tier=} ;;
		-*)
			echo "release-check: no option $ho_a; the one option is --tier full|branch" >&2
			exit 2
			;;
		*) set -- "$@" "$ho_a" ;;
		esac
	done
	case $tier in
	full | branch) ;;
	*)
		echo "release-check: no tier $tier; the tiers are full and branch" >&2
		exit 2
		;;
	esac
	if [ $# -lt 2 ]; then
		echo "usage: release-check.sh [--tier full|branch] VM OUT [CHECK...]" >&2
		echo "checks: $(names | tr '\n' ' ')" >&2
		exit 2
	fi
	vm=$1
	out=$2
	shift 2
	named=""
	if [ $# -eq 0 ]; then
		todo=$(names | tr '\n' ' ')
	else
		todo=build
		for hc in "$@"; do
			if ! known "$hc"; then
				echo "release-check: no check named $hc; the checks are: $(names | tr '\n' ' ')" >&2
				exit 2
			fi
			case " $named " in *" $hc "*) ;; *) named="$named $hc" ;; esac
			case " $todo left " in *" $hc "*) ;; *) todo="$todo $hc" ;; esac
		done
		todo="$todo left"
	fi
	if [ "$tier" = branch ]; then
		tier_line="Tier: branch, not a release check: $BRANCH_LEAVES left out, the rest as in the full release check"
	elif [ -z "$named" ]; then
		tier_line="Tier: full, the release check"
	else
		tier_line="Tier: full"
	fi
	[ -z "$named" ] || tier_line="$tier_line; only the checks named:$named"
	if ! guest_path_ok "$SRC" src || ! guest_path_ok "$GOUT" out; then
		echo "release-check: GUARD_SRC must name a folder below /home/admin, and GUARD_OUT one directly below $OUTS, each with no quote, space or .. in it, since the host removes what is in them in the guest; $SRC or $GOUT is not" >&2
		exit 2
	fi
	[ "$SRC" != "$GOUT" ] || {
		echo "release-check: GUARD_SRC and GUARD_OUT must differ" >&2
		exit 2
	}
	[ -f "$SELF" ] || die "run it from the repository root"
	commit=$(git rev-parse HEAD) || die "not in a git repository"
	changed=$(git status --porcelain | wc -l | tr -d ' ')
	mkdir -p "$out" || exit 1
	summary=$out/summary.txt
	: > "$summary"
	failed=0
	skipped=""
	left_out=""
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/guard-release.XXXXXX") || die "cannot make a folder for the tree"
	trap 'rm -f "$tmp/tree.tar" "$tmp/guest.tar"; rmdir "$tmp" 2> /dev/null' EXIT
	{
		echo "Release check (Linux), $(date -u +%Y-%m-%dT%H:%M:%SZ), $vm"
		if [ "$changed" = 0 ]; then
			echo "Tree: $commit, as git archive gives HEAD"
		else
			echo "Tree: $commit, as git archive gives HEAD; $changed uncommitted change(s) in the working tree are not in it"
		fi
		tart exec "$vm" sh -c '. /etc/os-release; echo "Guest: $PRETTY_NAME, $(uname -s) $(uname -r) $(uname -m), checks run as $(id -un)"' 2>&1
		echo "$tier_line."
	} | tee -a "$summary"
	sync_start=$(date +%s)
	if ! sync_tree > "$out/sync.log" 2>&1; then
		line sync FAIL "$(($(date +%s) - sync_start))" "the tree could not be put in the guest; see $out/sync.log"
		echo "Release check in $vm: the tree could not be synced, so no check ran." | tee -a "$summary"
		exit 1
	fi
	breaker_start
	build_failed=no
	for hc in $todo; do
		if left_by_tier "$hc"; then
			left_out="$left_out $hc"
			line "$hc" skip 0 "left out by the branch tier; the full release check runs it"
		elif [ "$build_failed" = yes ] && [ "$hc" != left ]; then
			# Nothing after a failed build is of this tree's programs: what is
			# in the guest is an earlier build's, which no check here tests.
			failed=$((failed + 1))
			line "$hc" FAIL 0 "not run: the build failed, so no check could be of this tree's programs, and an earlier build's are not tested"
		else
			run_check "$hc"
			[ "$hc" != build ] || [ "$rc_verdict" = pass ] || build_failed=yes
		fi
	done
	breaker_end
	fetch
	if [ "$tier" = branch ]; then
		if [ "$failed" -ne 0 ]; then
			echo "Release check in $vm, branch tier, not a release check: $failed check(s) failed; see $out/*.log." | tee -a "$summary"
		else
			echo "Release check in $vm, branch tier, not a release check: every check run passed${left_out:+; left out:$left_out}${skipped:+; skipped:$skipped}." | tee -a "$summary"
		fi
	elif [ "$failed" -ne 0 ]; then
		echo "Release check in $vm: $failed check(s) failed; see $out/*.log." | tee -a "$summary"
	elif [ -n "$skipped" ]; then
		echo "Release check in $vm: every check run passed; skipped:$skipped." | tee -a "$summary"
	else
		echo "Release check in $vm: every check passed." | tee -a "$summary"
	fi
	[ "$failed" -eq 0 ]
}

# ---- In the guest ------------------------------------------------------

# Guard's own places that no check may leave behind: each that a check
# leaves and did not find before it is that check's leftover, and fails it
# by name. Only additions count, since a check may remove another's. The
# cgroup hierarchy's mount point, /run/guard-linux-lineage, is not among
# them: session-check.sh and the harness leave it for the next daemon on
# purpose, and left releases it. A check that tidies by hand what an
# earlier one left could otherwise hide it until left, at the end, where it
# names no check. The pins of Guard's BPF programs are among them, since
# they go on refusing with no daemon. RC_FOOTPRINT replaces the list for the
# host test.
FOOTPRINT=${RC_FOOTPRINT:-"/run/guard /run/guard-linux /run/guard-linux-account /run/guard-linux-agent /run/guard-linux-polkit /var/lib/guard-linux /etc/guard-linux /opt/guard /usr/lib/guard /etc/systemd/system/guardd-linux.service /run/systemd/system/guardd-linux-ci.service /sys/fs/bpf/guard-linux"}
footprint() {
	for fp_p in $FOOTPRINT; do
		[ ! -e "$fp_p" ] && [ ! -L "$fp_p" ] || printf '%s ' "$fp_p"
	done
}

# The check's last line, and its end: pass and skip exit 0, FAIL 1. A check
# that left one of Guard's places it did not find fails, saying which.
result() {
	rs_verdict=$1
	rs_note=$2
	if [ -n "${found_before+set}" ]; then
		rs_new=""
		for rs_p in $(footprint); do
			case " $found_before " in *" $rs_p "*) ;; *) rs_new="$rs_new $rs_p" ;; esac
		done
		if [ -n "$rs_new" ]; then
			rs_note="$rs_note; left behind, not there before it:$rs_new"
			rs_verdict=FAIL
		fi
	fi
	echo "result: $rs_verdict $name: $rs_note"
	case $rs_verdict in pass | skip) exit 0 ;; esac
	exit 1
}

# A command as root: itself when this is root, else through sudo -n, or
# RC_SUDO, which the host test sets to run its stand-ins.
root() {
	if [ "$(id -u)" = 0 ]; then
		"$@"
	else
		${RC_SUDO:-sudo -n} "$@"
	fi
}

# counted LOG PASSING FAILING: how many lines of LOG start with each.
counted() {
	n_pass=$(grep -c -e "$2" "$1")
	n_fail=$(grep -c -e "$3" "$1")
}

# judge EXIT PASSED FAILED [MORE]: pass when EXIT is 0, nothing failed and
# at least the check's least passed. GUARD_LEAST, which hosted-check.sh gives
# where GitHub's machine cannot run a named case, is a lower least, and said.
judge() {
	jd_least=$(least_of "$name")
	jd_lower=""
	case ${GUARD_LEAST:-} in
	'' | *[!0-9]*) ;;
	*)
		if [ "$GUARD_LEAST" -lt "$jd_least" ]; then
			jd_lower=", $jd_least in the virtual machine"
			jd_least=$GUARD_LEAST
		fi
		;;
	esac
	jd_note="$2 passed, $3 failed, at least $jd_least expected$jd_lower${4:+; $4}"
	if [ "$1" -eq 0 ] && [ "$3" -eq 0 ] && [ "$2" -ge "$jd_least" ]; then
		result pass "$jd_note"
	fi
	result FAIL "$jd_note; exit $1"
}

# run_logged LOG COMMAND...: COMMAND's output to LOG, then shown; sets ran.
run_logged() {
	rl_log=$1
	shift
	"$@" > "$rl_log" 2>&1
	ran=$?
	cat "$rl_log"
	echo "== exit $ran"
}

# The target folder every check builds into and runs from, named to cargo
# each time, so that neither CARGO_TARGET_DIR nor build.target-dir can move
# a build elsewhere.
target_dir() { echo "$(pwd -P)/target"; }

# The programs the release build makes, each of which the other checks run.
PROGRAMS="guardd-linux guard-session guard guard-ssh-agent guard-bus-proxy guard-dns git-credential-guard"

hash_once() {
	if command -v sha256sum > /dev/null; then
		sha256sum "$1" 2> /dev/null | cut -d' ' -f1
	else
		shasum -a 256 "$1" 2> /dev/null | cut -d' ' -f1
	fi
}

# The SHA-256 of a file, empty if it cannot be read. On a busy machine the
# pipe can give nothing for a file that is there, as when a process cannot be
# made for it; only that is asked again, three times in all, and any hash that
# comes back is the answer.
sha256_of() {
	so_try=1
	until so_hash=$(hash_once "$1"); [ -n "$so_hash" ]; do
		[ -f "$1" ] && [ -r "$1" ] && [ "$so_try" -lt 3 ] || return 0
		so_try=$((so_try + 1))
		echo "== $1 is there and gave no hash; asked again, $so_try of 3" >&2
		sleep 1
	done
	printf '%s\n' "$so_hash"
}

# Remove the check's own target folder, the source tree's, and nothing else,
# whatever is in it and whoever made it: only the folder $SRC/target, with the
# source folder an absolute path that is not / and has no newline in it, which
# a command substitution would drop from its end and so name a sibling, and the
# folder no link, so that no variable that is empty or names another place is
# ever removed.
remove_own_target() {
	ro_dir=$1
	[ -n "${SRC:-}" ] && [ -n "$ro_dir" ] || return 1
	ro_nl='
'
	ro_raw=$(cd "$SRC" 2> /dev/null && pwd -P && echo x) || return 1
	ro_src=${ro_raw%"${ro_nl}x"}
	case $ro_src in *"$ro_nl"*) return 1 ;; esac
	case $ro_src in /?*) ;; *) return 1 ;; esac
	[ "$ro_dir" = "$ro_src/target" ] || return 1
	[ ! -L "$ro_dir" ] || return 1
	[ -e "$ro_dir" ] || return 0
	[ -d "$ro_dir" ] || return 1
	rm -r -f -- "${ro_dir:?}"
}

# The record the build leaves beside its programs, which every check that runs
# them reads back: the tree's commit, and each program's hash. A build that
# failed leaves the earlier one's programs where they were, and nothing ties
# those to this tree; this does.
built_record() { echo "$(target_dir)/.guard-built-from"; }

# The programs about to be run are the ones this tree's build made: the
# record is there, names this tree's commit, and each program is the file it
# hashed. A check run on anything else tests what it was not given, so it
# fails here, saying what it found; what it found is put at the head of its
# log as well.
programs_current() {
	pc_rec=$(built_record)
	pc_tree=$(cat .tree-commit 2> /dev/null)
	if [ ! -f "$pc_rec" ]; then
		echo "== programs under test: no record of a build of this tree ($pc_tree) beside $(target_dir)/release"
		result FAIL "no record that the programs in $(target_dir)/release were built from this tree, $pc_tree; the build check makes it, and none has run since the tree was put here"
	fi
	pc_built=$(sed -n 's/^commit //p' "$pc_rec")
	echo "== programs under test: built from $pc_built, the tree is $pc_tree; guardd-linux $(sha256_of "$(target_dir)/release/guardd-linux")"
	[ -n "$pc_tree" ] && [ "$pc_built" = "$pc_tree" ] || result FAIL "the programs in $(target_dir)/release were built from ${pc_built:-no commit}, not from this tree, ${pc_tree:-with no commit}; run the build check"
	pc_n=0
	pc_bad=""
	while read -r pc_hash pc_prog; do
		pc_n=$((pc_n + 1))
		pc_got=$(sha256_of "$(target_dir)/release/$pc_prog")
		[ -n "$pc_hash" ] && [ "$pc_got" = "$pc_hash" ] && continue
		pc_bad="$pc_bad $pc_prog"
		echo "== $pc_prog: the record has ${pc_hash:-no hash}, the file gave ${pc_got:-none}, and asked again $(sha256_of "$(target_dir)/release/$pc_prog")"
	done << EOF
$(sed -n '/^commit /!p' "$pc_rec")
EOF
	[ "$pc_n" -ge 1 ] || result FAIL "the build's record names no program"
	[ -z "$pc_bad" ] || result FAIL "not the programs the build check made from this tree, whose record has their hashes:$pc_bad"
}

check_build() {
	[ -f packaging/linux/build-env.sh ] || result FAIL "there is no packaging/linux/build-env.sh in this tree"
	cb_target=$(target_dir)
	echo "== $cb_target removed: every earlier build gone, so that nothing is built from another tree"
	remove_own_target "$cb_target" || result FAIL "$cb_target could not be removed; only the source tree's own target folder is, a folder and no link"
	[ ! -e "$cb_target" ] || result FAIL "$cb_target is still there after its removal"
	echo "== the release build, as the package's: packaging/linux/build-env.sh"
	# shellcheck disable=SC1091
	. packaging/linux/build-env.sh
	guard_release_build "$cb_target" 2>&1 || result FAIL "the release build failed"
	for cb_b in $PROGRAMS; do
		[ -x "$SRC/target/release/$cb_b" ] && [ "$cb_target/release/$cb_b" -ef "$SRC/target/release/$cb_b" ] ||
			result FAIL "cargo's $cb_b is not $SRC/target/release/$cb_b, which the other checks run"
	done
	cb_commit=$(cat .tree-commit 2> /dev/null)
	[ -n "$cb_commit" ] || result FAIL "there is no .tree-commit, so the programs cannot be tied to the tree"
	{
		printf 'commit %s\n' "$cb_commit"
		for cb_b in $PROGRAMS; do
			printf '%s %s\n' "$(sha256_of "$cb_target/release/$cb_b")" "$cb_b"
		done
	} > "$(built_record)" || result FAIL "the build's record could not be written"
	result pass "built from clean, $("$guard_rustc" --version 2> /dev/null | cut -d' ' -f1-2), as the package is: guardd-linux, guard-session, guard, guard-ssh-agent, guard-bus-proxy, guard-dns and git-credential-guard where cargo's own output names them, $SRC/target/release"
}

check_clippy() {
	cargo clippy --locked --offline -p linux-client -p policy -p lineage -p model -p guard -p control -p git-credential-guard --all-targets --target-dir "$(target_dir)" -- -D warnings 2>&1 ||
		result FAIL "clippy failed, or found warnings"
	result pass "clean, warnings as errors"
}

check_tests() {
	run_logged "$art/tests.log" cargo test --locked --offline --no-fail-fast -p linux-client -p policy -p lineage -p model -p guard -p control -p git-credential-guard -p dlog --target-dir "$(target_dir)"
	# shellcheck disable=SC2046
	set -- $(awk '/^test result:/ {p += $4; f += $6; i += $8} END {print p + 0, f + 0, i + 0}' "$art/tests.log")
	judge "$ran" "$1" "$2" "$3 ignored"
}

# daemon-check.sh STEP, between its setup and its cleanup.
check_proto() {
	cp_step=$1
	echo "== daemon-check.sh setup"
	run_logged "$art/setup.log" root env SRC="$SRC" sh scripts/linux/daemon-check.sh setup
	cp_setup=$ran
	echo "== daemon-check.sh $cp_step"
	run_logged "$art/$cp_step.log" root env SRC="$SRC" sh scripts/linux/daemon-check.sh "$cp_step"
	cp_ran=$ran
	echo "== daemon-check.sh cleanup"
	run_logged "$art/cleanup.log" root env SRC="$SRC" sh scripts/linux/daemon-check.sh cleanup
	counted "$art/$cp_step.log" '^PASS' '^FAIL'
	[ "$cp_setup" -eq 0 ] || result FAIL "setup failed, exit $cp_setup; $cp_step: $n_pass passed, $n_fail failed"
	[ "$ran" -eq 0 ] || result FAIL "cleanup failed, exit $ran; $cp_step: $n_pass passed, $n_fail failed"
	judge "$cp_ran" "$n_pass" "$n_fail"
}
check_bind() { check_proto bind; }
check_closed() { check_proto closed; }
check_selfprotect() { check_proto selfprotect; }
check_lineage() { check_proto lineage; }
check_sshagent() { check_proto sshagent; }
check_persist() { check_proto persist; }
check_reads() { check_proto reads; }
check_attackcred() { check_proto attackcred; }
check_attackpersist() { check_proto attackpersist; }
check_rootsession() { check_proto rootsession; }

# Guard's own BPF programs, as root, with its own account, daemons and
# stand-ins; it leaves no pin.
check_outside() {
	[ -f scripts/linux/outside-check.sh ] || result FAIL "there is no scripts/linux/outside-check.sh in this tree"
	run_logged "$art/outside-check.log" root env SRC="$SRC" OUTSIDE_KEEP="$art/guardd.log" OUTSIDE_NO_RESTART="${OUTSIDE_NO_RESTART:-}" sh scripts/linux/outside-check.sh
	counted "$art/outside-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The installer's SSH agent, as root, with its own account and programs.
check_sshagent_install() {
	run_logged "$art/sshagent-install-check.log" root env SRC="$SRC" sh scripts/linux/sshagent-install-check.sh
	counted "$art/sshagent-install-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

check_install() {
	run_logged "$art/install-check.log" root env SRC="$SRC" sh scripts/linux/install-check.sh
	counted "$art/install-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

check_session() {
	run_logged "$art/session-check.log" root env SRC="$SRC" sh scripts/linux/session-check.sh "$SRC/target/release/guard-session"
	counted "$art/session-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The CI harness's job JOB, then its clean, which removes the account.
check_ci() {
	cc_job=$1
	[ -f "scripts/ci-harness/jobs/$cc_job.json" ] || result FAIL "no scripts/ci-harness/jobs/$cc_job.json in the tree"
	run_logged "$art/job.log" root env SRC="$SRC" sh scripts/ci-harness/run-job.sh "scripts/ci-harness/jobs/$cc_job.json" "$art/results"
	cc_ran=$ran
	echo "== run-job.sh clean"
	run_logged "$art/clean.log" root env SRC="$SRC" sh scripts/ci-harness/run-job.sh clean
	counted "$art/job.log" '^pass:' '^FAIL'
	[ "$ran" -eq 0 ] || result FAIL "the harness's clean failed, exit $ran; $n_pass passed, $n_fail failed"
	cc_unshown=$(grep -c '^not shown:' "$art/job.log")
	[ "$cc_unshown" -eq 0 ] && cc_unshown="" || cc_unshown="$cc_unshown not shown, named in job.log"
	judge "$cc_ran" "$n_pass" "$n_fail" "$cc_unshown"
}

# The check of the developer machine's installer; a tree without it fails.
check_devinstall() {
	[ -f scripts/linux/devinstall-check.sh ] || result FAIL "there is no scripts/linux/devinstall-check.sh in this tree"
	run_logged "$art/devinstall-check.log" root env SRC="$SRC" sh scripts/linux/devinstall-check.sh
	counted "$art/devinstall-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The guard command and its notifier; what it keeps, in the check's folder.
check_cli() {
	[ -f scripts/linux/cli-check.sh ] || result FAIL "there is no scripts/linux/cli-check.sh in this tree"
	run_logged "$art/cli-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/cli-check.sh
	counted "$art/cli-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# Guard's filtering proxy for the session bus; what it keeps, in the
# check's folder.
check_busproxy() {
	[ -f scripts/linux/busproxy-check.sh ] || result FAIL "there is no scripts/linux/busproxy-check.sh in this tree"
	run_logged "$art/busproxy-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/busproxy-check.sh
	counted "$art/busproxy-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# What footholds from outside only tell on Linux: the exposure inventory
# and the record of logins; what it keeps, in the check's folder.
check_footholds() {
	[ -f scripts/linux/footholds-check.sh ] || result FAIL "there is no scripts/linux/footholds-check.sh in this tree"
	run_logged "$art/footholds-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/footholds-check.sh
	counted "$art/footholds-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The remote kind, behind its switch; what it keeps, in the check's folder.
check_remote() {
	[ -f scripts/linux/remote-check.sh ] || result FAIL "there is no scripts/linux/remote-check.sh in this tree"
	run_logged "$art/remote-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/remote-check.sh
	counted "$art/remote-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The exposed kind, behind its switch; what it keeps, in the check's folder.
check_exposed() {
	[ -f scripts/linux/exposed-check.sh ] || result FAIL "there is no scripts/linux/exposed-check.sh in this tree"
	run_logged "$art/exposed-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/exposed-check.sh
	counted "$art/exposed-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The content kind, behind its switch; what it keeps, in the check's folder.
check_content() {
	[ -f scripts/linux/content-check.sh ] || result FAIL "there is no scripts/linux/content-check.sh in this tree"
	run_logged "$art/content-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/content-check.sh
	counted "$art/content-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# Decoy credentials (R-030): a register written by hand, and one that
# guard canaries plants.
check_canaries() {
	[ -f scripts/linux/canary-check.sh ] || result FAIL "there is no scripts/linux/canary-check.sh in this tree"
	run_logged "$art/canary-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/canary-check.sh
	counted "$art/canary-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The network layer, behind its switch; what it keeps, in the check's
# folder.
check_network() {
	[ -f scripts/linux/network-check.sh ] || result FAIL "there is no scripts/linux/network-check.sh in this tree"
	run_logged "$art/network-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/network-check.sh
	counted "$art/network-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The probing tripwire, in each setting; what it keeps, in the check's
# folder.
check_tripwire() {
	[ -f scripts/linux/tripwire-check.sh ] || result FAIL "there is no scripts/linux/tripwire-check.sh in this tree"
	run_logged "$art/tripwire-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/tripwire-check.sh
	counted "$art/tripwire-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The SSH new-host tell (R-039), with stand-in sshds on loopback; it keeps
# nothing.
check_signin() {
	[ -f scripts/linux/signin-check.sh ] || result FAIL "there is no scripts/linux/signin-check.sh in this tree"
	run_logged "$art/signin-check.log" root env SRC="$SRC" sh scripts/linux/signin-check.sh
	counted "$art/signin-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The network layer's default, with a stand-in server in a network namespace;
# it keeps nothing.
check_netdefault() {
	[ -f scripts/linux/netdefault-check.sh ] || result FAIL "there is no scripts/linux/netdefault-check.sh in this tree"
	run_logged "$art/netdefault-check.log" root env SRC="$SRC" sh scripts/linux/netdefault-check.sh
	counted "$art/netdefault-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's use of a removable disk or a share (R-036), which needs the
# guest started contained; what it keeps, in the check's folder.
check_volume() {
	[ -f scripts/linux/volume-check.sh ] || result FAIL "there is no scripts/linux/volume-check.sh in this tree"
	run_logged "$art/volume-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/volume-check.sh
	counted "$art/volume-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's connection to a display, audio or accessibility server (R-035),
# which needs the guest started contained; what it keeps, in the check's
# folder.
check_input() {
	[ -f scripts/linux/input-check.sh ] || result FAIL "there is no scripts/linux/input-check.sh in this tree"
	run_logged "$art/input-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/input-check.sh
	counted "$art/input-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's connection to a socket as good as root (R-027), in each
# --root-sockets setting; what it keeps, in the check's folder.
check_rootsock() {
	[ -f scripts/linux/rootsock-check.sh ] || result FAIL "there is no scripts/linux/rootsock-check.sh in this tree"
	run_logged "$art/rootsock-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/rootsock-check.sh
	counted "$art/rootsock-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# Guard's own files and programs kept from a session's rename, removal,
# change and signal (R-008), by a daemon of the check's own; it keeps nothing.
check_guardfiles() {
	[ -f scripts/linux/guardfiles-check.sh ] || result FAIL "there is no scripts/linux/guardfiles-check.sh in this tree"
	run_logged "$art/guardfiles-check.log" root env SRC="$SRC" sh scripts/linux/guardfiles-check.sh
	counted "$art/guardfiles-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The phrase, told only outside every session; what it keeps, in the check's
# folder.
check_phrase() {
	[ -f scripts/linux/phrase-check.sh ] || result FAIL "there is no scripts/linux/phrase-check.sh in this tree"
	run_logged "$art/phrase-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/phrase-check.sh
	counted "$art/phrase-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's open for writing of the records of what happened (R-044), in
# each --traces setting; what it keeps, in the check's folder.
check_traces() {
	[ -f scripts/linux/traces-check.sh ] || result FAIL "there is no scripts/linux/traces-check.sh in this tree"
	run_logged "$art/traces-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/traces-check.sh
	counted "$art/traces-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A name or a program made to look like something else (R-045), by default
# and with --disguise off; what it keeps, in the check's folder.
check_disguise() {
	[ -f scripts/linux/disguise-check.sh ] || result FAIL "there is no scripts/linux/disguise-check.sh in this tree"
	run_logged "$art/disguise-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/disguise-check.sh
	counted "$art/disguise-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# What a session may not open in a home and the history it is told of
# writing, which needs the guest started contained; what it keeps, in the
# check's folder.
check_credplaces() {
	[ -f scripts/linux/credential-places-check.sh ] || result FAIL "there is no scripts/linux/credential-places-check.sh in this tree"
	run_logged "$art/credential-places-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/credential-places-check.sh
	counted "$art/credential-places-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# What a session may not move in a home, which needs the guest started
# contained; what it keeps, in the check's folder.
check_foldermoves() {
	[ -f scripts/linux/folder-moves-check.sh ] || result FAIL "there is no scripts/linux/folder-moves-check.sh in this tree"
	run_logged "$art/folder-moves-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/folder-moves-check.sh
	counted "$art/folder-moves-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# The machine's own secrets and the administrator's settings (R-101,
# R-013's system places), by a daemon of the check's own; it keeps nothing.
check_sysplaces() {
	[ -f scripts/linux/system-places-check.sh ] || result FAIL "there is no scripts/linux/system-places-check.sh in this tree"
	run_logged "$art/system-places-check.log" root env SRC="$SRC" sh scripts/linux/system-places-check.sh
	counted "$art/system-places-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# R-046's two programs, by a daemon of the check's own; it keeps nothing.
check_evasion() {
	[ -f scripts/linux/evasion-check.sh ] || result FAIL "there is no scripts/linux/evasion-check.sh in this tree"
	run_logged "$art/evasion-check.log" root env SRC="$SRC" sh scripts/linux/evasion-check.sh
	counted "$art/evasion-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# R-044's kernel half, by a daemon of the check's own; it keeps nothing.
check_traceprogs() {
	[ -f scripts/linux/trace-programs-check.sh ] || result FAIL "there is no scripts/linux/trace-programs-check.sh in this tree"
	run_logged "$art/trace-programs-check.log" root env SRC="$SRC" sh scripts/linux/trace-programs-check.sh
	counted "$art/trace-programs-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's run of a program of a named kind (R-103), which needs the guest
# started contained; what it keeps, in the check's folder.
check_programs() {
	[ -f scripts/linux/programs-check.sh ] || result FAIL "there is no scripts/linux/programs-check.sh in this tree"
	run_logged "$art/programs-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/programs-check.sh
	counted "$art/programs-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A session's open of a device node (R-102), which needs the guest started
# contained; what it keeps, in the check's folder.
check_devices() {
	[ -f scripts/linux/devices-check.sh ] || result FAIL "there is no scripts/linux/devices-check.sh in this tree"
	run_logged "$art/devices-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/devices-check.sh
	counted "$art/devices-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# What the analyser tells of a session's discovery, collection and execution
# over a real decision log, which needs the guest started contained and
# guard-analyse built with the programs; what it keeps, in the check's folder.
check_behave() {
	[ -f scripts/linux/behave-check.sh ] || result FAIL "there is no scripts/linux/behave-check.sh in this tree"
	run_logged "$art/behave-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/behave-check.sh
	counted "$art/behave-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# Whether an agent is held, and keeps its own login, however it was installed,
# which needs the guest started contained; what it keeps, in the check's folder.
check_agentsfound() {
	[ -f scripts/linux/agents-found-check.sh ] || result FAIL "there is no scripts/linux/agents-found-check.sh in this tree"
	run_logged "$art/agents-found-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/agents-found-check.sh
	counted "$art/agents-found-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# A module the kernel is asked to load for a session from outside (R-047),
# which needs the guest started contained; what it keeps, in the check's folder.
check_kernelparts() {
	[ -f scripts/linux/kernel-parts-check.sh ] || result FAIL "there is no scripts/linux/kernel-parts-check.sh in this tree"
	run_logged "$art/kernel-parts-check.log" root env SRC="$SRC" OUT="$art/kept" sh scripts/linux/kernel-parts-check.sh
	counted "$art/kernel-parts-check.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# build_deb FOLDER [OPTION...]: the package built into FOLDER, its files at
# the commit's time; sets deb to its file.
build_deb() {
	[ -f packaging/linux/build-deb.sh ] || result FAIL "there is no packaging/linux/build-deb.sh in this tree"
	bd_dir=$1
	if [ -f .tree-time ]; then
		SOURCE_DATE_EPOCH=$(cat .tree-time)
		export SOURCE_DATE_EPOCH
	fi
	run_logged "$bd_dir.log" sh packaging/linux/build-deb.sh "$@"
	[ "$ran" -eq 0 ] || result FAIL "build-deb.sh failed, exit $ran"
	set -- "$bd_dir"/guard_*.deb
	[ $# -eq 1 ] && [ -f "$1" ] || result FAIL "build-deb.sh made no one package in $bd_dir"
	deb=$1
}

# The package, built into a new target folder, then a second from the same
# tree in another, built from nothing, which must match it.
check_deb() {
	build_deb "$art/package" --target-dir "$art/target-first"
	cd_first=$deb
	build_deb "$art/again" --target-dir "$art/target-again"
	cd_again=$deb
	cargo clean --target-dir "$art/target-again" > "$art/clean-again.log" 2>&1 || result FAIL "cargo clean of the second build's target folder failed: $(tail -n 1 "$art/clean-again.log")"
	run_logged "$art/inspect.log" env SRC="$SRC" sh scripts/linux/deb-check.sh inspect "$cd_first" "$art/target-first" "$cd_again"
	cargo clean --target-dir "$art/target-first" > "$art/clean-first.log" 2>&1 || result FAIL "cargo clean of the first build's target folder failed: $(tail -n 1 "$art/clean-first.log")"
	counted "$art/inspect.log" '^pass:' '^FAIL'
	if grep -q '^note: lintian is not installed' "$art/inspect.log"; then
		judge "$ran" "$n_pass" "$n_fail" "lintian is not installed, so it was not run; it was not downloaded"
	fi
	judge "$ran" "$n_pass" "$n_fail" "lintian $(sed -n 's/^lintian exit /exit /p' "$art/inspect.log")"
}

check_deb_life() {
	cl_version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
	build_deb "$art/first"
	cl_first=$deb
	build_deb "$art/newer" --version "$cl_version+releasecheck1"
	run_logged "$art/life.log" root env SRC="$SRC" sh scripts/linux/deb-check.sh life "$cl_first" "$deb"
	counted "$art/life.log" '^pass:' '^FAIL'
	judge "$ran" "$n_pass" "$n_fail"
}

# left_case DESCRIPTION COMMAND...: a case that passes when COMMAND does.
left_case() {
	lc_d=$1
	shift
	if "$@"; then echo "pass: $lc_d"; else echo "FAIL: $lc_d"; fi
}
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
no_account() { ! getent passwd "$1" > /dev/null; }
not_active() { ! systemctl is-active --quiet "$1"; }
no_package() {
	case $(dpkg-query -W -f='${Status}' guard 2> /dev/null) in "" | *" not-installed") return 0 ;; esac
	return 1
}

# What the checks change and must put back, a line each, KEY: VALUE, as the
# sync records it before the first check and left compares it after the
# last: the settings --bind-tools changes,
# apport's unit, the listings of the folders the checks and installers write
# in, of /home and of /var/mail, and the files runs cut short leave.
machine_state() {
	echo "apport.service: $(systemctl is-enabled apport.service 2>&1), $(systemctl is-active apport.service 2>&1)"
	for ms_k in kernel/core_pattern fs/suid_dumpable kernel/core_pipe_limit kernel/yama/ptrace_scope; do
		echo "$ms_k: $(cat "/proc/sys/$ms_k" 2>&1)"
	done
	# With the folders the guard command's install and polkit's rule are
	# written in, and /var/lib, where the decision log's folder is made.
	for ms_d in /etc/systemd/system /etc/systemd/system/multi-user.target.wants /etc/apt/apt.conf.d /etc/sysctl.d /opt /home /var/mail \
		/etc/systemd/user /etc/systemd/user/graphical-session.target.wants /etc/polkit-1/rules.d /usr/local/bin /var/lib /etc/profile.d; do
		echo "listing of $ms_d: $(ls -A "$ms_d" 2>&1 | tr '\n' ' ')"
	done
	# node-flag's folders in each home, which uninstall removes only where
	# node-flag made them (guard-setup.sh, node_unmake).
	echo "settings folders in homes: $(for ms_h in /root /home/*; do for ms_d in .config .config/environment.d; do [ ! -d "$ms_h/$ms_d" ] || printf '%s ' "$ms_h/$ms_d"; done; done)"
	echo "work folders in /run: $(find /run -maxdepth 1 \( -name 'guard-setup.*' -o -name 'guard-deb-check.*' \) 2> /dev/null | LC_ALL=C sort | tr '\n' ' ')"
	echo "files of runs cut short: $(for ms_d in /etc/systemd/system /etc/systemd/user /etc/apt/apt.conf.d /etc/sysctl.d /etc/polkit-1/rules.d /opt/guard/bin /opt/guard /etc/guard-linux; do
		[ ! -d "$ms_d" ] || find "$ms_d" -maxdepth 1 -name '.guard-setup.??????~' 2> /dev/null
	done | LC_ALL=C sort | tr '\n' ' ')"
}

record() {
	cd "$SRC" || exit 1
	mkdir -p "$GOUT" || exit 1
	machine_state > "$GOUT/machine-before.txt" || exit 1
	echo "release-check: recorded the machine in $GOUT/machine-before.txt"
	cat "$GOUT/machine-before.txt"
}

# What every check removes when it ends, each looked for: the daemons, the
# units, the programs, the folders and files the checks and installers
# make, and the disposable accounts; then what the sync recorded, each line
# as it was. The account ghrunner is not the checks', and is left alone.
check_left() {
	{
		# Guard's cgroup hierarchy, which session-check.sh and the harness
		# leave for the next daemon to reuse, released as uninstall releases
		# it, so the release check ends with none; only
		# with no guardd-linux running, which the next case then fails.
		if ! pgrep -x guardd-linux > /dev/null; then
			run_logged "$art/release.log" root env SRC="$SRC" sh scripts/linux/daemon-check.sh release
			left_case "Guard's cgroup hierarchy released, as uninstall releases it" [ "$ran" -eq 0 ]
		else
			echo "FAIL: Guard's cgroup hierarchy released, as uninstall releases it: guardd-linux still runs"
		fi
		left_case "no cgroup hierarchy of Guard's in this process's cgroups" sh -c '! grep -q "^[0-9]*:name=guard-" /proc/self/cgroup 2> /dev/null'
		left_case "nothing at /run/guard-linux-lineage" absent /run/guard-linux-lineage
		left_case "no guardd-linux runs" sh -c '! pgrep -x guardd-linux > /dev/null'
		for lu in guardd-linux.service guardd-linux-ci.service actions.runner.guard-check.service actions.runner.guard-harness.service; do
			left_case "$lu is not active" not_active "$lu"
		done
		for lp in /etc/systemd/system/guardd-linux.service /etc/systemd/system/guardd-linux.service.d \
			/run/systemd/system/guardd-linux-ci.service /usr/local/sbin/guardd-linux /usr/local/sbin/guard-session \
			/opt/guard /etc/guard-linux /etc/apt/apt.conf.d/80guard-linux /etc/sysctl.d/zz-guard-linux.conf \
			/etc/sysctl.d/60-guard-linux.conf /opt/guard-test /opt/guard-check-programs /opt/ci-harness \
			/etc/sudoers.d/ci-harness /usr/lib/guard /usr/share/doc/guard /var/lib/guard; do
			left_case "nothing at $lp" absent "$lp"
		done
		# devinstall-check.sh's own: its account's home and mail file, its
		# programs folders, what it keeps, and its stand-ins.
		for lp in /home/gdev /var/mail/gdev /opt/guard-devcheck-programs /opt/guard-devcheck-programs-2 \
			/opt/guard-devcheck-bad /opt/guard-devcheck-saved /etc/guard-devcheck-target /tmp/guard-devcheck-m2-marker \
			/etc/sysctl.d/zzz-devcheck-stand-in.conf /etc/systemd/system/.guard-setup.dcheck~; do
			left_case "nothing at $lp" absent "$lp"
		done
		# The installer's polkit rule, and daemon-check.sh selfprotect's
		# own: its polkit rule and stand-in service, its mount point and its
		# copy of the unit.
		left_case "guard-standin.service is not active" not_active guard-standin.service
		for lp in /etc/polkit-1/rules.d/00-guard-linux.rules /etc/polkit-1/rules.d/50-guard-check.rules \
			/etc/systemd/system/guard-standin.service /mnt/guard-suid /tmp/guard-unit-before \
			/tmp/guard-unit-link /tmp/guard-unit-rename; do
			left_case "nothing at $lp" absent "$lp"
		done
		# daemon-check.sh closed's own closed file in /tmp, where a closed
		# file's cover is staged.
		left_case "nothing at /tmp/guard-closed-file" absent /tmp/guard-closed-file
		# The guard command's install, its notifier's unit and enablement and
		# the report socket's folder; and cli-check.sh's own: its accounts'
		# homes, its programs folder and its session buses.
		for lp in /usr/local/bin/guard /etc/systemd/user/guard-notify.service \
			/etc/systemd/user/graphical-session.target.wants/guard-notify.service /run/guard \
			/home/gcli1 /home/gcli2 /opt/guard-cli-check-programs /tmp/guard-cli-bus /tmp/guard-cli-nobus; do
			left_case "nothing at $lp" absent "$lp"
		done
		# Guard's SSH agent: its start file, the answer socket's folder, the
		# daemon's copy of the proxy, sshagent-install-check.sh's programs
		# folder and account, and every agent's unit and account.
		for lp in /etc/profile.d/guard-ssh-agent.sh /run/guard-linux-agent /usr/local/sbin/guard-ssh-agent /opt/guard-sshcheck-programs \
			/etc/claude-code/managed-settings.d/50-guard.json /etc/codex/requirements.toml \
			/run/guard-linux /run/guard-linux-account /run/guard-linux-polkit; do
			left_case "nothing at $lp" absent "$lp"
		done
		# Guard's filtering proxy for the session bus: its user units and the
		# link that enables its socket, the answer socket's folder, and
		# busproxy-check.sh's programs folder and empty runtime folder.
		for lp in /etc/systemd/user/guard-bus-proxy.socket /etc/systemd/user/guard-bus-proxy.service \
			/etc/systemd/user/sockets.target.wants/guard-bus-proxy.socket /run/guard-linux-bus \
			/opt/guard-busproxy-check-programs /tmp/guard-busproxy-empty-runtime; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "no proxy's socket in any runtime folder" sh -c '! ls /run/user/*/guard-bus > /dev/null 2>&1'
		# footholds-check.sh's own: its programs folder and its work folder,
		# which holds its login's key.
		for lp in /opt/guard-footholds-check-programs /tmp/guard-footholds-check-work; do
			left_case "nothing at $lp" absent "$lp"
		done
		# Its network namespace for probe P11, and remote-chain.sh's file in
		# sshd's settings and its accounts.
		left_case "no network namespace guardfootp11" sh -c '! ip netns list 2> /dev/null | grep -q "^guardfootp11"'
		left_case "nothing at /etc/ssh/sshd_config.d/zz-guard-chain-probe.conf" absent /etc/ssh/sshd_config.d/zz-guard-chain-probe.conf
		# remote-check.sh's own: its programs and work folders, its file in
		# sshd's settings, its sudo rule, its polkit rule and its stand-in
		# unit, which is not to run.
		for lp in /opt/guard-remote-check-programs /tmp/guard-remote-check-work /etc/ssh/sshd_config.d/zz-guard-remote-check.conf \
			/etc/sudoers.d/guard-remote-check /etc/polkit-1/rules.d/50-guard-remote-check.rules /etc/systemd/system/guard-remote-standin.service; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "guard-remote-standin.service is not active" not_active guard-remote-standin.service
		# exposed-check.sh's own: its programs and work folders, its stand-in
		# socket's folder and its network namespace.
		for lp in /opt/guard-exposed-check-programs /tmp/guard-exposed-check-work /run/guard-exposed-check; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "no network namespace guardexpns" sh -c '! ip netns list 2> /dev/null | grep -q "^guardexpns"'
		# content-check.sh's own: its programs and work folders, its stand-in
		# socket's folder and its copy of a packaged program no package owns.
		for lp in /opt/guard-content-check-programs /tmp/guard-content-check-work /run/guard-content-check /usr/local/bin/guard-content-check-viewer /usr/bin/flock.guard-content-check; do
			left_case "nothing at $lp" absent "$lp"
		done
		# network-check.sh's own: its programs, work and socket folders, its
		# network namespace and its end of the veth pair.
		for lp in /opt/guard-network-check /tmp/guard-network-check-work /run/guard-network-check; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "no network namespace guardnet" sh -c '! ip netns list 2> /dev/null | grep -q "^guardnet"'
		left_case "no link gnetv0" sh -c '! ip link show gnetv0 > /dev/null 2>&1'
		# tripwire-check.sh's own, and the tripwire's record of the sessions
		# it held, which uninstall removes.
		for lp in /opt/guard-tripwire-check-programs /tmp/guard-tripwire-check-work /tmp/guard-tripwire-check-share /var/lib/guard-linux/tripwire.jsonl; do
			left_case "nothing at $lp" absent "$lp"
		done
		# The git helper: its sysctl file and apport's drop-in, beside the
		# setting each puts back, which the machine's record compares; and its
		# group. R-013's: the record of held files, and daemon-check.sh
		# persist's download of Node.js.
		for lp in /etc/sysctl.d/zz-guard-linux-dumps.conf /etc/systemd/system/apport.service.d/zz-guard-linux.conf \
			/var/lib/guard-linux/held /var/tmp/guard-check-node; do
			left_case "nothing at $lp" absent "$lp"
		done
		# The pins of Guard's BPF programs, which would go on refusing with
		# no daemon, and outside-check.sh's own account, programs and
		# stand-ins.
		for lp in /sys/fs/bpf/guard-linux /opt/guard-outside-check /tmp/guard-outside-check /home/gout /home/gout-home; do
			left_case "nothing at $lp" absent "$lp"
		done
		# input-check.sh's own: its programs, work and share folders, its
		# stand-in X sockets, and the lookalike of a Wayland socket it binds
		# in /tmp; and volume-check.sh's: its programs and work folders, its
		# mount folder with nothing mounted under it, and no loop device
		# still holding one of its images.
		for lp in /opt/guard-input-check-programs /tmp/guard-input-check-work /tmp/guard-input-check-share /tmp/wayland-97 \
			/tmp/.X11-unix/X97 /tmp/.X11-unix/X97x /tmp/.X11-unix/X96 \
			/opt/guard-volume-check-programs /tmp/guard-volume-check-work /mnt/guard-volume-check; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "nothing mounted under /mnt/guard-volume-check" sh -c '! grep -q " /mnt/guard-volume-check" /proc/self/mountinfo'
		left_case "no loop device holds an image of volume-check.sh's" sh -c '! losetup -a 2> /dev/null | grep -q guard-volume-check'
		# signin-check.sh's own: its programs and work folder, the record of
		# signed-in hosts, and its proxy's transient unit.
		for lp in /opt/guard-signin-check /var/lib/guard-linux/signed-hosts; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "guard-signin-proxy.service is not active" not_active guard-signin-proxy.service
		# netdefault-check.sh's own: its programs folder, its network
		# namespace and its end of the veth pair, and the forwarder's
		# service, which an install makes and uninstall removes.
		left_case "nothing at /opt/guard-netdefault-check" absent /opt/guard-netdefault-check
		left_case "no network namespace gnetdef" sh -c '! ip netns list 2> /dev/null | grep -q "^gnetdef"'
		left_case "no link vgnd0" sh -c '! ip link show vgnd0 > /dev/null 2>&1'
		left_case "guard-dns.service is not active" not_active guard-dns.service
		# rootsock-check.sh's own: its programs, work and socket folders;
		# guardfiles-check.sh's: its decoys' folder and its work folder; and
		# phrase-check.sh's: its programs and work folders.
		for lp in /opt/guard-rootsock-check-programs /tmp/guard-rootsock-check-work /run/guard-rootsock-check \
			/opt/guard-guardfiles-check /tmp/guard-guardfiles-check /opt/guard-phrase-check-programs /tmp/guard-phrase-check-work; do
			left_case "nothing at $lp" absent "$lp"
		done
		# traces-check.sh's, disguise-check.sh's, credential-places-check.sh's,
		# folder-moves-check.sh's (but for the decoys' folder, which its own last case asks for), system-places-check.sh's, evasion-check.sh's, trace-programs-check.sh's,
		# programs-check.sh's, devices-check.sh's, behave-check.sh's, agents-found-check.sh's and kernel-parts-check.sh's own: their
		# programs, work, share and mount folders, and the system settings file,
		# loop device and device node that three of them make.
		for lp in /opt/guard-traces-check-programs /tmp/guard-traces-check-work \
			/opt/guard-disguise-check-programs /tmp/guard-disguise-check-work \
			/opt/guard-credential-places-check-programs /opt/guard-folder-moves-check-programs \
			/opt/guard-system-places-check /tmp/guard-system-places-check /etc/sysctl.d/99-guard-system-places-check.conf /etc/tmpfiles.d/guard-system-places-check.conf \
			/opt/guard-evasion-check /tmp/guard-evasion-check \
			/opt/guard-trace-programs-check /tmp/guard-trace-programs-check \
			/opt/guard-programs-check-programs /tmp/guard-programs-check-work /tmp/guard-programs-check-share \
			/opt/guard-devices-check-programs /tmp/guard-devices-check-work /var/tmp/guard-devices-check-share \
			/opt/guard-behave-check-programs /tmp/guard-behave-check-work /mnt/guard-behave-check \
			/opt/guard-agents-found-check-programs /opt/guard-kernel-parts-check /dev/guard-kernel-parts-check; do
			left_case "nothing at $lp" absent "$lp"
		done
		left_case "no loop device holds an image of devices-check.sh's" sh -c '! losetup -a 2> /dev/null | grep -q guard-devices-check'
		left_case "no file of node-flag's in any home" sh -c '! ls /root/.config/environment.d/90-guard-node-options.conf /home/*/.config/environment.d/90-guard-node-options.conf > /dev/null 2>&1'
		left_case "no group guard-git-helper" sh -c '! getent group guard-git-helper > /dev/null'
		left_case "no SSH agent unit of Guard's" sh -c '! ls /etc/systemd/system/guard-ssh-agent-*.service > /dev/null 2>&1'
		left_case "no SSH agent account of Guard's" sh -c '! getent passwd | cut -d: -f1 | grep -q "^guard-ssh-"'
		for la in gtest gdev gdeb ci-runner guard-runner gcli1 gcli2 gsetup gout gbus1 gfoot1 gfoot2 gchain gchainfc gchainsf grem1 gremsf gexp1 gcnt1 gnet1 gtrip1 gtrip2 ginput1 gvol1 gsign gnetdef guard-dns grs1 ggf1 gph1 gph2 gphsvc gtraces1 gdis1 gcred1 gmove1 gmove2 gsp1 gev1 gtr1 gprog1 gdev1 gbhv1 gfound1 gkp1; do
			left_case "no account $la" no_account "$la"
		done
		left_case "dpkg has no package guard installed, nor its record" no_package
		if [ -f "$GOUT/machine-before.txt" ]; then
			machine_state > "$art/machine-after.txt"
			while IFS= read -r lb_line; do
				lb_key=${lb_line%%: *}
				lb_now=$(grep -F -- "$lb_key: " "$art/machine-after.txt" | head -n 1)
				if [ "$lb_now" = "$lb_line" ]; then
					echo "pass: as at the start, $lb_key"
				else
					echo "FAIL: not as at the start, $lb_key: it was \"${lb_line#*: }\", it is \"${lb_now#*: }\""
				fi
			done < "$GOUT/machine-before.txt"
		else
			echo "FAIL: no record of the machine at the start, $GOUT/machine-before.txt"
		fi
	} > "$art/left.log" 2>&1
	cat "$art/left.log"
	counted "$art/left.log" '^pass:' '^FAIL'
	judge 0 "$n_pass" "$n_fail"
}

guest() {
	name=${1:-}
	known "$name" || {
		echo "result: FAIL $name: there is no such check"
		exit 1
	}
	cd "$SRC" || result FAIL "there is no tree at $SRC"
	export PATH="${HOME:-/home/admin}/.cargo/bin:/home/admin/.cargo/bin:$PATH" CARGO_BUILD_JOBS=2
	art=$GOUT/$name
	mkdir -p "$art" || result FAIL "cannot make $art"
	echo "== $name: tree $(cat .tree-commit 2> /dev/null), $(date -u +%Y-%m-%dT%H:%M:%SZ), as $(id -un)"
	# What of Guard's places is here before it, so that result can name what
	# the check leaves; left, the last, looks for them all itself.
	[ "$name" = left ] || found_before=$(footprint)
	# A check that runs the release programs runs only the ones this tree's
	# build made. The build makes them, clippy and the tests build their own,
	# the package's checks build the package's, and left runs none.
	case $name in
	build | clippy | tests | deb | deb-life | left) ;;
	*) programs_current ;;
	esac
	case $name in
	ci-*) check_ci "${name#ci-}" ;;
	*) "check_$(printf '%s' "$name" | tr - _)" ;;
	esac
	result FAIL "the check ended with no result"
}

case ${1:-} in
guest)
	shift
	guest "$@"
	;;
record) record ;;
*) host "$@" ;;
esac
