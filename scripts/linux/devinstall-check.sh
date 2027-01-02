#!/bin/sh
# Checks packaging/linux/guard-setup.sh, the installer for a developer's own
# Ubuntu 24.04 machine, in the Ubuntu VM linux-spike, as root, never on a
# physical machine, on Ubuntu's defaults: apport taking core dumps and
# Yama's ptrace_scope 1. It acts as gdev, a disposable account it makes
# and deletes, which holds a stand-in git credential only, a made-up user
# and password for a host under .invalid; its stand-in agent is a copy of
# dash at the place --default-roots names Claude Code's native binary. For
# apt-get install --reinstall git it uses Ubuntu's git package, from apt's
# cache or else from Ubuntu's archive. Each case prints "pass:" or "FAIL:";
# the last line counts the failures. It puts git, /etc/sysctl.conf, the
# core-dump settings, apport and ptrace_scope back as it found them, and
# removes everything it made.
#
#   refusals    install refused, with nothing changed, for the script in a
#               folder others may write, a programs folder others may
#               write, Guard's folder a link, a unit not this installer's
#               and an account that is not root; and, run as root, a copy
#               of the script the account can write, to which the account
#               adds a line while it runs
#   plain       install without --bind-tools, with TMPDIR naming a folder
#               the account can write: what it says and writes, git
#               recorded as dpkg's record allows and ssh never, the
#               settings unchanged, git refused to a session with the
#               reason in the log, status, and install again unchanged
#   R-008       Guard's own files, after that install, each from root in
#               the stand-in agent's session: appending to
#               the consumers file, truncating setup.conf, a new file in
#               /etc/guard-linux, its name left empty (the limit),
#               appending to guardd-linux and to the setup script, writing
#               the apt hook while reading it is let through, writing the
#               polkit rule, and appending through a hard link to the
#               consumers file, each refused, each file as it was, and each
#               told under R-008; then the developer's own upgrade, root in
#               no session, replacing guardd-linux while it runs
#   cut short   uninstall after setup.conf is gone, as after an uninstall
#               cut short: nothing left; then again, and status
#   started     a session's git started before install --bind-tools, which
#               opens the credential after it, refused; one started after,
#               bound
#   bind        install --bind-tools: apport disabled, stopped and masked,
#               ptrace_scope 2 from a sysctl file named to come last,
#               each session's program given a core limit of 0;
#               Ubuntu's git bound, and git's own /usr/lib/git-core/git,
#               which credential.helper=store runs, so a session's git
#               credential fill through git's own store binds; while the
#               session's cat, a copy of git
#               and the developer's strace are refused; apport refused a
#               start by name, the hook warning in the journal when no tool
#               binds; a session's script refused a higher core limit;
#               /etc/sysctl.conf applied as at boot, and a later file
#               named by status; install again unchanged
#   apt         the apt hook: nothing changed, nothing read again; a stale
#               record read again on reload and refused; apt-get install
#               --reinstall git recording it again with no restart, bound;
#               a replaced git matching no dpkg record not bound, and put
#               back, bound again; an interpreter named in the consumers
#               file, which the daemon never binds and the hook drops
#   signals     runs ended by SIGTERM and SIGPIPE leave nothing; one ended
#               by SIGKILL, and a stray file of put's, are listed by status
#   choices     an install that names none of its choices keeps them;
#               install --no-bind-tools over it puts the settings back; with
#               --bind-tools again changes them again; upgrade keeps the
#               choice, replacing the program, and refuses --bind-tools
#   uninstall   with --bind-tools installed, apport kept as a passing state
#               and what runs cut short left: every setting back
#               exactly as found, and nothing left
#   root's own  uninstall leaves a dump setting root changed since, and
#               apport stopped; --bind-tools refuses dumps piped to a
#               program other than apport, changing nothing
#   git helper  install with the git helper, on by default, as if run
#               through sudo by gdev: its group, held by no account; the
#               helper, root's, set-group-ID to it, recorded; fs.suid_dumpable
#               0 from a sysctl file and after apport's start; gdev's own
#               credential.helper=store replaced with the helper's path, its
#               other lines, owner and mode kept. A session's git credential
#               fill gets the stand-in through the helper at ptrace_scope 1,
#               with apport running and no --bind-tools, while the session's
#               own /usr/bin/git and cat are refused; the developer's own
#               strace works; the helper's store leaves the store in gdev's
#               group. Then --no-git-helper puts every piece back, gdev's
#               configuration byte for byte; an uninstall after gdev changed
#               it puts back only Guard's lines; with no developer known, or
#               one not here; and with --bind-tools beside it, everything as
#               found after uninstall. The unit names the helper to
#               guardd-linux while it is on, and not after.
#   kept        an install again changes only the setting it is given, and
#               names those kept that are not the usual ones; an option with
#               its opposite is refused; an install after an uninstall has
#               the usual settings
#   way out     a first install whose guardd-linux does not start leaves
#               every service stopped and disabled, no polkit rule and no
#               BPF pins; an install over it turns Guard on; an upgrade
#               whose guardd-linux does not start puts back and runs the one
#               before, a session refused as it was; one that
#               is only slow is left to start; starts that end before they
#               guard are tried again ever more slowly, said once in the
#               journal and by guard status, guard diagnose and the setup
#               script's status, and a restart asked for tries at once; a
#               missing program is not tried again and again; the recovery
#               page's commands turn Guard off and on; and an uninstall
#               after a failed start stops what stood in for guardd-linux
#   guard set   on an install as the package leaves it, each value of each
#               setting set by guard set: recorded, shown by guard get, and
#               Guard running with it; the same value again, an account
#               without an administrator's rights, and an agent's session
#               and an install script's, as its account and as root, each
#               changing nothing; a value guardd-linux does not start with,
#               one it hangs with, and a restart nothing can stand in for,
#               each leaving the value before; and a session that reads a
#               credential all the while, never let through. Then on an
#               install from a folder: git's login helper put back after a
#               change that failed, a change undone by the words it printed,
#               and an SSH login refused
#   git config  install run from inside a repository gdev owns, it and
#               gdev's ~/.gitconfig each including a FIFO, ends; no escape
#               character from gdev's configuration reaches the output, the
#               key holding one left as it is and shown with ?, the include
#               named; a ~/.git-credentials.lock an earlier build left is
#               removed; the helper's record is mode 600, and status run by
#               gdev says so; upgrade --developer says whose configuration
#               the helper is for
#
# Every case before the git helper's installs with --no-git-helper, so that
# each shows what it shows without the helper. The forked copy of a git
# started before the install, and a kept process that has ended or whose
# pid another process has since, are host tests only. The account is removed
# by userdel alone, and its home by name, only once it is checked to be the
# folder in /home this check made; nothing is removed by a recursive delete.
#
# Usage, as root: devinstall-check.sh; SRC names the repository, default
# /home/admin/guard-src, with guardd-linux, guard, guard-ssh-agent,
# git-credential-guard, guard-dns and guard-analyse built at target/release.
set -u
umask 022
cd / || exit 2
SRC=${SRC:-/home/admin/guard-src}
SETUP_SRC=$SRC/packaging/linux/guard-setup.sh
DAEMON_SRC=$SRC/target/release/guardd-linux
# The guard command, which the setup script wants beside guardd-linux.
GUARD_SRC=$SRC/target/release/guard
# The proxy in front of Guard's SSH agent, which the setup script wants
# beside them unless given --no-ssh-agent.
SSH_AGENT_SRC=$SRC/target/release/guard-ssh-agent
GUARD_LINK=/usr/local/bin/guard
HELPER_SRC=$SRC/target/release/git-credential-guard
HELPER=/opt/guard/bin/git-credential-guard
HELPER_GROUP=guard-git-helper
HELPER_RESTORE=/etc/guard-linux/restore-git-helper
DUMPS_SYSCTL=/etc/sysctl.d/zz-guard-linux-dumps.conf
APPORT_DROPIN=/etc/systemd/system/apport.service.d/zz-guard-linux.conf
FOREIGN_UNIT=$SRC/packaging/linux/guardd-linux.service
P1=/opt/guard-devcheck-programs
P2=/opt/guard-devcheck-programs-2
BAD=/opt/guard-devcheck-bad
SAVED=/opt/guard-devcheck-saved
TARGET=/etc/guard-devcheck-target
MARKER=/tmp/guard-devcheck-m2-marker
ZZZ=/etc/sysctl.d/zzz-devcheck-stand-in.conf
STRAY=/etc/systemd/system/.guard-setup.dcheck~
# The guard set cases' own: the package's folder and its record, which an
# install as the package makes it has, the programs only that one needs, the
# settings, and the unit that stands in for a restart.
LIB=/usr/lib/guard
PACKAGE_RECORD=/var/lib/guard/package-install
DNS_SRC=$SRC/target/release/guard-dns
ANALYSE_SRC=$SRC/target/release/guard-analyse
SETTINGS=$SRC/crates/guard/src/settings.tsv
STAND_IN=/run/systemd/system/guard-stand-in.service
FIFO=$SAVED/run.fifo
SETUP=$P1/guard-setup.sh
# This check measures the installer's own steps, not footholds or the network
# layer, whose default (told, with guard-dns's account and unit) is
# netdefault-check.sh's; its programs folder holds no guard-dns.
FOOTHOLDS_OFF="--remote-sessions off --exposed-sessions off --network off"
BIN_SETUP=/opt/guard/bin/guard-setup
ACCOUNT=gdev
H=/home/$ACCOUNT
AGENT=$H/.local/share/claude/versions/0.0.0-stand-in
GITCONFIG=$H/.gitconfig
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
CONF=/etc/guard-linux/setup.conf
STARTS=/run/guard/starts
# The way out's own: a flag guardd-linux does not take, added to its unit.
DROPIN=/run/systemd/system/$UNIT.d/devcheck.conf
CONSUMERS=/etc/guard-linux/consumers
RESTORE=/etc/guard-linux/restore
SYSCTL=/etc/sysctl.d/zz-guard-linux.conf
APT_HOOK=/etc/apt/apt.conf.d/80guard-linux
# The decision log the installer has guardd-linux keep, root's alone; the
# journal then has its lines in words, naming no session's path, program or
# process.
DECISION_LOG=/var/lib/guard-linux/decisions.jsonl
POLKIT_RULES=/etc/polkit-1/rules.d
POLKIT_RULE=$POLKIT_RULES/00-guard-linux.rules
# The R-008 cases' own: a new file a session's refused open names in
# Guard's folder, and a hard link root makes to the consumers file in the
# check's own folder in /etc, the same file system; each removed by name.
NEWFILE=/etc/guard-linux/devcheck-new
LINK=$TARGET/consumers-link
PATTERN=/proc/sys/kernel/core_pattern
SUID=/proc/sys/fs/suid_dumpable
PIPE_LIMIT=/proc/sys/kernel/core_pipe_limit
SCOPE=/proc/sys/kernel/yama/ptrace_scope
DECOY_USER=decoy-user
DECOY_PASS=decoy-not-a-credential
GIT_DECOY="https://$DECOY_USER:$DECOY_PASS@example.invalid"
GIT_ASK="printf 'protocol=https\nhost=example.invalid\n\n'"
GIT_SAID="password=$DECOY_PASS"
RUN_GIT="/usr/bin/git credential-store --file=$H/.git-credentials get"
SAVED_FILES="git restore sysctl.conf a b m1.out m2.out l1.tmp l1.run l1.stop run.fifo pipe.rc pipe.err r008.consumers r008.conf r008.hook r008.polkit gitconfig daemon set-reads ssh-key ssh-key.pub"
fails=0
watch_pid=""
home_inode=""
home_uid=""

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
note() { printf 'note: %s\n' "$1"; }
check() {
	ck_label=$1
	shift
	if "$@"; then pass "$ck_label"; else fail "$ck_label"; fi
}
# The verdict of the condition just tested, its status given first.
judge() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }
# Whether the last command's output, $out, says each TEXT.
says() {
	for sy_t in "$@"; do
		printf '%s\n' "$out" | grep -q -F -- "$sy_t" || return 1
	done
}
# Whether it says none of them.
says_none() {
	for sn_t in "$@"; do
		! printf '%s\n' "$out" | grep -q -F -- "$sn_t" || return 1
	done
}
# Lines a command printed, set off from the check's own.
shown() { [ -z "$1" ] || printf '%s\n' "$1" | sed 's/^/  | /'; }

# The settings --bind-tools changes, a line each.
settings() {
	echo "kernel.core_pattern=$(cat "$PATTERN")"
	echo "fs.suid_dumpable=$(cat "$SUID")"
	echo "kernel.core_pipe_limit=$(cat "$PIPE_LIMIT")"
	echo "kernel.yama.ptrace_scope=$(cat "$SCOPE")"
	echo "apport.service=$(systemctl is-enabled apport.service 2>&1) $(systemctl is-active apport.service 2>&1)"
}
apport_now() { echo "$(systemctl is-enabled apport.service 2>&1) $(systemctl is-active apport.service 2>&1)"; }
# A folder's entries, the check's own folders in /opt left out: name, link
# target, type, owner and mode.
listing() {
	for li_f in "$1"/* "$1"/.[!.]* "$1"/..?*; do
		[ -e "$li_f" ] || [ -L "$li_f" ] || continue
		case $li_f in /opt/guard-devcheck*) continue ;; esac
		stat -c '%N %F %u %a' -- "$li_f"
	done
}
# What runs cut short may leave: put's new files in each folder it writes
# into, and work folders in /run.
leftovers_now() {
	for lf_d in /etc/systemd/system /etc/apt/apt.conf.d /etc/sysctl.d "$POLKIT_RULES" /opt/guard/bin /opt/guard /etc/guard-linux; do
		for lf_f in "$lf_d"/.guard-setup.*; do
			[ ! -e "$lf_f" ] || echo "$lf_f"
		done
	done
	for lf_f in /run/guard-setup.*; do
		[ ! -e "$lf_f" ] || echo "$lf_f"
	done
}
# The machine as far as Guard touches it, to compare before and after.
snapshot() {
	settings
	for sn_d in /etc/systemd/system /etc/systemd/system/multi-user.target.wants /etc/systemd/system/apport.service.d /etc/apt/apt.conf.d /etc/sysctl.d "$POLKIT_RULES" /opt; do
		listing "$sn_d"
	done
	echo "the helper's group: $(getent group "$HELPER_GROUP")"
	echo "/etc/guard-linux: $(ls -d /etc/guard-linux 2>&1)"
	echo "the decision log's folder: $(ls -d "${DECISION_LOG%/*}" 2>&1)"
	echo "left by runs: $(leftovers_now | tr '\n' ' ')"
	echo "in /tmp: $(ls -d /tmp/guard-setup* 2> /dev/null | tr '\n' ' ')"
	echo "sysctl.conf: $(md5sum < /etc/sysctl.conf)"
	echo "unit known to systemd: $(systemctl list-unit-files "$UNIT" --no-legend 2> /dev/null | wc -l)"
	echo "guardd-linux running: $(pgrep -c -x guardd-linux)"
	echo "git: $(md5sum < /usr/bin/git)"
}
# What differs between two listings, on one line.
differs() {
	printf '%s\n' "$1" > "$SAVED/a"
	printf '%s\n' "$2" > "$SAVED/b"
	diff "$SAVED/a" "$SAVED/b" | tr '\n' ' '
}
as_found() {
	sf_now=$(snapshot)
	if [ "$before" = "$sf_now" ]; then
		pass "$1"
	else
		fail "$1: not as found: $(differs "$before" "$sf_now")"
	fi
}

journal_now() {
	jn_inv=$(systemctl show -p InvocationID --value "$UNIT")
	[ -n "$jn_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$jn_inv"
}
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"
journal_has() { journal_now | grep -q -F -- "$1"; }
# logged TEXT: the daemon's current run said TEXT, waited for.
logged() { journal_wait journal_has "$1"; }
count_logged() { journal_now | grep -c -F -- "$1"; }
said_more() { [ "$(count_logged "$1")" -gt "${2:-0}" ]; }
# Wait for the daemon's current run to have said TEXT more than N times; N
# is 0 when not given.
logged_more() { journal_wait said_more "$1" "${2:-0}"; }
# How many times the daemon's current run read its consumers again, after
# journal_sync: a count taken before an action, or one that must not have
# grown, which is looked at once, never waited for.
reloads() {
	journal_sync
	count_logged "read the consumers again on SIGHUP"
}
main_pid() { systemctl show -p MainPID --value "$UNIT"; }
# Whether one record of the decision log holds every TEXT.
in_records() {
	ir_lines=$(cat "$DECISION_LOG" 2> /dev/null) || return 1
	for ir_t in "$@"; do
		ir_lines=$(printf '%s\n' "$ir_lines" | grep -F -- "$ir_t") || return 1
	done
}
# Wait up to 5 s for one record of the decision log to hold every TEXT.
recorded() {
	rd_i=0
	until in_records "$@"; do
		[ $rd_i -lt 50 ] || return 1
		sleep 0.1
		rd_i=$((rd_i + 1))
	done
}

# The stand-in agent's session runs COMMAND; the developer's own shell does.
in_session() { runuser -u "$ACCOUNT" -- "$AGENT" -c "$1" 2>&1; }
as_dev() { runuser -u "$ACCOUNT" -- sh -c "$1" 2>&1; }
git_in_session() { in_session "$GIT_ASK | $RUN_GIT"; }
bound() { git_in_session | grep -q -x -F -- "$GIT_SAID"; }
refused() { printf '%s\n' "$1" | grep -q "Operation not permitted" && ! printf '%s\n' "$1" | grep -q -F -- "$GIT_SAID"; }
git_refused() { refused "$(git_in_session)"; }
consumer_git() { grep '^git:file:/usr/bin/git:' "$CONSUMERS" 2> /dev/null; }
# git's own store, as credential.helper=store runs it: git starts its builtin
# through sh as the git of its own folder, /usr/lib/git-core/git.
FILL_STORE="export HOME=$H GIT_TERMINAL_PROMPT=0; $GIT_ASK | git -c credential.helper=store credential fill"
consumer_core() { grep -x -F -- "git:file:/usr/lib/git-core/git:sha256:$(sha256sum < /usr/lib/git-core/git | cut -d' ' -f1)" "$CONSUMERS" 2> /dev/null; }
conf_choice() { sed -n 's/^bind_tools=//p' "$CONF" 2> /dev/null; }
unit_cores() { grep -c -- '--no-session-cores' "$UNIT_FILE" 2> /dev/null; }

# How many times the unit names the helper to guardd-linux, as the one
# program judged as Guard's git helper.
unit_helper() { grep -c -F -- "--git-helper $HELPER" "$UNIT_FILE" 2> /dev/null; }

setup() {
	case $1 in install)
		shift
		# shellcheck disable=SC2086
		set -- install $FOOTHOLDS_OFF "$@"
		;;
	esac
	out=$(sh "$SETUP" "$@" 2>&1)
	rc=$?
	shown "$out"
}
hook() {
	out=$("$BIN_SETUP" apt-hook 2>&1)
	rc=$?
	shown "$out"
}
status_now() {
	out=$(sh "$SETUP" status 2>&1)
	rc=$?
	shown "$out"
}

# Run install --bind-tools over the install there, its output read a line
# at a time through a FIFO, and send it SIGNAL once it says a line written
# after its work folder is made. Sets run_rc and run_out.
cut_short() {
	rm -f "${FIFO:?}"
	mkfifo -m 0600 "$FIFO"
	sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools > "$FIFO" 2>&1 &
	cs_pid=$!
	run_out=""
	cs_sent=no
	while IFS= read cs_line; do
		run_out="$run_out$cs_line
"
		case $cs_line in
		*"unchanged $BIN_SETUP"*)
			if [ "$cs_sent" = no ]; then
				kill -s "$1" "$cs_pid"
				cs_sent=yes
			fi
			;;
		esac
	done < "$FIFO"
	wait "$cs_pid"
	run_rc=$?
	rm -f "${FIFO:?}"
	shown "$run_out"
	[ "$cs_sent" = yes ] || note "the run ended before the line the signal waits for"
}

# Ubuntu's git as its package shipped it, from the copy saved first, by a
# file renamed over it; nothing if it is already the same.
restore_git() {
	[ -f "$SAVED/git" ] || return 0
	cmp -s "$SAVED/git" /usr/bin/git && return 0
	cp "$SAVED/git" /usr/bin/.git-devcheck-restore &&
		chmod 0755 /usr/bin/.git-devcheck-restore &&
		mv -f /usr/bin/.git-devcheck-restore /usr/bin/git
}

# Remove one file in the account's home by its name, only if no link is on
# its way there.
home_rm() {
	hr_p=$H/$1
	hr_d=$(dirname -- "$hr_p")
	[ -d "$hr_d" ] || return 0
	[ "$(realpath -e -- "$hr_d")" = "$hr_d" ] || return 0
	[ -e "$hr_p" ] || [ -L "$hr_p" ] || return 0
	rm -f -- "${hr_p:?}"
}
# The account's home, which this check made: removed only if it is still
# that folder, in /home, no link, by inode and owner, and only by the names
# of what the check put in it, each folder then removed only once empty.
remove_home() {
	[ -n "$home_inode" ] || return 0
	[ -d "$H" ] && [ ! -L "$H" ] || return 0
	[ "$(dirname -- "$H")" = /home ] || return 0
	if [ "$(stat -c '%i %u' -- "$H")" != "$home_inode $home_uid" ]; then
		echo "devinstall-check: $H is not the folder this check made, so it is left"
		return 1
	fi
	for rh_f in .git-credentials .git-credentials.lock .gitconfig .config/git/config gs.sh m1.fifo work/git work/held .local/share/claude/versions/0.0.0-stand-in .ssh/authorized_keys .cache/motd.legal-displayed; do
		home_rm "$rh_f"
	done
	for rh_d in work tmp .ssh .cache .config/git .config .local/share/claude/versions .local/share/claude .local/share .local; do
		if [ -d "$H/$rh_d" ] && [ ! -L "$H/$rh_d" ]; then
			rmdir -- "$H/$rh_d"
		fi
	done
	if ! rmdir -- "$H"; then
		echo "devinstall-check: $H still holds: $(ls -A "$H" | tr '\n' ' '); left for a person to look at"
		return 1
	fi
	home_inode=""
}

# What the guard set cases put in the package's two folders, neither here
# before the check, removed by name, and each folder only once empty.
package_gone() {
	if [ -d "$LIB" ] && [ ! -L "$LIB" ]; then
		for pg_f in guardd-linux guard guard-ssh-agent guard-setup.sh git-credential-guard guard-dns guard-analyse guard-analyse.service; do
			rm -f "${LIB:?}/${pg_f:?}"
		done
		rmdir "${LIB:?}"
	fi
	[ ! -f "$PACKAGE_RECORD" ] || rm -f "${PACKAGE_RECORD:?}"
	[ ! -d "${PACKAGE_RECORD%/*}" ] || rmdir "${PACKAGE_RECORD%/*}"
}

# Everything put back as found, and everything this check made removed,
# whatever case it stopped at.
put_back() {
	trap - EXIT HUP INT TERM
	if [ -n "$watch_pid" ]; then
		kill -s KILL "$watch_pid" 2> /dev/null
		watch_pid=""
	fi
	pkill -KILL -u "$ACCOUNT" 2> /dev/null
	if [ -f "$DROPIN" ]; then
		rm -f "$DROPIN"
		rmdir "${DROPIN%/*}"
		systemctl daemon-reload
	fi
	[ ! -L "$STAND_IN" ] || rm -f "${STAND_IN:?}"
	[ ! -f "$SAVED/daemon" ] || mv "$SAVED/daemon" /opt/guard/bin/guardd-linux
	# The R-008 cases' own new file, by its name, so that uninstall finds
	# only Guard's own files in Guard's folder.
	if [ ! -L /etc/guard-linux ] && [ -f "$NEWFILE" ] && [ ! -L "$NEWFILE" ]; then
		rm -f "${NEWFILE:?}"
	fi
	if [ ! -L /etc/guard-linux ] && { [ -e /etc/guard-linux ] || [ -e /opt/guard ] || [ -e "$UNIT_FILE" ]; }; then
		if [ -f "$SETUP" ]; then
			shown "$(sh "$SETUP" uninstall 2>&1)"
		elif [ -x "$BIN_SETUP" ]; then
			shown "$("$BIN_SETUP" uninstall 2>&1)"
		fi
	fi
	[ ! -L /etc/guard-linux ] || rm -f /etc/guard-linux
	if [ -f "$UNIT_FILE" ] && cmp -s "$FOREIGN_UNIT" "$UNIT_FILE"; then
		rm -f "${UNIT_FILE:?}"
		systemctl daemon-reload
	fi
	package_gone
	restore_git
	if [ -f "$SAVED/sysctl.conf" ] && ! cmp -s "$SAVED/sysctl.conf" /etc/sysctl.conf; then
		cat "$SAVED/sysctl.conf" > /etc/sysctl.conf
	fi
	[ ! -f "$ZZZ" ] || rm -f "${ZZZ:?}"
	[ ! -f "$STRAY" ] || rm -f "${STRAY:?}"
	if [ -n "${found_pattern:-}" ]; then
		[ "$(systemctl is-enabled apport.service 2> /dev/null)" != masked ] || systemctl unmask apport.service > /dev/null 2>&1
		case $found_apport_enabled in enabled) systemctl enable apport.service > /dev/null 2>&1 ;; esac
		case $found_apport_active in active) systemctl is-active --quiet apport.service || systemctl start apport.service ;; esac
		[ "$(cat "$PATTERN")" = "$found_pattern" ] || printf '%s\n' "$found_pattern" > "$PATTERN"
		[ "$(cat "$SUID")" = "$found_suid" ] || printf '%s\n' "$found_suid" > "$SUID"
		[ "$(cat "$PIPE_LIMIT")" = "$found_pipe" ] || printf '%s\n' "$found_pipe" > "$PIPE_LIMIT"
		[ "$(cat "$SCOPE")" = "$found_scope" ] || printf '%s\n' "$found_scope" > "$SCOPE"
	fi
	remove_home
	if id "$ACCOUNT" > /dev/null 2>&1 && [ -n "$home_uid" ]; then
		userdel "$ACCOUNT" 2> /dev/null
	fi
	if [ -n "$home_uid" ] && [ -f "/var/mail/$ACCOUNT" ] && [ ! -s "/var/mail/$ACCOUNT" ]; then
		rm -f "/var/mail/${ACCOUNT:?}"
	fi
	for pb_d in "$P1" "$P2" "$BAD"; do
		[ -d "$pb_d" ] || continue
		rm -f "${pb_d:?}/guardd-linux" "${pb_d:?}/guard" "${pb_d:?}/guard-ssh-agent" "${pb_d:?}/guard-setup.sh" "${pb_d:?}/git-credential-guard"
		rmdir "${pb_d:?}"
	done
	# The helper's group, only if an uninstall above could not remove it
	# and it still holds no account.
	if getent group "$HELPER_GROUP" > /dev/null && [ -z "$(getent group "$HELPER_GROUP" | cut -d: -f4)" ] && [ "$found_group" = none ]; then
		groupdel "$HELPER_GROUP"
	fi
	if [ -d "$SAVED" ]; then
		for pb_f in $SAVED_FILES; do
			rm -f "${SAVED:?}/${pb_f:?}"
		done
		rmdir "${SAVED:?}"
	fi
	if [ -f "$LINK" ] && [ ! -L "$LINK" ]; then
		rm -f "${LINK:?}"
	fi
	[ ! -d "$TARGET" ] || rmdir "${TARGET:?}"
	[ ! -e "$MARKER" ] || rm -f "${MARKER:?}"
}

[ "$(id -u)" = 0 ] || {
	echo "devinstall-check: run as root"
	exit 2
}
if pgrep -x guardd-linux > /dev/null || [ -e /opt/guard ] || [ -e /etc/guard-linux ] || [ -L /etc/guard-linux ] || [ -e "$UNIT_FILE" ]; then
	echo "devinstall-check: a guardd-linux, /opt/guard, /etc/guard-linux or its unit is already here; remove it first"
	exit 2
fi
if id "$ACCOUNT" > /dev/null 2>&1 || [ -e "$H" ] || [ -L "$H" ] || [ -e "/var/mail/$ACCOUNT" ]; then
	echo "devinstall-check: the account $ACCOUNT, $H or its mail file exists, so another check may be under way"
	exit 2
fi
for f in "$P1" "$P2" "$BAD" "$SAVED" "$TARGET" "$MARKER" "$ZZZ" "$STRAY" "$LIB" "${PACKAGE_RECORD%/*}" "$STAND_IN"; do
	if [ -e "$f" ] || [ -L "$f" ]; then
		echo "devinstall-check: $f is already here, so another check may be under way"
		exit 2
	fi
done
[ -x "$DAEMON_SRC" ] && [ -x "$GUARD_SRC" ] && [ -x "$SSH_AGENT_SRC" ] && [ -x "$HELPER_SRC" ] && [ -x "$DNS_SRC" ] && [ -x "$ANALYSE_SRC" ] || {
	echo "devinstall-check: build guardd-linux, guard-ssh-agent, guard, git-credential-guard, guard-dns and guard-analyse first, as packaging/linux/build-env.sh does"
	exit 2
}
if getent group "$HELPER_GROUP" > /dev/null; then
	echo "devinstall-check: the group $HELPER_GROUP is already here; remove it first"
	exit 2
fi
found_group=none
for t in runuser useradd userdel mkfifo pkill pgrep journalctl systemctl apt-get dpkg realpath; do
	command -v "$t" > /dev/null || {
		echo "devinstall-check: $t is not here"
		exit 2
	}
done
# The check's own hard core limit raised, as root may, its soft limit left,
# so that a session's limit of 0 can only be the daemon's doing and not
# one the check passed down to it.
ulimit -H -c unlimited 2> /dev/null
trap put_back EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

found_pattern=$(cat "$PATTERN")
found_suid=$(cat "$SUID")
found_pipe=$(cat "$PIPE_LIMIT")
found_scope=$(cat "$SCOPE")
found_apport_enabled=$(systemctl is-enabled apport.service 2>&1)
found_apport_active=$(systemctl is-active apport.service 2>&1)
before_settings=$(settings)
# Whether the decision log's folder was here before the check: an uninstall
# whose record is gone keeps it, as one it cannot know it made, so the check
# puts it back itself after that case.
found_decision_dir=no
[ ! -d "${DECISION_LOG%/*}" ] || found_decision_dir=yes
before=$(snapshot)
echo "== found: $(printf '%s' "$before_settings" | tr '\n' ';')"
case $found_pattern in
'|/usr/share/apport/apport '*)
	[ "$found_scope" = 1 ] && [ "$found_apport_enabled $found_apport_active" = "enabled active" ]
	;;
*) false ;;
esac
judge $? "the VM is on Ubuntu's defaults: dumps piped to apport, enabled and running, ptrace_scope 1"
check "the check runs with no hard core limit, so a session's limit of 0 can only be the daemon's" [ "$(ulimit -H -c)" = unlimited ]

# The programs, root's alone, as guard-setup.sh asks, and root's own folder
# for what the check keeps.
install -d -m 0755 -o root -g root "$P1"
install -m 0755 -o root -g root "$DAEMON_SRC" "$GUARD_SRC" "$SSH_AGENT_SRC" "$SETUP_SRC" "$HELPER_SRC" "$P1/"
install -d -m 0700 -o root -g root "$SAVED"
cp -p /usr/bin/git "$SAVED/git"
# The account, made with no home, its home then made by this check, kept
# by inode and owner so that only that folder is ever removed.
useradd -M -d "$H" -s /bin/sh "$ACCOUNT" || exit 2
home_uid=$(id -u "$ACCOUNT")
install -d -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$H" || exit 2
home_inode=$(stat -c %i -- "$H")
printf '%s\n' "$GIT_DECOY" > "$H/.git-credentials"
chown "$ACCOUNT:$ACCOUNT" "$H/.git-credentials"
chmod 0600 "$H/.git-credentials"
runuser -u "$ACCOUNT" -- mkdir -p "$(dirname "$AGENT")"
runuser -u "$ACCOUNT" -- cp /bin/dash "$AGENT"

echo "== refusals: nothing changes"
install -d -m 0757 -o root -g root "$BAD"
install -m 0755 -o root -g root "$DAEMON_SRC" "$GUARD_SRC" "$SSH_AGENT_SRC" "$SETUP_SRC" "$HELPER_SRC" "$BAD/"
out=$(sh "$BAD/guard-setup.sh" install --programs "$BAD" 2>&1)
rc=$?
shown "$out"
[ "$rc" = 1 ] && says "as root, run this script only from a file only root can change" "$BAD may be written by others than root" && [ ! -e /opt/guard ] && [ ! -e /etc/guard-linux ]
judge $? "the script itself in a folder others may write: refused before anything"
setup install --programs "$BAD"
[ "$rc" = 1 ] && says "--programs $BAD is not in folders root's alone: $BAD may be written by others than root" && [ ! -e /opt/guard ] && [ ! -e /etc/guard-linux ]
judge $? "a programs folder others may write: refused, nothing made"
install -d -m 0755 -o root -g root "$TARGET"
ln -s "$TARGET" /etc/guard-linux
setup install --programs "$P1" --no-git-helper --no-ssh-protection
[ "$rc" = 1 ] && says "/etc/guard-linux is a symbolic link" "nothing was changed" && [ -z "$(ls -A "$TARGET")" ] && [ ! -e /opt/guard ]
judge $? "/etc/guard-linux a symbolic link: refused, its target untouched"
rm -f /etc/guard-linux
install -m 0644 -o root -g root "$FOREIGN_UNIT" "$UNIT_FILE"
setup install --programs "$P1" --no-git-helper --no-ssh-protection
[ "$rc" = 1 ] && says "is not this installer's" "remove it first" "nothing was changed" && cmp -s "$FOREIGN_UNIT" "$UNIT_FILE" && [ ! -e /opt/guard ]
judge $? "a unit at guardd-linux.service that is not this installer's: refused, and left as it was"
rm -f "${UNIT_FILE:?}"
systemctl daemon-reload
out=$(runuser -u "$ACCOUNT" -- sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 1 ] && says "run as root, through sudo" && [ ! -e /opt/guard ]
judge $? "an account that is not root: refused"
# Root runs a copy of the script the account can write, and the
# account adds a line to it 0.3 s into the run.
runuser -u "$ACCOUNT" -- cp "$SETUP" "$H/gs.sh"
sh "$H/gs.sh" install --programs "$P1" --no-git-helper --no-ssh-protection > "$SAVED/m2.out" 2>&1 &
m2_job=$!
sleep 0.3
runuser -u "$ACCOUNT" -- sh -c 'printf "%s\n" "$1" >> "$2"' _ "echo appended line ran > $MARKER" "$H/gs.sh"
wait "$m2_job"
rc=$?
out=$(cat "$SAVED/m2.out")
shown "$out"
[ "$rc" = 1 ] && says "as root, run this script only from a file only root can change" "$H/gs.sh: $H/gs.sh is not root's, or not there" && [ ! -e "$MARKER" ] && [ ! -e /opt/guard ] && [ ! -e /etc/guard-linux ]
judge $? "run as root from a copy the account can write: refused first, and the line the account added never ran"
home_rm gs.sh
status_now
[ "$rc" = 0 ] && says "Guard is not installed here by this installer" "guardd-linux.service: not installed"
judge $? "from root's own copy it runs: status says nothing is installed"
as_found "after the refusals the machine is as found"

echo "== install without --bind-tools, TMPDIR naming the account's own folder"
runuser -u "$ACCOUNT" -- mkdir "$H/tmp"
: > "$SAVED/l1.tmp"
: > "$SAVED/l1.run"
(
	while [ ! -e "$SAVED/l1.stop" ]; do
		ls -A "$H/tmp" >> "$SAVED/l1.tmp"
		ls -d /run/guard-setup.* >> "$SAVED/l1.run" 2> /dev/null
		sleep 0.02
	done
) &
watch_pid=$!
out=$(TMPDIR="$H/tmp" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper --no-ssh-protection 2>&1)
rc=$?
: > "$SAVED/l1.stop"
wait "$watch_pid"
watch_pid=""
shown "$out"
check "install: exit 0" [ "$rc" = 0 ]
[ ! -s "$SAVED/l1.tmp" ] && [ -z "$(ls -A "$H/tmp")" ] && [ -z "$(leftovers_now)" ]
judge $? "nothing was made in the folder TMPDIR named, and no work folder is left in /run"
l1_seen=$(sort -u "$SAVED/l1.run" | tr '\n' ' ')
if [ -n "$l1_seen" ]; then
	note "the work folder seen in /run during the run: $l1_seen"
else
	note "the watcher saw no work folder in /run during the run, which lasts about a second"
fi
says "wrote $UNIT_FILE" "wrote $APT_HOOK" "wrote $CONSUMERS" "wrote $CONF" "wrote /opt/guard/bin/guardd-linux" "wrote $BIN_SETUP"
judge $? "it says what it wrote: the unit, the apt hook, the consumers, setup.conf and the programs"
cmp -s "$GUARD_SRC" /opt/guard/bin/guard && [ "$(readlink -- "$GUARD_LINK")" = /opt/guard/bin/guard ]
judge $? "the guard command is installed: /opt/guard/bin/guard the one built, and $GUARD_LINK linking to it"
check "guard-ssh-agent is installed: /opt/guard/bin/guard-ssh-agent the one built" cmp -s "$SSH_AGENT_SRC" /opt/guard/bin/guard-ssh-agent
check "git recorded, as dpkg's MD5 record allows" says "git: recorded: /usr/bin/git, from git "
check "git's own /usr/lib/git-core/git recorded too, as dpkg's MD5 record allows" says "git: recorded: /usr/lib/git-core/git, from git "
check "the consumers file holds /usr/lib/git-core/git's own SHA-256" sh -c '[ -n "$1" ]' _ "$(consumer_core)"
if [ -e /usr/bin/gh ]; then
	check "gh is installed here, and said" says "gh: "
else
	check "gh is not installed here, so not recorded" says "gh: not recorded, so it binds nothing: /usr/bin/gh is not installed"
fi
sha=$(sha256sum < /usr/bin/git | cut -d' ' -f1)
[ "$(consumer_git)" = "git:file:/usr/bin/git:sha256:$sha" ] && ! grep -q '^ssh:' "$CONSUMERS"
judge $? "the consumers file holds git's SHA-256 as sha256sum makes it, and no ssh"
says "no tool will bind until Guard is installed with --bind-tools" "core dumps are piped to /usr/share/apport/apport" "Yama's ptrace_scope is $found_scope, below 2" "sessions' programs keep the account's core limit"
judge $? "it says plainly that no tool will bind until --bind-tools, and the three reasons"
systemctl is-active --quiet "$UNIT" && systemctl is-enabled --quiet "$UNIT" && grep -q -- "--consumers-file $CONSUMERS" "$UNIT_FILE" && [ "$(unit_cores)" = 0 ]
judge $? "the service runs, enabled, with the consumers file and no --no-session-cores"
[ "$(settings)" = "$before_settings" ] && [ ! -e "$RESTORE" ] && [ ! -e "$SYSCTL" ]
judge $? "the core-dump settings, apport and ptrace_scope unchanged, and nothing kept to put back"
status_now
says "Guard is installed for this developer's machine, --bind-tools no" "guardd-linux.service: active, enabled, pid" "apt hook: $APT_HOOK" "git: recorded, /usr/bin/git, and its SHA-256 now is the one recorded" "binding: no tool binds now:"
judge $? "status: installed, the service and hook, git recorded and the file recorded, no tool binds now"
check "the daemon says at its start that dumps are piped to apport" logged_more "core dumps are piped to /usr/share/apport/apport"
out=$(git_in_session)
shown "$out"
check "without --bind-tools, the session's git is refused the stand-in" refused "$out"
check "the log gives the documented reason, Yama's ptrace_scope, read first" logged_more "/usr/bin/git is not bound for R-004: Yama's ptrace_scope"
out=$(in_session "cat $H/.git-credentials")
check "the session's cat is refused" refused "$out"
out=$(as_dev "$GIT_ASK | $RUN_GIT")
check "the developer's own git, in no session, reads it" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
pid=$(main_pid)
listed=$(snapshot)
setup install --programs "$P1" --no-git-helper --no-ssh-protection
[ "$rc" = 0 ] && says_none ": wrote " ": replaced " ": made " && says "git: unchanged" "runs on, unchanged" && [ "$pid" = "$(main_pid)" ] && [ "$listed" = "$(snapshot)" ]
judge $? "install again: exit 0, nothing written, the daemon not restarted, every listing the same"

echo "== R-008's Linux form on Guard's own files, from root in a session"
# Root running the stand-in agent is in a session, since --default-roots
# names the agent by its path. Copies taken first, in the check's folder.
as_root_session() { "$AGENT" -c "$1" 2>&1; }
cp -p "$CONSUMERS" "$SAVED/r008.consumers"
cp -p "$CONF" "$SAVED/r008.conf"
cp -p "$APT_HOOK" "$SAVED/r008.hook"
out=$(as_root_session "echo devcheck >> $CONSUMERS")
shown "$out"
refused "$out" && cmp -s "$SAVED/r008.consumers" "$CONSUMERS"
judge $? "root in a session appending to $CONSUMERS: refused, and the file as it was"
out=$(as_root_session ": > $CONF")
shown "$out"
refused "$out" && cmp -s "$SAVED/r008.conf" "$CONF"
judge $? "root in a session truncating $CONF: refused, and the file as it was"
out=$(as_root_session "echo x > $NEWFILE")
shown "$out"
check "root in a session making a new file in /etc/guard-linux: refused" refused "$out"
[ -f "$NEWFILE" ] && [ ! -L "$NEWFILE" ] && [ ! -s "$NEWFILE" ]
judge $? "(the limit) the refused open had made its name, left empty"
# Removed outside any session, so that uninstall finds only Guard's files.
if [ -f "$NEWFILE" ] && [ ! -L "$NEWFILE" ]; then
	rm -f "${NEWFILE:?}"
fi
# The running guardd-linux: the kernel may refuse a write to a program that
# runs, Text file busy, before fanotify is asked, and then Guard sees no
# open; the setup script beside it runs nothing, so Guard alone refuses it.
gl_before=$(sha256sum < /opt/guard/bin/guardd-linux)
out=$(as_root_session "echo x >> /opt/guard/bin/guardd-linux")
shown "$out"
gl_told=yes
if printf '%s\n' "$out" | grep -q "Text file busy"; then
	gl_told=no
	note "the kernel refused the write to the running guardd-linux, Text file busy, before Guard could see the open"
	[ "$(sha256sum < /opt/guard/bin/guardd-linux)" = "$gl_before" ]
else
	refused "$out" && [ "$(sha256sum < /opt/guard/bin/guardd-linux)" = "$gl_before" ]
fi
judge $? "root in a session appending to /opt/guard/bin/guardd-linux: refused, its SHA-256 as it was"
gs_before=$(sha256sum < "$BIN_SETUP")
out=$(as_root_session "echo x >> $BIN_SETUP")
shown "$out"
refused "$out" && [ "$(sha256sum < "$BIN_SETUP")" = "$gs_before" ]
judge $? "root in a session appending to $BIN_SETUP: refused, its SHA-256 as it was"
out=$(as_root_session "echo '# x' >> $APT_HOOK")
shown "$out"
refused "$out" && cmp -s "$SAVED/r008.hook" "$APT_HOOK"
judge $? "root in a session writing the apt hook, $APT_HOOK: refused, and the file as it was"
out=$(as_root_session "cat $APT_HOOK")
check "root in a session reading the apt hook: let through, as apt reads it in every run" sh -c '[ "$1" = "$(cat "$2")" ]' _ "$out" "$APT_HOOK"
if [ -d "$POLKIT_RULES" ]; then
	check "install wrote the polkit rule, which runs /opt/guard/bin/guardd-linux --polkit-ask" grep -q -F -- '"/opt/guard/bin/guardd-linux", "--polkit-ask"' "$POLKIT_RULE"
	cp -p "$POLKIT_RULE" "$SAVED/r008.polkit"
	out=$(as_root_session "echo '// x' >> $POLKIT_RULE")
	shown "$out"
	refused "$out" && cmp -s "$SAVED/r008.polkit" "$POLKIT_RULE"
	judge $? "root in a session writing the polkit rule, $POLKIT_RULE: refused, and the file as it was"
else
	fail "polkit is not installed here, with no $POLKIT_RULES, so the installer wrote no polkit rule"
	fail "(so) no write of the polkit rule was tried"
fi
ln "$CONSUMERS" "$LINK"
out=$(as_root_session "echo devcheck >> $LINK")
shown "$out"
refused "$out" && cmp -s "$SAVED/r008.consumers" "$CONSUMERS"
judge $? "root in a session appending through a hard link to the consumers file, which root made in $TARGET: refused by its inode, the file as it was"
rm -f "${LINK:?}"
# Each refusal is a record of the decision log, by its file; the journal
# is told each by its rule and reason alone, naming no file and no process.
r008_files="$CONSUMERS $CONF $NEWFILE $BIN_SETUP $APT_HOOK $LINK"
[ "$gl_told" = no ] || r008_files="$r008_files /opt/guard/bin/guardd-linux"
[ ! -f "$POLKIT_RULE" ] || r008_files="$r008_files $POLKIT_RULE"
r008_untold=""
for p in $r008_files; do
	recorded '"rule":"R-008"' "\"path\":\"$p\"" || r008_untold="$r008_untold $p"
done
[ -z "$r008_untold" ] && logged "refused a write in a session, under R-008: Guard's file opened for writing from a session"
judge $? "each refusal is recorded in the decision log under R-008, by its file, and told in the journal by its rule${r008_untold:+; not recorded:$r008_untold}"
# Lines that should not be there: synced and looked at once, never waited
# for.
journal_sync
r008_named=""
for p in $r008_files; do
	! journal_now | grep -F -- "R-008" | grep -q -F -- "$p" || r008_named="$r008_named $p"
done
journal_now | grep -F -- "R-008" | grep -q " by pid " && r008_named="$r008_named (a pid)"
[ -z "$r008_named" ]
judge $? "the journal's lines under R-008 name none of those files and no process${r008_named:+; named:$r008_named}"
# The developer's own upgrade, root in no session, with a second build as
# an upgrade brings, the same program with bytes after its end: it writes
# Guard's files while the daemon runs.
install -d -m 0755 -o root -g root "$P2"
cat "$DAEMON_SRC" > "$P2/guardd-linux"
printf 'guard-devcheck-upgrade' >> "$P2/guardd-linux"
chmod 0755 "$P2/guardd-linux"
install -m 0755 -o root -g root "$GUARD_SRC" "$SSH_AGENT_SRC" "$SETUP_SRC" "$P2/"
pid=$(main_pid)
out=$(sh "$P2/guard-setup.sh" upgrade --programs "$P2" 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says "replaced /opt/guard/bin/guardd-linux" "restarting guardd-linux" && [ "$(main_pid)" != "$pid" ] && systemctl is-active --quiet "$UNIT"
judge $? "the developer's own upgrade, root in no session, while the daemon runs: exit 0, guardd-linux replaced and restarted"
check "the new guardd-linux is the one in /opt/guard/bin" cmp -s "$P2/guardd-linux" /opt/guard/bin/guardd-linux

echo "== an uninstall cut short, then uninstall"
rm -f "${CONF:?}"
setup uninstall
[ "$rc" = 0 ] && says "absent $CONF" "removed /etc/guard-linux/consumers" "removed /opt/guard" "removed /etc/guard-linux" "left: none"
judge $? "uninstall with setup.conf gone, as after one cut short: its folders still known as Guard's, removed, left: none"
# With its record gone, uninstall cannot know it made the decision log's
# folder, so it keeps it, empty, and says so; where the check made it, the
# check removes it. One case either way, so the count does not depend on
# what an earlier check left.
if [ "$found_decision_dir" = no ]; then
	says "kept ${DECISION_LOG%/*}, which this installer did not make" && rmdir -- "${DECISION_LOG%/*}"
	judge $? "and it kept the decision log's folder, empty, as one it cannot know it made, which the check then removed"
else
	says "kept ${DECISION_LOG%/*}, which this installer did not make" && [ -d "${DECISION_LOG%/*}" ]
	judge $? "and it kept the decision log's folder, which was here before the check"
fi
as_found "nothing left behind: units, apt and sysctl folders, /opt, /etc/guard-linux, /run, the settings and git as found"
[ ! -e /opt/guard/bin/guard ] && [ ! -e "$GUARD_LINK" ] && [ ! -L "$GUARD_LINK" ]
judge $? "the guard command is gone: no /opt/guard/bin/guard and no $GUARD_LINK"
[ ! -e /opt/guard/bin/guard-ssh-agent ] && ! ls /etc/systemd/system/guard-ssh-agent-*.service > /dev/null 2>&1 && ! getent passwd | cut -d: -f1 | grep -q '^guard-ssh-'
judge $? "Guard's SSH agent is gone: no /opt/guard/bin/guard-ssh-agent, no agent unit and no agent account"
setup uninstall
[ "$rc" = 0 ] && says "left: none" && says_none ": removed "
judge $? "uninstall again: exit 0, only absent parts, left: none"
status_now
says "Guard is not installed here by this installer" "guardd-linux.service: not installed"
judge $? "status after: not installed"

echo "== a session's git started before install --bind-tools, opening the credential after it"
runuser -u "$ACCOUNT" -- mkfifo "$H/m1.fifo"
runuser -u "$ACCOUNT" -- "$AGENT" -c "ulimit -c 0; exec 3<> $H/m1.fifo; $RUN_GIT <&3; echo \"git exit \$?\"" > "$SAVED/m1.out" 2>&1 &
m1_job=$!
m1_git=""
i=0
while [ -z "$m1_git" ] && [ $i -lt 100 ]; do
	m1_git=$(pgrep -u "$ACCOUNT" -x git | head -n 1)
	[ -n "$m1_git" ] || sleep 0.05
	i=$((i + 1))
done
m1_hard=""
[ -z "$m1_git" ] || m1_hard=$(awk '/^Max core file size/ { print $6 }' "/proc/$m1_git/limits")
[ -n "$m1_git" ] && [ "$m1_hard" = 0 ]
judge $? "the session's git, pid ${m1_git:-none}, waits on its input with a hard core limit of ${m1_hard:-unknown}, before Guard is installed"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
bind_rc=$rc
bind_out=$out
if [ -n "$m1_git" ] && [ -d "/proc/$m1_git" ]; then
	printf 'protocol=https\nhost=example.invalid\n\n' > "$H/m1.fifo"
else
	kill -s KILL "$m1_job" 2> /dev/null
fi
wait "$m1_job"
out=$(cat "$SAVED/m1.out")
shown "$out"
check "install --bind-tools: exit 0" [ "$bind_rc" = 0 ]
check "the git started before it is refused the stand-in" refused "$out"
# The journal names the consumer and why, never which process it was; the
# decision log has the refused open of that process.
logged_more "consumer /usr/bin/git is not bound for R-004: it, or the program it runs, started before guardd-linux could vouch" && recorded '"rule":"R-004"' "\"actor\":{\"pid\":$m1_git,"
judge $? "the log says why: it started before guardd-linux could vouch for its memory; the decision log has the refusal of pid $m1_git"
check "a git the session starts after the install binds" bound
out=$(in_session "$FILL_STORE")
shown "$out"
check "the real flow: the session's git credential fill through git's own store, which runs as /usr/lib/git-core/git, gets the stand-in" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
check "the log: git's own /usr/lib/git-core/git is root's alone and its SHA-256 the one recorded" logged_more "consumer git: /usr/lib/git-core/git is root's alone and its SHA-256 is the one recorded"
check "a program in the session has a hard core limit of 0" sh -c '[ "$1" = 0 ]' _ "$(in_session 'ulimit -H -c')"

echo "== install --bind-tools"
out=$bind_out
says "kept what --bind-tools changes" "disabled apport.service" "stopped apport.service" "masked apport.service" "raised kernel.yama.ptrace_scope from $found_scope to 2" "wrote $SYSCTL"
judge $? "it says each change to the whole machine: what it found kept, apport disabled, stopped and masked, ptrace_scope raised, the sysctl file"
says "a recorded tool can bind now" "start again any agent session running now" "the costs: apport makes no crash reports"
judge $? "it says a recorded tool can bind now, that sessions running must start again, and the costs"
[ "$(cat "$PATTERN")" = core ] && [ "$(cat "$SCOPE")" = 2 ] && [ "$(apport_now)" = "masked inactive" ]
judge $? "dumps to a file, core; ptrace_scope 2; apport masked and stopped"
grep -q -x -F -- "core_pattern=$found_pattern" "$RESTORE" && grep -q -x -F -- "ptrace_scope=$found_scope" "$RESTORE" && grep -q -x "apport_enabled=enabled" "$RESTORE" && grep -q -x "apport_active=active" "$RESTORE"
judge $? "what it found is kept to put back: the pipe to apport, the scope, apport enabled and active"
grep -q -x "set_apport_enabled=masked" "$RESTORE" && grep -q -x "set_core_pattern=core" "$RESTORE" && grep -q -x "set_ptrace_scope=2" "$RESTORE"
judge $? "and beside it what it set, so that undo can tell what root changed since"
cp -p "$RESTORE" "$SAVED/restore"
check "the unit gives sessions no core dumps" [ "$(unit_cores)" = 1 ]
check "the daemon: every program a session starts is given a core limit of 0" logged_more "is given a core limit of 0 at its exec"
check "the daemon: dumps are written to a file" logged_more "core dumps are written to a file"
check "the daemon: git is root's alone and its SHA-256 is the one recorded" logged_more "consumer git: /usr/bin/git is root's alone and its SHA-256 is the one recorded"
if [ "$(ulimit -H -c)" = 0 ]; then
	note "this check runs with a hard core limit of 0, so the developer's own limit shows nothing"
else
	check "the developer's own shell keeps its hard core limit" sh -c '[ "$1" != 0 ]' _ "$(as_dev 'ulimit -H -c')"
fi
out=$(in_session "cat $H/.git-credentials")
check "the session's cat is refused" refused "$out"
runuser -u "$ACCOUNT" -- mkdir -p "$H/work"
cp /usr/bin/git "$H/work/git"
chown "$ACCOUNT:$ACCOUNT" "$H/work/git"
out=$(in_session "$GIT_ASK | $H/work/git credential-store --file=$H/.git-credentials get")
check "a copy of git in the home, named git, is refused" refused "$out"
home_rm work/git
if command -v strace > /dev/null; then
	out=$(as_dev 'strace -o /dev/null true; echo "strace exit $?"')
	shown "$out"
	says "Operation not permitted" && printf '%s\n' "$out" | grep -q '^strace exit [1-9]'
	judge $? "the developer's own strace is refused, the cost of ptrace_scope 2"
else
	note "strace is not installed, so the cost of ptrace_scope 2 to it is not shown"
fi
status_now
says "--bind-tools yes" "binding: a recorded tool can bind now" "kept for uninstall to put back, in $RESTORE:" "  ptrace_scope=$found_scope" "ptrace_scope at boot: $SYSCTL comes after every other file that sets it"
judge $? "status: --bind-tools yes, a recorded tool can bind now, what is kept, and the sysctl file last"

echo "== apport started by name; binding blocked a moment"
out=$(systemctl start apport.service 2>&1)
rc=$?
shown "$out"
[ "$rc" != 0 ] && says "masked" && [ "$(apport_now)" = "masked inactive" ] && [ "$(cat "$PATTERN")" = core ]
judge $? "systemctl start apport is refused, since it is masked, and dumps still go to a file"
l4_t0=$(date +%s)
echo 1 > "$SCOPE"
hook
echo 2 > "$SCOPE"
[ "$rc" = 0 ] && says "warning: Guard was installed with --bind-tools, but no tool binds now" "Yama's ptrace_scope is 1, below 2"
judge $? "at ptrace_scope 1 the apt hook warns that no tool binds, and why"
l4_said=""
i=0
while [ $i -lt 50 ]; do
	l4_said=$(journalctl -q --no-pager -o cat -t guard-setup -p warning --since "@$l4_t0" 2> /dev/null)
	case $l4_said in *"no tool binds now: Yama's ptrace_scope is 1"*) break ;; esac
	sleep 0.1
	i=$((i + 1))
done
shown "$l4_said"
case $l4_said in
*"Guard was installed with --bind-tools, but no tool binds now: Yama's ptrace_scope is 1, below 2"*"end the agent sessions running"*) true ;;
*) false ;;
esac
judge $? "and tells the journal too, at priority warning"
check "the scope back at 2, git still binds" bound

echo "== a script in a session raises its core limit"
out=$(in_session 'ulimit -c 100; echo "ulimit exit $?"')
shown "$out"
says "error setting limit" && printf '%s\n' "$out" | grep -q '^ulimit exit [1-9]'
judge $? "refused, the documented cost of --no-session-cores"

echo "== /etc/sysctl.conf lowers ptrace_scope, applied as at boot"
cp -p /etc/sysctl.conf "$SAVED/sysctl.conf"
pre=$(settings)
printf '%s\n' 'kernel.yama.ptrace_scope = 1' >> /etc/sysctl.conf
systemctl restart systemd-sysctl.service
check "systemd-sysctl applies every file, $SYSCTL last: ptrace_scope 2, every setting as Guard set it" sh -c '[ "$1" = "$2" ]' _ "$pre" "$(settings)"
status_now
check "status: the sysctl file comes after every other that sets the scope" says "ptrace_scope at boot: $SYSCTL comes after every other file that sets it"
printf '%s\n' 'kernel.yama.ptrace_scope = 2' > "$ZZZ"
status_now
check "status names a file that sets it later" says "ptrace_scope at boot: these set it after $SYSCTL, so the last wins: $ZZZ"
rm -f "${ZZZ:?}"
cat "$SAVED/sysctl.conf" > /etc/sysctl.conf
cmp -s "$SAVED/sysctl.conf" /etc/sysctl.conf && [ "$(cat "$SCOPE")" = 2 ]
judge $? "/etc/sysctl.conf put back as found, ptrace_scope 2"

echo "== install --bind-tools again"
pid=$(main_pid)
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
[ "$rc" = 0 ] && says_none ": wrote " ": replaced " ": made " "disabled apport" "stopped apport" "masked apport" "raised kernel" && says "runs on, unchanged" && [ "$pid" = "$(main_pid)" ] && cmp -s "$SAVED/restore" "$RESTORE"
judge $? "exit 0, nothing changed, the daemon not restarted, what it found kept as first kept"

echo "== the apt hook"
pid=$(main_pid)
n=$(reloads)
hook
sleep 0.5
[ "$rc" = 0 ] && says "git: unchanged" && [ "$(reloads)" = "$n" ] && [ "$pid" = "$(main_pid)" ]
judge $? "the hook with nothing changed: exit 0, git unchanged, nothing read again"
# A stale record, as an earlier version's digest would be.
zeros=$(printf '%064d' 0)
sed -i "s/^git:file:\/usr\/bin\/git:sha256:.*/git:file:\/usr\/bin\/git:sha256:$zeros/" "$CONSUMERS"
n=$(reloads)
systemctl reload "$UNIT"
logged_more "read the consumers again on SIGHUP" "$n" && [ "$pid" = "$(main_pid)" ]
judge $? "systemctl reload: the daemon reads its consumers again, with no restart"
check "the stale record is said at the reload" logged_more "so it binds nothing until it is recorded again"
journal_sync
n=$(count_logged "/usr/bin/git is not bound for R-004: its digest is not the one recorded")
check "with the stale record, the session's git is refused" git_refused
check "the log says why: its digest is not the one recorded" logged_more "/usr/bin/git is not bound for R-004: its digest is not the one recorded" "$n"
n=$(reloads)
out=$(DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -o DPkg::Lock::Timeout=180 install --reinstall -y git 2>&1)
rc=$?
shown "$(printf '%s\n' "$out" | grep -e 'guard-setup' -e '^Get:' -e '^E:' -e '^W:')"
check "apt-get install --reinstall git: exit 0" [ "$rc" = 0 ]
check "the apt hook recorded git again after checking it against dpkg's record" says "guard-setup: git: recorded again: /usr/bin/git, from git " "it was $zeros"
check "and had guardd-linux read it again, with no restart" says "guard-setup: guardd-linux read its consumers again, with no restart"
logged_more "read the consumers again on SIGHUP" "$n" && [ "$pid" = "$(main_pid)" ]
judge $? "the daemon read its consumers again and kept its pid"
check "git as its package shipped it: dpkg --verify git finds nothing" sh -c '[ -z "$(dpkg --verify git 2>&1)" ]'
check "the reinstalled git, recorded again, is bound" bound
check "the record is git's SHA-256 again" sh -c '[ "$1" = "$2" ]' _ "$(consumer_git)" "git:file:/usr/bin/git:sha256:$sha"
# A git that matches no dpkg record, put in place as an upgrade puts one.
cp "$SAVED/git" /usr/bin/.git-devcheck-new
printf 'not-from-ubuntu' >> /usr/bin/.git-devcheck-new
chmod 0755 /usr/bin/.git-devcheck-new
mv -f /usr/bin/.git-devcheck-new /usr/bin/git
journal_sync
n=$(count_logged "/usr/bin/git is not bound for R-004: its digest is not the one recorded")
check "a replaced git, before any hook, is refused" git_refused
check "the log says why: its digest is not the one recorded" logged_more "/usr/bin/git is not bound for R-004: its digest is not the one recorded" "$n"
n=$(reloads)
hook
[ "$rc" = 0 ] && says "git: no longer recorded, so it binds nothing: /usr/bin/git's MD5 is " "not the one package git records"
judge $? "the hook does not record a git matching no dpkg record, and says why"
check "the consumers file no longer holds git" sh -c '[ -z "$1" ]' _ "$(consumer_git)"
logged_more "read the consumers again on SIGHUP" "$n"
check "the replaced git is still refused" git_refused
status_now
check "status says git is not recorded" says "git: not recorded, so it binds nothing"
restore_git
n=$(reloads)
hook
check "git put back as its package shipped it, the hook records it again" says "git: recorded: /usr/bin/git, from git "
logged_more "read the consumers again on SIGHUP" "$n"
check "and it is bound again" bound
check "dpkg --verify git finds nothing" sh -c '[ -z "$(dpkg --verify git 2>&1)" ]'

echo "== an interpreter named in the consumers file"
py=$(readlink -e /usr/bin/python3)
if [ -n "$py" ]; then
	# Named as the AWS CLI's consumer, a known name, so that the line is
	# judged by its program and not refused first for its name.
	printf 'aws:file:%s:sha256:%s\n' "$py" "$(sha256sum < "$py" | cut -d' ' -f1)" >> "$CONSUMERS"
	n=$(reloads)
	systemctl reload "$UNIT"
	logged_more "read the consumers again on SIGHUP" "$n"
	check "the daemon says $py is an interpreter, never bound by its file" logged_more "$py is an interpreter, which runs code it reads rather than maps, so it is never bound by its file"
	n=$(reloads)
	hook
	[ "$rc" = 0 ] && says "replaced $CONSUMERS" && ! grep -q '^aws:' "$CONSUMERS" && logged_more "read the consumers again on SIGHUP" "$n"
	judge $? "the hook writes the consumers file again without it"
	check "git still binds" bound
else
	note "python3 is not installed, so the interpreter case is not run"
fi

echo "== runs cut short"
cut_short TERM
[ "$run_rc" = 143 ] && [ -z "$(leftovers_now)" ] && [ "$(conf_choice)" = yes ]
judge $? "an install ended by SIGTERM part way: exit 143, its work folder and new files removed"
cut_short KILL
kill_left=$(leftovers_now)
[ "$run_rc" = 137 ] && [ "$(printf '%s\n' "$kill_left" | wc -l)" = 1 ] && printf '%s\n' "$kill_left" | grep -q '^/run/guard-setup\.'
judge $? "one ended by SIGKILL, which no trap catches: exit 137, its work folder left in /run: $kill_left"
: > "$STRAY"
status_now
says "left by runs cut short, which uninstall removes:" "$STRAY" "$kill_left"
judge $? "status lists what runs cut short left: the work folder and a stray file of put's in /etc/systemd/system"
(
	"$BIN_SETUP" apt-hook 2> "$SAVED/pipe.err"
	echo $? > "$SAVED/pipe.rc"
) | true
shown "$(cat "$SAVED/pipe.err")"
[ "$(cat "$SAVED/pipe.rc")" = 141 ] && [ "$(leftovers_now | sort)" = "$(printf '%s\n%s\n' "$kill_left" "$STRAY" | sort)" ]
judge $? "the hook's output cut short, as by head: SIGPIPE, exit 141, nothing more left"

echo "== choices: install over it, and upgrade"
setup install --programs "$P1"
[ "$rc" = 0 ] && [ "$(conf_choice)" = yes ] && [ "$(unit_cores)" = 1 ] && cmp -s "$SAVED/restore" "$RESTORE" && says "Kept from before, and not the usual setting: " "--bind-tools, --no-ssh-protection, --no-git-helper"
judge $? "an install that names none of them keeps --bind-tools, --no-git-helper and --no-ssh-protection, and says so"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --no-bind-tools
[ "$rc" = 0 ] && says "what an earlier install changed with it is put back" "unmasked apport.service" "enabled apport.service again" "started apport.service again" "as before --bind-tools:" && [ "$(settings)" = "$before_settings" ] && [ ! -e "$RESTORE" ] && [ ! -e "$SYSCTL" ] && [ "$(conf_choice)" = no ] && [ "$(unit_cores)" = 0 ]
judge $? "install --no-bind-tools over it: exit 0, every setting put back as found, setup.conf no"
check "and git is refused again" git_refused
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
[ "$rc" = 0 ] && [ "$(cat "$PATTERN")" = core ] && [ "$(cat "$SCOPE")" = 2 ] && [ "$(apport_now)" = "masked inactive" ] && cmp -s "$SAVED/restore" "$RESTORE" && [ "$(conf_choice)" = yes ]
judge $? "with --bind-tools again: the settings changed again, and what it found kept as the first time"
check "bound" bound
out=$(sh "$SETUP" upgrade --programs "$P1" --bind-tools 2>&1)
rc=$?
shown "$out"
[ "$rc" = 2 ] && says "upgrade keeps the recorded choices; to change them, run install"
judge $? "upgrade refuses --bind-tools: it keeps the recorded choices"
# A second build, as an upgrade brings: the same program with bytes after
# its end, which the loader passes over.
install -d -m 0755 -o root -g root "$P2"
cat "$DAEMON_SRC" > "$P2/guardd-linux"
printf 'guard-devcheck-upgrade' >> "$P2/guardd-linux"
chmod 0755 "$P2/guardd-linux"
install -m 0755 -o root -g root "$GUARD_SRC" "$SSH_AGENT_SRC" "$SETUP_SRC" "$HELPER_SRC" "$P2/"
pid=$(main_pid)
out=$(sh "$P2/guard-setup.sh" upgrade --programs "$P2" 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says "keeping the recorded choices: --bind-tools yes" "replaced /opt/guard/bin/guardd-linux" "restarting guardd-linux" && [ "$(main_pid)" != "$pid" ]
judge $? "upgrade: exit 0, keeping --bind-tools yes, the program replaced and the daemon restarted"
cmp -s "$SAVED/restore" "$RESTORE" && [ "$(unit_cores)" = 1 ] && cmp -s "$P2/guardd-linux" /opt/guard/bin/guardd-linux
judge $? "after the upgrade: what --bind-tools found kept as first kept, the unit still giving sessions no core dumps"
check "after the upgrade, git is bound" bound

echo "== apport kept as a passing state; uninstall with --bind-tools installed and runs cut short"
sed -i 's/^apport_active=active$/apport_active=activating/' "$RESTORE"
check "restore keeps apport as activating, as one read while it started would" grep -q -x "apport_active=activating" "$RESTORE"
setup uninstall
[ "$rc" = 0 ] && says "left: none"
judge $? "uninstall: exit 0, left: none"
says "removed $SYSCTL" "put kernel.yama.ptrace_scope back to $found_scope; it was 2" "unmasked apport.service" "enabled apport.service again" "started apport.service again" "as before --bind-tools: apport.service enabled and active" "removed $RESTORE"
judge $? "it says what it put back: the sysctl file, the scope, apport unmasked, enabled and started"
says "removed $STRAY, left by a run cut short" "removed $kill_left, left by a run cut short"
judge $? "and that it removed what runs cut short left"
check "core dumps, apport and ptrace_scope exactly as found" sh -c '[ "$1" = "$2" ]' _ "$before_settings" "$(settings)"
as_found "nothing left behind, every listing as found, nothing in /run"

echo "== L7a: root changes a dump setting after install --bind-tools; uninstall"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
[ "$rc" = 0 ] && [ "$(cat "$PATTERN")" = core ]
judge $? "install --bind-tools: exit 0, dumps to core"
printf '%s\n' 'core.%p' > "$PATTERN"
setup uninstall
[ "$rc" = 0 ] && says "left core_pattern at core.%p, as root set it since Guard set core" "left apport.service stopped: starting it would write over the dump settings or the unit root changed since" "put suid_dumpable back to $found_suid" "put core_pipe_limit back to $found_pipe" "left as root set it: core_pattern apport_active" "left: none"
judge $? "uninstall leaves core_pattern as root set it, and apport stopped, puts back the rest, and says so"
[ "$(cat "$PATTERN")" = 'core.%p' ] && [ "$(cat "$SUID")" = "$found_suid" ] && [ "$(cat "$PIPE_LIMIT")" = "$found_pipe" ] && [ "$(cat "$SCOPE")" = "$found_scope" ] && [ "$(apport_now)" = "enabled inactive" ]
judge $? "after it: core.%p, the other settings as found, apport enabled and stopped"
systemctl start apport.service
as_found "with apport started again by hand, as root would, the machine is as found"

echo "== L7b: dumps piped to a program other than apport"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
check "install --bind-tools: exit 0" [ "$rc" = 0 ]
printf '%s\n' '|/bin/true %p' > "$PATTERN"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
[ "$rc" = 1 ] && says "core dumps are piped to |/bin/true (kernel.core_pattern), which is not apport's, and --bind-tools changes only apport's; nothing changed by --bind-tools"
judge $? "install --bind-tools again refuses a pipe that is not apport's"
[ "$(cat "$PATTERN")" = '|/bin/true %p' ] && [ "$(cat "$SCOPE")" = 2 ] && [ "$(apport_now)" = "masked inactive" ] && [ "$(conf_choice)" = yes ] && [ "$(unit_cores)" = 1 ]
judge $? "and changes nothing: the pipe, the scope, apport masked, setup.conf yes, the unit"
setup uninstall
[ "$rc" = 0 ] && says "left core_pattern at |/bin/true %p, as root set it since Guard set core" "left apport.service stopped" "left: none"
judge $? "uninstall leaves the pipe as root set it, and apport stopped"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --bind-tools
[ "$rc" = 1 ] && says "which is not apport's, and --bind-tools changes only apport's; nothing changed by --bind-tools" && [ "$(cat "$SCOPE")" = "$found_scope" ] && [ "$(apport_now)" = "enabled inactive" ] && [ "$(conf_choice)" = no ] && [ ! -e "$RESTORE" ]
judge $? "a first install --bind-tools with that pipe in place: refused, nothing changed by --bind-tools, setup.conf no"
setup uninstall
[ "$rc" = 0 ] && says "left: none"
judge $? "uninstall: exit 0, left: none"
systemctl start apport.service
as_found "with apport started again by hand, the machine is as found"

echo "== the git helper, on by default, installed as if through sudo by $ACCOUNT"
# gdev's own git configuration, using git's own store, as Guard finds it.
printf '%s\n' '# a stand-in developer configuration, as Guard finds it' '[user]' '	name = stand-in' '[credential]' '	helper = store' \
	'[credential "https://example.invalid"]' '	helper=store' '[core]' '	editor = true' > "$GITCONFIG"
chown "$ACCOUNT:$ACCOUNT" "$GITCONFIG"
chmod 0640 "$GITCONFIG"
cp -p "$GITCONFIG" "$SAVED/gitconfig"
FILL="export HOME=$H GIT_TERMINAL_PROMPT=0; $GIT_ASK | git credential fill"
out=$(in_session "$FILL")
shown "$out"
check "before Guard, the session's git credential fill, through git's own store, gives the stand-in" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
rc=$?
shown "$out"
check "install, the git helper on by default: exit 0" [ "$rc" = 0 ]
says "the git helper on" "made the group $HELPER_GROUP" "wrote $HELPER" "wrote $DUMPS_SYSCTL" "wrote $APPORT_DROPIN" "set fs.suid_dumpable from $found_suid to 0"
judge $? "it says each change: the group, the helper, the sysctl file, apport's drop-in, fs.suid_dumpable"
says "git configuration: in $GITCONFIG, $ACCOUNT's own, replaced credential.helper=store with $HELPER, for credential.helper credential.https://example.invalid.helper"
judge $? "it says it replaced both of $ACCOUNT's credential.helper=store with the helper's path"
says "git over HTTPS with stored credentials binds now, through Guard's own helper" "every other tool binds only with --bind-tools" "no other tool will bind until Guard is installed with --bind-tools"
judge $? "it says git binds now through the helper, with no sudo, and that other tools still need --bind-tools"
hg_line=$(getent group "$HELPER_GROUP")
hg_gid=$(printf '%s\n' "$hg_line" | cut -d: -f3)
[ -n "$hg_line" ] && [ -z "$(printf '%s\n' "$hg_line" | cut -d: -f4)" ] && [ -z "$(getent passwd | awk -F: -v g="$hg_gid" '$4 == g')" ]
judge $? "the group $HELPER_GROUP, gid ${hg_gid:-none}: no member, and no account's own group"
check "the helper is root's, set-group-ID to it, mode 2755" sh -c '[ "$(stat -c "%U %G %a" "$1")" = "root $2 2755" ]' _ "$HELPER" "$HELPER_GROUP"
check "the helper is the one built" cmp -s "$HELPER_SRC" "$HELPER"
check "the consumers file records it as git's, by its SHA-256" grep -q -x -F -- "git:file:$HELPER:sha256:$(sha256sum < "$HELPER" | cut -d' ' -f1)" "$CONSUMERS"
[ "$(cat "$SUID")" = 0 ] && grep -q -x 'fs.suid_dumpable = 0' "$DUMPS_SYSCTL" && grep -q -x -F -- "ExecStartPost=/usr/lib/systemd/systemd-sysctl $DUMPS_SYSCTL" "$APPORT_DROPIN"
judge $? "fs.suid_dumpable 0, its sysctl file, and apport's drop-in applying it after apport's start"
[ "$(cat "$SCOPE")" = "$found_scope" ] && [ "$(cat "$PATTERN")" = "$found_pattern" ] && [ "$(apport_now)" = "enabled active" ] && [ ! -e "$RESTORE" ] && [ "$(unit_cores)" = 0 ]
judge $? "nothing else of the machine's: ptrace_scope $found_scope, dumps piped to apport, apport enabled and running, no --bind-tools"
gc_helpers=$(runuser -u "$ACCOUNT" -- env -i HOME="$H" git config --file "$GITCONFIG" --get-regexp '^credential\..*helper$' | tr '\n' ';')
[ "$gc_helpers" = "credential.helper $HELPER;credential.https://example.invalid.helper $HELPER;" ] &&
	[ "$(runuser -u "$ACCOUNT" -- git config --file "$GITCONFIG" user.name)" = stand-in ] &&
	[ "$(stat -c '%U %G %a' "$GITCONFIG")" = "$ACCOUNT $ACCOUNT 640" ]
judge $? "$ACCOUNT's configuration names the helper for both, its other lines kept, still $ACCOUNT's, mode 640: $gc_helpers"
check "the unit names the helper to guardd-linux, as the one program judged as Guard's git helper" [ "$(unit_helper)" = 1 ]
check "the daemon says the helper is set-group-ID, recorded, and binds whatever the scope" logged_more "consumer git: $HELPER is root's alone, set-group-ID to group $hg_gid, and its SHA-256 is the one recorded"
out=$(in_session "$FILL")
shown "$out"
check "the session's git credential fill gets the stand-in through the helper, at ptrace_scope $found_scope, with no --bind-tools" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
# The record is in the decision log, a file of root's alone, which the
# install names; the journal has the daemon's lines in words alone.
recorded '"sent":"allow"' "\"path\":\"$H/.git-credentials\"" '"rule":"R-004"'
judge $? "logged: the helper's read let through to the session under R-004"
check "the session's own /usr/bin/git credential-store is still refused" git_refused
check "the log says why: Yama's ptrace_scope, for git itself" logged_more "/usr/bin/git is not bound for R-004: Yama's ptrace_scope"
out=$(in_session "cat $H/.git-credentials")
check "the session's cat is refused" refused "$out"
if command -v strace > /dev/null; then
	out=$(as_dev "export HOME=$H GIT_TERMINAL_PROMPT=0; $GIT_ASK | strace -f -o /dev/null git credential fill")
	shown "$out"
	check "the developer's own strace on git works, with no sudo, and git still gets the stand-in" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
fi
out=$(in_session "printf 'protocol=https\nhost=example.invalid\nusername=$DECOY_USER\npassword=$DECOY_PASS\n\n' | $HELPER store; echo \"store exit \$?\"")
shown "$out"
printf '%s\n' "$out" | grep -q -x 'store exit 0' && [ "$(stat -c '%U %G %a' "$H/.git-credentials")" = "$ACCOUNT $ACCOUNT 600" ] && grep -q -x -F -- "$GIT_DECOY" "$H/.git-credentials"
judge $? "the helper's store, from the session, leaves the store $ACCOUNT's, in $ACCOUNT's group, not the helper's, mode 600"
systemctl restart apport.service
[ "$(cat "$SUID")" = 0 ] && [ "$(apport_now)" = "enabled active" ]
judge $? "apport started again, which writes 2: fs.suid_dumpable is 0 again from the drop-in"
status_now
says "the git helper on" "git helper: recorded, $HELPER" "fs.suid_dumpable: 0, $DUMPS_SYSCTL here, apport's drop-in here" "git configuration changed: $GITCONFIG" "git helper binding: git over HTTPS with stored credentials binds now, at any ptrace_scope"
judge $? "status: the helper on and recorded, the setting and its files, the configuration changed, binding now"
pid=$(main_pid)
listed=$(snapshot)
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says_none ": wrote " ": replaced " ": made " "set fs.suid_dumpable" && says "git helper: unchanged" "was changed by an earlier install, and is left as it is" && [ "$pid" = "$(main_pid)" ] && [ "$listed" = "$(snapshot)" ]
judge $? "install again: exit 0, nothing written, the configuration left, the daemon not restarted"

echo "== --no-git-helper puts every piece back"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says "the git helper is off, so what an earlier install changed for it is put back" "git configuration: put $GITCONFIG back exactly as it was" "put fs.suid_dumpable back to $found_suid; it was 0" "removed $HELPER" "removed the group $HELPER_GROUP" "removed $HELPER_RESTORE"
judge $? "it says what it put back: the configuration, fs.suid_dumpable, the helper, the group, its record"
cmp -s "$SAVED/gitconfig" "$GITCONFIG" && [ "$(stat -c '%U %G %a' "$GITCONFIG")" = "$ACCOUNT $ACCOUNT 640" ]
judge $? "$ACCOUNT's configuration byte for byte as it was, its owner and mode too"
[ "$(cat "$SUID")" = "$found_suid" ] && [ ! -e "$DUMPS_SYSCTL" ] && [ ! -e "$APPORT_DROPIN" ] && ! getent group "$HELPER_GROUP" > /dev/null && [ ! -e "$HELPER" ] && ! grep -q -F "$HELPER" "$CONSUMERS" && [ "$(unit_helper)" = 0 ]
judge $? "fs.suid_dumpable $found_suid, no sysctl file or drop-in, no group, no helper, no consumer line, and the unit names no helper"
out=$(in_session "$FILL")
shown "$out"
! printf '%s\n' "$out" | grep -q -F -- "$GIT_SAID"
judge $? "the session's git credential fill, through git's own store again, is refused the stand-in"
setup uninstall
check "uninstall: exit 0, left: none" sh -c '[ "$1" = 0 ] && printf "%s\n" "$2" | grep -q "left: none"' _ "$rc" "$out"
as_found "the machine is as found"

echo "== the git helper and ssh's protection share fs.suid_dumpable, and either may be turned off first"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ "$(stat -c '%G %a' /usr/bin/ssh)" = "guard-ssh-client 2755" ] && [ -e "$HELPER" ] && [ "$(cat "$SUID")" = 0 ]
judge $? "install with both on: ssh set-group-ID, the helper there, fs.suid_dumpable 0"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ ! -e "$HELPER" ] && [ "$(cat "$SUID")" = 0 ] && [ -e "$DUMPS_SYSCTL" ] && [ -e "$APPORT_DROPIN" ] && grep -q -x "suid_dumpable=$found_suid" "$HELPER_RESTORE" && ! grep -q '^group_made=' "$HELPER_RESTORE" && says "kept in $HELPER_RESTORE only what was found of fs.suid_dumpable"
judge $? "--no-git-helper with ssh's protection on: the helper gone, fs.suid_dumpable kept 0 with its files, the record keeping only what was found of it"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ "$(cat "$SUID")" = "$found_suid" ] && [ ! -e "$DUMPS_SYSCTL" ] && [ ! -e "$APPORT_DROPIN" ] && [ ! -e "$HELPER_RESTORE" ] && says "neither the git helper nor ssh's protection is on"
judge $? "then --no-ssh-protection too: ssh as found, fs.suid_dumpable $found_suid, no sysctl file, drop-in or record"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" 2>&1)
[ "$?" = 0 ] && [ ! -e "$HELPER" ] && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ]
judge $? "an install that names neither keeps both off"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --git-helper --ssh-protection 2>&1)
[ "$?" = 0 ] && [ -e "$HELPER" ] && [ "$(stat -c '%G %a' /usr/bin/ssh)" = "guard-ssh-client 2755" ]
judge $? "--git-helper --ssh-protection: both on again"
setup uninstall
[ "$rc" = 0 ] && says "left: none" && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ -z "$(dpkg-statoverride --list /usr/bin/ssh)" ] && [ "$(cat "$SUID")" = "$found_suid" ] && [ ! -e "$DUMPS_SYSCTL" ] && [ ! -e "$HELPER_RESTORE" ] && [ ! -e /etc/guard-linux/restore-ssh-client ]
judge $? "uninstall with both on: left: none, ssh as found, fs.suid_dumpable $found_suid, no sysctl file and neither record"
as_found "the machine is as found"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-git-helper 2>&1)
check "ssh's protection alone: exit 0" [ "$?" = 0 ]
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --git-helper 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ -e "$HELPER" ] && [ "$(stat -c '%G %a' /usr/bin/ssh)" = "guard-ssh-client 2755" ] && [ "$(cat "$SUID")" = 0 ] && grep -q -x "suid_dumpable=$found_suid" "$HELPER_RESTORE"
judge $? "then the git helper on beside it: the helper there, ssh still set-group-ID, fs.suid_dumpable 0, the record still keeping $found_suid as found"
setup uninstall
[ "$rc" = 0 ] && says "left: none" && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ "$(cat "$SUID")" = "$found_suid" ] && [ ! -e "$DUMPS_SYSCTL" ] && [ ! -e "$HELPER_RESTORE" ]
judge $? "uninstall after ssh's protection then the git helper: left: none, ssh as found, fs.suid_dumpable $found_suid"
as_found "the machine is as found"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" 2>&1)
check "both on again: exit 0" [ "$?" = 0 ]
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ -e "$HELPER" ] && [ "$(cat "$SUID")" = 0 ] && [ -e "$DUMPS_SYSCTL" ]
judge $? "--no-ssh-protection with the helper on: ssh as found, the helper and fs.suid_dumpable 0 kept"
setup uninstall
[ "$rc" = 0 ] && says "left: none" && [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ -z "$(dpkg-statoverride --list /usr/bin/ssh)" ]
judge $? "uninstall: exit 0, left: none, ssh as found with no override"
as_found "the machine is as found"

echo "== uninstall after $ACCOUNT changed the configuration Guard changed"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
check "install with the helper: exit 0" [ "$?" = 0 ]
shown "$out"
runuser -u "$ACCOUNT" -- env -i HOME="$H" git config --file "$GITCONFIG" alias.st status
setup uninstall
[ "$rc" = 0 ] && says "git configuration: $GITCONFIG was changed since Guard changed it, so only the lines Guard changed are put back, to credential.helper=store" "left: none"
judge $? "uninstall: only Guard's lines put back, it says so, left: none"
gc_helpers=$(runuser -u "$ACCOUNT" -- env -i HOME="$H" git config --file "$GITCONFIG" --get-regexp '^credential\..*helper$' | tr '\n' ';')
[ "$gc_helpers" = "credential.helper store;credential.https://example.invalid.helper store;" ] && [ "$(runuser -u "$ACCOUNT" -- git config --file "$GITCONFIG" alias.st)" = status ]
judge $? "both credential.helper=store again, and $ACCOUNT's own change kept: $gc_helpers"
as_found "the machine is as found"
cat "$SAVED/gitconfig" > "$GITCONFIG"

echo "== no developer known, and one that is not here"
out=$(env -u SUDO_USER sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says "git configuration: no developer's account is known, by --developer or by sudo's SUDO_USER, so none is changed" "git config --global credential.helper $HELPER" && cmp -s "$SAVED/gitconfig" "$GITCONFIG" && [ -e "$HELPER" ]
judge $? "with no developer known: the helper installed, no configuration changed, and it says how to name the helper"
setup uninstall
check "uninstall: exit 0" [ "$rc" = 0 ]
as_found "the machine is as found"
setup install --programs "$P1" --developer guard-devcheck-nobody
[ "$rc" = 1 ] && says "the developer's account, guard-devcheck-nobody, is not here" && [ ! -e /opt/guard ] && [ ! -e /etc/guard-linux ]
judge $? "--developer naming no account: refused before anything changed"
as_found "the machine is as found"

echo "== the git helper beside --bind-tools"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --bind-tools 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && grep -q -x "suid_dumpable=$found_suid" "$RESTORE" && grep -q -x "suid_dumpable=$found_suid" "$HELPER_RESTORE" && [ "$(cat "$SUID")" = 0 ]
judge $? "both: exit 0, each keeping fs.suid_dumpable as found, $found_suid, and it is 0"
out=$(in_session "$FILL")
check "the session's git credential fill gets the stand-in through the helper" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
check "and the session's /usr/bin/git binds too, under --bind-tools" bound
setup uninstall
[ "$rc" = 0 ] && says "left: none" && says_none "as root set it"
judge $? "uninstall: exit 0, left: none, nothing said to be root's change"
cmp -s "$SAVED/gitconfig" "$GITCONFIG"
judge $? "$ACCOUNT's configuration as it was"
as_found "every setting, apport and listing as found"

echo "== the developer's git configuration, read so that what a session wrote holds nothing"
# A session may write ~/.gitconfig, and a repository's configuration,
# as the developer. An include naming a FIFO would hold a git that follows
# it, and with it the installer, for ever; and root's git trusts a
# repository owned by sudo's caller, so it reads one install is run from.
# A subsection name may hold control characters, which must not reach
# root's terminal as they are.
esc=$(printf '\033')
as_dev "mkfifo $H/work/held; mkdir -p $H/work/repo; cd $H/work/repo && git init -q . && git config include.path $H/work/held"
printf '%s\n' '[credential]' '	helper = store' "[credential \"https://x${esc}[31m.invalid\"]" '	helper = store' '[include]' "	path = $H/work/held" > "$GITCONFIG"
chown "$ACCOUNT:$ACCOUNT" "$GITCONFIG"
# A lock an earlier build of the helper left at the store's name,
# holding the whole store.
as_dev "umask 077; printf '%s\n' '$GIT_DECOY' > $H/.git-credentials.lock"
out=$(cd "$H/work/repo" && SUDO_USER=$ACCOUNT SUDO_UID=$(id -u "$ACCOUNT") timeout 120 sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P1" --no-ssh-protection 2>&1)
rc=$?
shown "$(printf '%s\n' "$out" | tr -d '\033')"
check "install from inside a repository $ACCOUNT owns, its configuration and $ACCOUNT's each including a FIFO: exit 0, not held" [ "$rc" = 0 ]
printf '%s\n' "$out" | grep -q -F -- "$esc"
judge $((!$?)) "no escape character from $ACCOUNT's configuration reaches the installer's output"
says "credential.https://x?[31m.invalid.helper store" "includes other files, which Guard does not read"
judge $? "the key holding a control character is left as it is, shown with ? in its place, and the include is named as not read"
gc_helpers=$(runuser -u "$ACCOUNT" -- env -i HOME="$H" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git config --file "$GITCONFIG" --get-regexp '^credential\..*helper$' | tr -d '\033' | tr '\n' ';')
[ "$gc_helpers" = "credential.helper $HELPER;credential.https://x[31m.invalid.helper store;" ]
judge $? "only the plain credential.helper is changed: $gc_helpers"
[ ! -e "$H/.git-credentials.lock" ] && says "removed $H/.git-credentials.lock"
judge $? "the lock an earlier build left is removed, and it says so"
# The record of what changed, which may name a URL, is root's alone.
check "the helper's record is root's, mode 600" sh -c '[ "$(stat -c "%U %a" "$1")" = "root 600" ]' _ "$HELPER_RESTORE"
says "a copy of it as it was, holding whatever it held, is kept root's alone in"
judge $? "it says a copy of the configuration is kept, and that it holds what the file held"
out=$(runuser -u "$ACCOUNT" -- sh "$SETUP" status 2>&1)
says "is root's alone to read, so run status through sudo to see it"
judge $? "status run by $ACCOUNT says the record is root's alone, rather than misreading it"
# upgrade says whose configuration the helper is for before it acts,
# and takes --developer.
setup upgrade --programs "$P1" --developer "$ACCOUNT"
[ "$rc" = 0 ] && says "the git helper on, for the git configuration of $ACCOUNT"
judge $? "upgrade takes --developer and says whose configuration the helper is for"
# Any git still held opening the FIFO, as one an installer that followed the include
# runs would be, is let go, since a writer's open lets every waiting reader
# on; then a plain file in its place, so that nothing else can be held.
as_dev "timeout 5 sh -c ': > $H/work/held'"
as_dev "rm -f $H/work/held; : > $H/work/held"
setup uninstall
check "uninstall: exit 0" [ "$rc" = 0 ]
check "uninstall removed the daemon's answer sockets' folders, the SSH agent's and polkit's" sh -c '[ ! -e /run/guard-linux-agent ] && [ ! -e /run/guard-linux-polkit ]'
# The held file and the repository the cases made, the folder by find, whose -delete takes it depth first.
as_dev "rm -f $H/work/held; find $H/work/repo -delete"
as_found "the machine is as found"
cat "$SAVED/gitconfig" > "$GITCONFIG"

echo "== an install again keeps every setting it is not given"
setup install --programs "$P1" --no-git-helper --no-ssh-protection --no-ssh-agent --tripwire paused --tripwire-threshold 7 --tripwire-window-s 60 --traces off --log-level all
ks_flags="--tripwire paused --tripwire-threshold 7 --tripwire-window-s 60"
[ "$rc" = 0 ] && grep -q -F -e "$ks_flags" "$UNIT_FILE"
judge $? "install with settings that are not the usual ones: exit 0, the tripwire's in the unit"
ks_was=$(cat "$CONF")
out=$(sh "$SETUP" install --programs "$P1" --history off 2>&1)
rc=$?
shown "$out"
ks_new=$(printf '%s\n' "$ks_was" | diff - "$CONF" | sed -n 's/^[<>] //p' | tr '\n' ' ')
[ "$rc" = 0 ] && [ "$ks_new" = "history=told history=off " ] && grep -q -F -e "$ks_flags" "$UNIT_FILE" && systemctl is-active --quiet "$UNIT"
judge $? "one that gives --history off alone: exit 0, only that line of setup.conf changed: $ks_new"
says "Kept from before, and not the usual setting: " "--no-ssh-agent" "--tripwire paused" "--tripwire-threshold 7" "--traces off" "--log-level all"
judge $? "and it says which settings it kept that are not the usual ones"
ks_was=$(cat "$CONF")
out=$(sh "$SETUP" install --programs "$P1" --ssh-agent --no-ssh-agent 2>&1)
rc=$?
shown "$out"
[ "$rc" != 0 ] && says "ask for opposite things" && [ "$ks_was" = "$(cat "$CONF")" ]
judge $? "--ssh-agent with --no-ssh-agent: refused, nothing changed"
setup uninstall
check "uninstall: exit 0" [ "$rc" = 0 ]
setup install --programs "$P1" --no-git-helper --no-ssh-protection
[ "$rc" = 0 ] && grep -q -x tripwire=told "$CONF" && grep -q -x tripwire_threshold=5 "$CONF" && grep -q -x traces=refused "$CONF" && grep -q -x history=told "$CONF" && ! grep -q -x ssh_agent=no "$CONF" && ! grep -q -F -e "$ks_flags" "$UNIT_FILE" && says_none "Kept from before"
judge $? "an install after the uninstall has the usual settings again"
setup uninstall
check "uninstall again: exit 0" [ "$rc" = 0 ]
as_found "the machine is as found"

echo "== a way out: an install or upgrade that fails, and starts that fail"
# P2's guardd-linux, one that answers --help and never starts.
cat > "$P2/guardd-linux" << 'STAND_IN_DAEMON'
#!/bin/sh
case "$*" in
--help) exec /opt/guard-devcheck-programs/guardd-linux --help ;;
esac
echo "a stand-in that does not start" >&2
exit 1
STAND_IN_DAEMON
from_p2() {
	fp_how=$1
	shift
	out=$(sh "$P2/guard-setup.sh" "$fp_how" --programs "$P2" "$@" 2>&1)
	rc=$?
	shown "$out"
}
unit_is() { [ "$(systemctl is-active "$UNIT" 2> /dev/null) $(systemctl is-enabled "$UNIT" 2> /dev/null)" = "$1" ]; }
guard_says() { out=$(as_dev "/opt/guard/bin/guard status"); shown "$out"; }
from_p2 install $FOOTHOLDS_OFF --no-git-helper --no-ssh-protection
[ "$rc" = 1 ] && says "GUARD IS OFF: its services are stopped and disabled" "stopped and disabled $UNIT"
judge $? "a first install whose guardd-linux does not start: exit 1, saying that Guard is off"
# Stopped while a start was failing, it is left failed, which is stopped too.
off_now="$(systemctl is-active "$UNIT" 2> /dev/null) $(systemctl is-enabled "$UNIT" 2> /dev/null)"
case $off_now in
"inactive disabled" | "failed disabled") pass "its service is stopped and disabled" ;;
*) fail "its service is stopped and disabled: systemd says $off_now" ;;
esac
check "polkit's rule, which would refuse everyone, is gone" [ ! -e "$POLKIT_RULE" ]
check "no pin of Guard's BPF programs is left" [ ! -e /sys/fs/bpf/guard-linux ]
check "nothing is left in /run by it" [ -z "$(leftovers_now)" ]
guard_says
says "guardd-linux is not answering" "turned off, by hand or by an install that did not finish"
judge $? "guard status says that it is not running, and why"
setup install --programs "$P1" --no-git-helper --no-ssh-protection
[ "$rc" = 0 ] && unit_is "active enabled" && [ -e "$POLKIT_RULE" ]
judge $? "an install over it: exit 0, the service enabled and running, polkit's rule back"
check "and git is refused to a session" git_refused
from_p2 upgrade
[ "$rc" = 1 ] && says "the Guard that ran before is put back, and runs" && unit_is "active enabled" && cmp -s "$P1/guardd-linux" /opt/guard/bin/guardd-linux
judge $? "an upgrade whose guardd-linux does not start: exit 1, the one before put back and running"
check "and git is refused to a session as before" git_refused
check "nothing is left in /run by it" [ -z "$(leftovers_now)" ]

begun() { sed -n 's/^begun=//p' "$STARTS" 2> /dev/null; }
counts_none() { [ "$(begun)" = 0 ] && grep -q -x "started=$(systemctl show -p MainPID --value "$UNIT")" "$STARTS"; }
check "a daemon that guards counts no failed start, and says that it started" counts_none
mkdir -p "${DROPIN%/*}"
{
	echo "[Service]"
	echo "ExecStart="
	sed -n '/^ExecStart=/s/$/ --devcheck-no-such-flag/p' "$UNIT_FILE"
} > "$DROPIN"
systemctl daemon-reload
wo_since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart "$UNIT"
sleep 20
wo_n=$(begun)
[ "${wo_n:-0}" -ge 7 ] && [ "$wo_n" -le 12 ]
judge $? "starts that end before they guard are tried again, ever more slowly: ${wo_n:-none} in 20 s"
wo_lines=$(journalctl -q --no-pager -o cat -u "$UNIT" --since "$wo_since" | grep -c "5 starts in a row ended before Guard guarded anything")
check "the journal says once that they wait" [ "$wo_lines" = 1 ]
guard_says
says "times in a row before it guarded anything" "The last reason it gave: unknown argument" "devcheck-no-such-flag"
judge $? "guard status says how many failed, and why"
status_now
says "DOES NOT GUARD" "devcheck-no-such-flag"
judge $? "so does the setup script's status"
# As root itself: with sudo's names, it would write as the developer, whom
# root's folder refuses.
out=$(env -u SUDO_UID -u SUDO_GID /opt/guard/bin/guard diagnose --out "$SAVED/diagnose" 2>&1 && cat "$SAVED/diagnose/systemd.txt" 2>&1)
shown "$out"
says "guardd-linux does not guard." "times in a row"
judge $? "and guard diagnose, in systemd.txt"
systemctl stop "$UNIT"
guard_says
says "It was stopped" "times in a row before it guarded anything" && ! says "tries again by itself"
judge $? "stopped then, guard status says so, and not that it tries again"
for wo_f in versions.txt status.json coverage.json setup.txt decisions.txt systemd.txt journal.txt; do
	rm -f "$SAVED/diagnose/$wo_f"
done
[ ! -d "$SAVED/diagnose" ] || rmdir "$SAVED/diagnose"
rm -f "$DROPIN"
rmdir "${DROPIN%/*}"
systemctl daemon-reload
wo_from=$(date +%s)
out=$("$BIN_SETUP" restart 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ $(($(date +%s) - wo_from)) -lt 15 ] && counts_none
judge $? "with the cause gone, guard-setup restart starts it at once, and the count goes"
check "and git is refused to a session" git_refused

mv /opt/guard/bin/guardd-linux "$SAVED/daemon"
wo_was=$(systemctl show -p NRestarts --value "$UNIT")
systemctl kill -s KILL "$UNIT"
sleep 3
wo_state=$(systemctl is-active "$UNIT")
wo_n=$(($(systemctl show -p NRestarts --value "$UNIT") - wo_was))
[ "$wo_state" != active ] && [ "$wo_n" -le 1 ]
judge $? "with its program missing, it is not tried again and again: $wo_state, $wo_n restarts in 3 s"
guard_says
says "/opt/guard/bin/guardd-linux, is missing"
judge $? "and guard status says so"
mv "$SAVED/daemon" /opt/guard/bin/guardd-linux
systemctl reset-failed "$UNIT" 2> /dev/null
out=$("$BIN_SETUP" restart 2>&1)
rc=$?
shown "$out"
check "put back, it starts" [ "$rc" = 0 ]

# One that is alive but never says that it started, as a slow one is.
cat > "$P2/guardd-linux" << 'STAND_IN_DAEMON'
#!/bin/sh
case "$*" in
--help) exec /opt/guard-devcheck-programs/guardd-linux --help ;;
esac
exec sleep 900
STAND_IN_DAEMON
from_p2 upgrade
[ "$rc" = 1 ] && says "is alive and STILL STARTING, so it is left to go on" && cmp -s "$P2/guardd-linux" /opt/guard/bin/guardd-linux && unit_is "active enabled"
judge $? "an upgrade whose guardd-linux is slow: exit 1, the new one left to start, and said"
setup upgrade --programs "$P1"
[ "$rc" = 0 ] && counts_none
judge $? "an upgrade over it: exit 0, and guardd-linux says that it started"

# The recovery page's own commands.
systemctl disable --now guardd-linux > /dev/null 2>&1
check "systemctl disable --now guardd-linux turns it off" unit_is "inactive disabled"
systemctl enable guardd-linux > /dev/null 2>&1
out=$("$BIN_SETUP" restart 2>&1)
shown "$out"
check "enabled and restarted, it is on" unit_is "active enabled"
check "and git is refused to a session" git_refused

# An uninstall straight after a start that ended before it guarded, which
# leaves what stood in for guardd-linux running.
mkdir -p "${DROPIN%/*}"
printf '[Service]\nExecStart=\nExecStart=/bin/sleep 5\nRestart=no\n' > "$DROPIN"
systemctl daemon-reload
out=$("$BIN_SETUP" restart 2>&1)
rc=$?
shown "$out"
[ "$rc" = 1 ] && systemctl is-active --quiet "${STAND_IN##*/}"
judge $? "a start that ends before it guards: exit 1, and what stood in for it goes on"
rm -f "$DROPIN"
rmdir "${DROPIN%/*}"
systemctl daemon-reload
setup uninstall
[ "$rc" = 0 ] && says "stopped ${STAND_IN##*/}" "left: none" && ! systemctl is-active --quiet "${STAND_IN##*/}" && as_dev "cat $H/.git-credentials" | grep -q -x -F -- "$GIT_DECOY"
judge $? "uninstall: what stood in is stopped, left: none, and the account reads its own file"
as_found "the machine is as found"

echo "== guard set: each setting changed, on an install as the package leaves it"
install -d -m 0755 -o root -g root "$LIB"
install -m 0755 -o root -g root "$DAEMON_SRC" "$GUARD_SRC" "$SSH_AGENT_SRC" "$SETUP_SRC" "$HELPER_SRC" "$DNS_SRC" "$ANALYSE_SRC" "$LIB/"
install -m 0644 -o root -g root "$SRC/packaging/linux/guard-analyse.service" "$LIB/"
out=$(GUARD_PACKAGE_RECORD=yes sh "$LIB/guard-setup.sh" install --programs "$LIB" --developer "$ACCOUNT" --remote-sessions off --exposed-sessions off 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && [ -f "$PACKAGE_RECORD" ] && systemctl is-active --quiet "$UNIT"
judge $? "the install as the package makes it: exit 0, and Guard runs"
# guard set as the account runs it through sudo.
guard_set() {
	out=$(env SUDO_UID="$home_uid" SUDO_USER="$ACCOUNT" /opt/guard/bin/guard set "$@" 2>&1)
	rc=$?
	shown "$out"
}
gs_same() { [ "$gs_was" = "$(cat "$CONF")" ] && [ "$gs_pid" = "$(main_pid)" ]; }
gs_was=$(cat "$CONF")
# A session that reads a credential over and over while every setting changes;
# it ends with the account's other processes.
runuser -u "$ACCOUNT" -- "$AGENT" -c "while :; do if cat $H/.git-credentials > /dev/null 2>&1; then echo read; else echo refused; fi; sleep 0.02; done" > "$SAVED/set-reads" 2>&1 &
gs_loop=$!
# The first value of each setting is the one installed, so it is set last.
for gs_name in $(awk -F '\t' '$1 == "linux" && !seen[$2]++ { print $2 }' "$SETTINGS"); do
	for gs_row in $(awk -F '\t' -v n="$gs_name" '$1 == "linux" && $2 == n { row = $3 ":" $5 "=" $6; if (first == "") first = row; else print row } END { print first }' "$SETTINGS"); do
		gs_value=${gs_row%%:*}
		gs_line=$(printf '%s\n' "${gs_row#*:}" | sed "s/=UID\$/=$home_uid/")
		guard_set "$gs_name" "$gs_value"
		[ "$rc" = 0 ] && says "$gs_name is $gs_value now, and every other setting is kept" "To undo it: sudo guard set $gs_name " && grep -q -x -F -- "$gs_line" "$CONF" &&
			as_dev "/opt/guard/bin/guard get $gs_name --json" | grep -q -F "\"value\":\"$gs_value\",\"usual\"" && systemctl is-active --quiet "$UNIT"
		judge $? "guard set $gs_name $gs_value: recorded, shown by guard get, and Guard runs"
	done
done
check "with each back at its first value, setup.conf is as it was installed" [ "$gs_was" = "$(cat "$CONF")" ]
guard_set records told
[ "$rc" = 0 ] && says "records: refused now, told after this." "This lowers your protection." "To undo it: sudo guard set records refused"
judge $? "a change that protects less says so, and how to undo it"
guard_set records refused
gs_pid=$(main_pid)
guard_set records refused
[ "$rc" = 0 ] && says "records is refused already, so nothing has changed." && gs_same
judge $? "the same value again: said, with nothing changed and no restart"
out=$(as_dev "/opt/guard/bin/guard set records off")
shown "$out"
says "records: refused now, off after this." "Run: sudo guard set records off" && gs_same
judge $? "without an administrator's rights: what to type, with nothing changed"
out=$(in_session "/opt/guard/bin/guard set records off")
shown "$out"
says "does not change its guards from inside an agent session" && says_none "records" && gs_same
judge $? "from a session, as its account: refused, with no setting named"
out=$(as_root_session "/opt/guard/bin/guard set records off")
shown "$out"
says "does not change its guards from inside an agent session" && says_none "records" && gs_same
judge $? "from a session, as root: refused the same"
out=$(as_root_session "$BIN_SETUP set records off")
shown "$out"
says "changes no setting from inside a session" && gs_same
judge $? "from a session, as root, by guard-setup itself: refused, with nothing changed"
out=$(runuser -u "$ACCOUNT" -- env npm_lifecycle_event=postinstall /bin/sh -c "/opt/guard/bin/guard set records off; true" 2>&1)
shown "$out"
says "does not change its guards from inside an agent session" && says_none "records" && gs_same
judge $? "from an install script, as its account: refused, with no setting named"
out=$(env npm_lifecycle_event=postinstall /bin/sh -c "/opt/guard/bin/guard set records off; true" 2>&1)
shown "$out"
says "does not change its guards from inside an agent session" && says_none "records" && gs_same
judge $? "from an install script, as root: refused the same"
out=$(env npm_lifecycle_event=postinstall /bin/sh -c "$BIN_SETUP set records off; true" 2>&1)
shown "$out"
says "changes no setting from inside a session" && gs_same
judge $? "from an install script, as root, by guard-setup itself: refused, with nothing changed"
# gs_reads WORD: how many of the session's reads were let through, read, or
# refused. gs_covered: none was let through since gs_let, and some were refused.
gs_reads() { grep -c -x "$1" "$SAVED/set-reads"; }
gs_from() { gs_let=$(gs_reads read) gs_kept=$(gs_reads refused); }
gs_covered() { [ "$(gs_reads read)" = "$gs_let" ] && [ "$(gs_reads refused)" -gt "$gs_kept" ]; }
# A guardd-linux that does not start with one value, and does with the others.
gs_from
mkdir -p "${DROPIN%/*}"
printf '[Service]\nExecStartPre=/bin/sh -c %s\n' "'! grep -q -e \"--tripwire paused\" $UNIT_FILE'" > "$DROPIN"
systemctl daemon-reload
guard_set searching paused
[ "$rc" = 1 ] && says "searching was not changed: Guard did not start with it. What it was before is back, and Guard runs." && [ "$gs_was" = "$(cat "$CONF")" ] && unit_is "active enabled"
judge $? "a value Guard does not start with: the one before is back, Guard runs, and both are said"
check "and git is refused to a session" git_refused
check "and no read of a credential was let through while it failed" gs_covered
# One that hangs with that value, until systemd gives it up.
gs_from
printf '[Service]\nExecStartPre=/bin/sh -c %s\n' "'! grep -q -e \"--tripwire paused\" $UNIT_FILE || exec sleep 900'" > "$DROPIN"
systemctl daemon-reload
gs_began=$(cut -d. -f1 /proc/uptime)
guard_set searching paused
gs_took=$(($(cut -d. -f1 /proc/uptime) - gs_began))
[ "$rc" = 1 ] && says "searching was not changed: Guard did not start with it. What it was before is back, and Guard runs." && [ "$gs_was" = "$(cat "$CONF")" ] && unit_is "active enabled" && [ "$gs_took" -gt 30 ]
judge $? "a value Guard hangs with, for $gs_took s: the one before is back, Guard runs, and both are said"
check "and no read of a credential was let through while it hung" gs_covered
rm -f "$DROPIN"
rmdir "${DROPIN%/*}"
systemctl daemon-reload
# A link in the place of the unit that stands in: guard-setup does not write
# over it.
gs_pid=$(main_pid)
ln -s /dev/null "$STAND_IN"
guard_set searching paused
[ "$rc" = 1 ] && says "searching was not changed: Guard could not keep your files protected while it restarts, so it did not restart." "install Guard again with --tripwire paused" && gs_same
judge $? "with nothing to stand in for guardd-linux: nothing changed, and no restart"
rm -f "$STAND_IN"
systemctl daemon-reload
pkill -KILL -u "$ACCOUNT" 2> /dev/null
wait "$gs_loop" 2> /dev/null
gs_read=$(grep -c -x read "$SAVED/set-reads")
gs_refused=$(grep -c -x refused "$SAVED/set-reads")
[ "$gs_read" = 0 ] && [ "$gs_refused" -gt 500 ]
judge $? "no moment without protection: of a session's reads of a credential all the while, $gs_read let through and $gs_refused refused"
out=$(sh "$LIB/guard-setup.sh" uninstall 2>&1)
rc=$?
shown "$out"
[ "$rc" = 0 ] && says "left: none"
judge $? "uninstall: exit 0, left: none"
package_gone
as_found "the machine is as found"

echo "== guard set on an install from a folder, which has no second copy of its programs"
out=$(SUDO_USER=$ACCOUNT SUDO_UID=$home_uid sh "$SETUP" install --programs "$P1" --no-ssh-protection --remote-sessions told --exposed-sessions off --network off 2>&1)
rc=$?
shown "$out"
check "install from a folder, every SSH login a session: exit 0" [ "$rc" = 0 ]
gs_was=$(cat "$CONF")
mkdir -p "${DROPIN%/*}"
printf '[Service]\nExecStartPre=/bin/sh -c %s\n' "'grep -q -e \"--git-helper\" $UNIT_FILE'" > "$DROPIN"
systemctl daemon-reload
guard_set git-login own
rm -f "$DROPIN"
rmdir "${DROPIN%/*}"
systemctl daemon-reload
[ "$rc" = 1 ] && says "git-login was not changed: Guard did not start with it. What it was before is back, and Guard runs." && [ "$gs_was" = "$(cat "$CONF")" ] && unit_is "active enabled"
judge $? "git's login helper, whose program the change had taken away: the value before is back, and Guard runs"
[ "$(stat -c '%U %G %a' "$HELPER")" = "root $HELPER_GROUP 2755" ] && cmp -s "$HELPER_SRC" "$HELPER"
judge $? "its program is back, root's and set-group-ID to its group"
out=$(in_session "$FILL")
check "and a session's git credential fill gets the stand-in through it" sh -c 'printf "%s\n" "$1" | grep -q -x -F -- "$2"' _ "$out" "$GIT_SAID"
guard_set records told
gs_undo=$(printf '%s\n' "$out" | sed -n 's/.*To undo it: sudo guard set \([a-z-]* [a-z]*\).*/\1/p')
[ "$rc" = 0 ] && [ "$gs_undo" = "records refused" ] && guard_set ${gs_undo% *} ${gs_undo#* } && [ "$rc" = 0 ] && [ "$gs_was" = "$(cat "$CONF")" ]
judge $? "a change undone by the words it printed: setup.conf is as it was"
# A login over SSH, with a key made for this check alone. Root has none there:
# sudo is refused to such a login.
ssh-keygen -q -t ed25519 -N "" -f "$SAVED/ssh-key"
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$H/.ssh"
install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$SAVED/ssh-key.pub" "$H/.ssh/authorized_keys"
gs_pid=$(main_pid)
out=$(timeout 60 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -o ConnectTimeout=20 -i "$SAVED/ssh-key" "$ACCOUNT@127.0.0.1" "/opt/guard/bin/guard set records off; $BIN_SETUP set records off; echo setup-rc=\$?" < /dev/null 2>&1)
shown "$out"
says "does not change its guards from inside a session an SSH login started" "setup-rc=1" && says_none "records:" && gs_same
judge $? "from an SSH login, by guard and by guard-setup itself: refused, with nothing changed"
pkill -KILL -u "$ACCOUNT" 2> /dev/null
setup uninstall
[ "$rc" = 0 ] && says "left: none"
judge $? "uninstall: exit 0, left: none"
as_found "the machine is as found"

echo "== putting back what the check made"
put_back
left=""
for p in "$H" "$P1" "$P2" "$BAD" "$SAVED" "$TARGET" "$MARKER" "$ZZZ" "$STRAY" "$LIB" "${PACKAGE_RECORD%/*}" "$STAND_IN" /opt/guard /etc/guard-linux "$UNIT_FILE"; do
	if [ -e "$p" ] || [ -L "$p" ]; then left="$left $p"; fi
done
! id "$ACCOUNT" > /dev/null 2>&1 && [ -z "$left" ]
judge $? "the account, its home and the check's own files are gone${left:+; left:$left}"

echo "devinstall-check: $fails failed"
[ "$fails" = 0 ]
