#!/bin/sh
# The guard command and its notifier on Linux.
# Runs as root inside the Ubuntu VM linux-spike, never on a physical
# machine, with guardd-linux and guard built at $SRC/target/release. It
# installs Guard with packaging/linux/guard-setup.sh, without --bind-tools,
# and acts as two disposable accounts it makes and deletes, gcli1 and
# gcli2, each holding stand-in decoys only, a stand-in Claude Code (a copy
# of /bin/dash at Claude Code's native path) and stand-in npm install
# scripts. It checks:
#   - the install: the report socket, open to every account in a folder of
#     root's; the guard command on the PATH; the notifier's user unit,
#     enabled for every account; guardd-linux offering the socket;
#   - guard log: each account shown its own sessions' blocks and no other
#     account's, with no sudo, in the Mac's words and offering guard
#     allow; --json, --words, --sessions and --session; a session shown only
#     its own; root shown every account's, with each session's start read
#     from the decision log, a file of root's alone, and the journal holding
#     no record and naming no decoy; --findings saying no analyser runs;
#   - guard why: just after the install root is not told that nothing was
#     refused, and ten quiet minutes later it is, while an account of its own
#     is sent to sudo guard why; an account shown its agent's refusal, with the
#     path and a guard allow line, which run as printed lets that session read,
#     until guard revoke; a session shown its own refusals alone;
#   - guard ran: a stand-in package's install script found by the name it gave,
#     with its refusal; a version with no record answered with what Guard
#     cannot say; each answer ending that it is no all-clear; and root's alone;
#   - guard allow, revoke, pause and resume: one session let read one file
#     and no more, by its own second stage as root, and nothing let write,
#     nor a script or an SSH key read; both over when they should be;
#   - R-014's one new ending: 30 of the account's files that an agent renames to
#     one more ending, told once in the account's guard log, and 30 it renames
#     from .js to .ts, not told;
#   - the agents' hooks: each installed as root's, a session's own hook told
#     why its call was refused and no more, and both removed;
#   - guard status and guard coverage, and every command with no meaning on
#     Linux saying so; the rows and the status line of what Guard's BPF
#     programs and the marks hold, read with the programs loaded, as the
#     installer runs guardd-linux, and again with --outside off, through a
#     drop-in for the unit that is removed after;
#   - the report socket held by an agent and by scripts it runs, each a session
#     of its own, as far as they may: the developer's guard status answered
#     every time, and another agent's too;
#   - the notifier on a private session bus, against a stand-in
#     notification service that dbus-python serves when it is installed,
#     with dbus-monitor recording each call: the Mac's words, one per
#     session and file, at most 6 in a minute and the rest summed; the fault
#     notices when guardd-linux stops and comes back; with no bus, nothing
#     posted and the notifier still running; and the user unit not started
#     where no desktop session runs;
#   - install run again changing nothing, and uninstall leaving nothing, the
#     notifier ending once its program is gone.
# Every line of a result starts pass: or FAIL:; the last says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-cli-check}
PROGRAMS=/opt/guard-cli-check-programs
BUSDIR=/tmp/guard-cli-bus
NOBUS=/tmp/guard-cli-nobus
UNIT=guardd-linux.service
# The drop-in that runs the installer's guardd-linux with --outside off,
# for the coverage cases with Guard's BPF programs off.
DROPIN_DIR=/etc/systemd/system/$UNIT.d
DROPIN=$DROPIN_DIR/cli-check-outside-off.conf
NOTIFY_UNIT=guard-notify.service
# The drop-in for R-033's two programs' settings, taken away by clean.
drop_reach() {
	[ -f "$DROPIN_DIR/cli-check-reach.conf" ] || return 0
	rm -f "$DROPIN_DIR/cli-check-reach.conf"
	rmdir "$DROPIN_DIR" 2> /dev/null
	systemctl daemon-reload
}
SOCKET=/run/guard/guardd.sock
GUARD=/usr/local/bin/guard
CLAUDE_HOOK=/etc/claude-code/managed-settings.d/50-guard.json
CODEX_HOOK=/etc/codex/requirements.toml
DLOG=/var/lib/guard-linux/decisions.jsonl
# guard-setup.sh's own names for the folder DLOG is in and the record of
# held files there, which its uninstall always removes, whoever's install
# made the folder.
HELD_DIR=/var/lib/guard-linux
HELD=$HELD_DIR/held
pass=0
fail=0
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
# has FILE TEXT: FILE holds TEXT.
has() { grep -qF -- "$2" "$1"; }
# expect DESCRIPTION FILE TEXT, and expect_not.
expect() {
	if has "$2" "$3"; then ok "$1"; else bad "$1: no $3 in $2"; fi
}
# expect_line DESCRIPTION FILE START WORD...: a line of FILE begins START
# and holds every WORD, wherever in it, so that a rewording of the rest of
# the line does not fail the case, only a change of its substance.
expect_line() {
	el_d=$1
	el_f=$2
	el_s=$3
	shift 3
	el_l=$(awk -v s="$el_s" 'index($0, s) == 1' "$el_f" 2> /dev/null)
	for el_w in "$@"; do
		el_l=$(printf '%s\n' "$el_l" | grep -F -- "$el_w")
	done
	if [ -n "$el_l" ]; then ok "$el_d"; else bad "$el_d: no line of $el_f begins $el_s and holds $*"; fi
}
expect_not() {
	if has "$2" "$3"; then bad "$1: $3 in $2"; else ok "$1"; fi
}
as_user() {
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
agent_of() { echo "/home/$1/.local/share/claude/versions/0.0.0-stand-in"; }
# wait_for FILE TEXT SECONDS: whether FILE holds TEXT within SECONDS.
wait_for() {
	wf_i=0
	while [ "$wf_i" -lt "$(($3 * 10))" ]; do
		[ -f "$1" ] && has "$1" "$2" && return 0
		sleep 0.1
		wf_i=$((wf_i + 1))
	done
	return 1
}
# holding FILE: how many holders of the report socket (report-hold.py) say in
# FILE that they were refused more places.
holding() { grep -c '^holding$' "$1"; }
# answered FILE: whether FILE is guard status as a guardd-linux that answered
# gives it.
answered() { has "$1" "Guard is running and enforcing (guardd-linux pid " && ! has "$1" "refused to answer"; }
# as_script FILE: whether FILE is guard status as a package's install script is
# given it.
as_script() { answered "$1" && has "$1" "This command runs inside a session started by a package's install script ("; }
# all_one_share FILE: whether every refusal the holders were given for want of
# a place was for their agent's own share.
all_one_share() { has "$1" ": too many clients of this session (" && ! grep '^refused [0-9]*: too many clients' "$1" | grep -q -v -F ': too many clients of this session ('; }
# What the decision log's folder holds, each entry's mode, owner, size and
# digest, or that it is absent; without held, held.new, held.failed or the
# tripwire's jsonl files, which guard-setup.sh's uninstall always removes
# regardless of whose install made the folder, so they are checked absent
# on their own below rather than held to whatever a sibling check or an
# earlier run left there.
dlog_dir() {
	dd_d=$(dirname "$DLOG")
	if [ -d "$dd_d" ]; then
		find "$dd_d" ! \( -name held -o -name held.new -o -name held.failed -o -name tripwire.jsonl -o -name tripwire.jsonl.new \) -printf '%M %u %g %s %p\n' | sort
		find "$dd_d" ! \( -name held -o -name held.new -o -name held.failed -o -name tripwire.jsonl -o -name tripwire.jsonl.new \) -type f -exec sha256sum {} + | sort
	else
		echo "absent"
	fi
}
# first_session FILE: the first block's session in guard log --json output.
first_session() { grep -o '"session":"[^"]*"' "$1" | head -n 1 | cut -d'"' -f4; }
# wait_serving: whether guardd-linux's current run says, within 30 seconds,
# that it serves the report socket, which it does once its start is done.
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		ws_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$ws_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ws_inv" 2> /dev/null | grep -q -F "report socket at $SOCKET"; then
			return 0
		fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	# Said, so that a daemon that never ran is not mistaken for a slow one: the
	# unit's state, how often it was started and the status it last ended
	# with, which is 2 where it refused its own arguments.
	echo "note: $UNIT did not say it serves $SOCKET within 30 seconds: $(systemctl show -p ActiveState -p SubState -p Result -p ExecMainStatus -p NRestarts "$UNIT" 2> /dev/null | tr '\n' ' ')"
	return 1
}
# drop_outside_off: the drop-in taken away, if this check left it.
drop_outside_off() {
	[ -f "$DROPIN" ] || return 0
	rm -f "$DROPIN"
	rmdir "$DROPIN_DIR" 2> /dev/null
	systemctl daemon-reload
}
# The drop-in that runs the installer's guardd-linux with --network on, for
# the network layer's cases; this check does not start guard-dns, so its
# forwarder of names is never up here, and the layer's
# names group stays unloaded.
DROPIN_NET=$DROPIN_DIR/cli-check-network-on.conf
drop_network_on() {
	[ -f "$DROPIN_NET" ] || return 0
	rm -f "$DROPIN_NET"
	rmdir "$DROPIN_DIR" 2> /dev/null
	systemctl daemon-reload
}

stop_helpers() {
	for sh_u in gcli1 gcli2; do
		id "$sh_u" > /dev/null 2>&1 || continue
		pkill -u "$sh_u" -f 'guard notify' 2> /dev/null
		pkill -u "$sh_u" -f 'standin-notifications.py' 2> /dev/null
		pkill -u "$sh_u" dbus-monitor 2> /dev/null
		pkill -u "$sh_u" dbus-daemon 2> /dev/null
	done
}
clean() {
	stop_helpers
	drop_outside_off
	drop_network_on
	drop_reach
	for cl_u in gcli1 gcli2; do
		id "$cl_u" > /dev/null 2>&1 || continue
		loginctl disable-linger "$cl_u" 2> /dev/null
		loginctl terminate-user "$cl_u" 2> /dev/null
		sleep 1
		pkill -u "$cl_u" 2> /dev/null
		userdel -r "$cl_u" > /dev/null 2>&1
	done
	for cl_d in "$BUSDIR" "$NOBUS"; do
		[ -d "$cl_d" ] || continue
		rm -f "$cl_d"/*
		rmdir "$cl_d"
	done
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
	# The stand-in notification service's script, put in /tmp for gcli1 to run.
	rm -f /tmp/guard-cli-standin.py
	rm -f /tmp/guard-cli-hold.py
}

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
for u in gcli1 gcli2; do
	useradd -m -s /bin/bash "$u" || {
		echo "FAIL: cannot make $u"
		exit 1
	}
	h=/home/$u
	install -d -m 0700 -o "$u" -g "$u" "$h/.aws" "$h/.local" "$h/.local/share" "$h/.local/share/claude" "$h/.local/share/claude/versions"
	printf '[default]\naws_access_key_id = STAND-IN-%s\naws_secret_access_key = stand-in-not-a-key\n' "$u" > "$h/.aws/credentials"
	printf '//registry.npmjs.org/:_authToken=stand-in-%s\n' "$u" > "$h/.npmrc"
	chown "$u:$u" "$h/.aws/credentials" "$h/.npmrc"
	chmod 600 "$h/.aws/credentials" "$h/.npmrc"
	install -m 0755 -o "$u" -g "$u" /bin/dash "$(agent_of "$u")"
done
UID1=$(id -u gcli1)
UID2=$(id -u gcli2)

# ---- install ----
echo "== install"
# systemd's user unit folder as found, to be left so by uninstall; and the
# decision log's folder, which may hold other parts of Guard's files.
find /etc/systemd/user -printf '%M %u %g %p\n' 2> /dev/null | sort > "$OUT/user-units-before.txt"
dlog_dir > "$OUT/decision-dir-before.txt"
# Without Guard's SSH agent, which is on by default and has checks of its
# own (daemon-check.sh sshagent, sshagent-install-check.sh): this check
# is of the guard command and its notifier.
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off > "$OUT/install.log" 2>&1
rc=$?
if [ "$rc" = 0 ]; then ok "install exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install.log")"; fi
expect "install says each account sees its own blocks" "$OUT/install.log" "show each account its own sessions' blocks, with no sudo, through $SOCKET"
expect "install enables the notifier for every account" "$OUT/install.log" "enabled $NOTIFY_UNIT for every account"
if [ -S "$SOCKET" ] && [ "$(stat -c '%a %u' "$SOCKET")" = "666 0" ] && [ "$(stat -c '%a %u' "$(dirname "$SOCKET")")" = "755 0" ]; then
	ok "the report socket is root's, mode 666, in a folder of root's, mode 755"
else
	bad "the report socket: $(stat -c '%a %u %F' "$SOCKET" "$(dirname "$SOCKET")" 2>&1 | tr '\n' ' ')"
fi
if [ -L "$GUARD" ] && [ "$(readlink "$GUARD")" = /opt/guard/bin/guard ]; then ok "guard is on the PATH, a link to /opt/guard/bin/guard"; else bad "no $GUARD link"; fi
if grep -q -- "--report-socket $SOCKET" "/etc/systemd/system/$UNIT"; then ok "guardd-linux offers the report socket"; else bad "the unit has no --report-socket"; fi
if grep -q -- "--decision-log $DLOG" "/etc/systemd/system/$UNIT"; then ok "guardd-linux is given its decision log"; else bad "the unit has no --decision-log"; fi
if [ -f "/etc/systemd/user/$NOTIFY_UNIT" ] && [ -L "/etc/systemd/user/graphical-session.target.wants/$NOTIFY_UNIT" ]; then
	ok "the notifier's user unit is installed and enabled for every account's desktop session"
else
	bad "the notifier's user unit is not installed or not enabled"
fi
cp "/etc/systemd/user/$NOTIFY_UNIT" "$OUT/guard-notify.service"
expect "the notifier is started again however it ends" "$OUT/guard-notify.service" "Restart=always"
# The daemon's start lines, kept, and waited for.
start_said() {
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")" > "$OUT/daemon-start.log" 2>&1
	has "$OUT/daemon-start.log" "report socket at $SOCKET" &&
		has "$OUT/daemon-start.log" "decision log at $DLOG: each record is written there, root's alone, and none to the journal"
}
journal_wait start_said
expect "guardd-linux says it serves the report socket" "$OUT/daemon-start.log" "report socket at $SOCKET"
expect "guardd-linux says its records go to the decision log alone" "$OUT/daemon-start.log" "decision log at $DLOG: each record is written there, root's alone, and none to the journal"

# ---- guard why, with nothing refused ----
echo "== guard why with nothing refused, after ten quiet minutes"
CLEARED="Guard refused nothing in the last 10 minutes."
"$GUARD" why > "$OUT/why-start.txt" 2>&1
if has "$OUT/why-start.txt" "Guard started at " && ! has "$OUT/why-start.txt" "$CLEARED"; then
	ok "just started, guard why does not tell root that nothing was refused, and says why"
else
	bad "guard why, just started, as root: $(cat "$OUT/why-start.txt")"
fi
sleep 610
"$GUARD" why > "$OUT/why-quiet-root.txt" 2>&1
if has "$OUT/why-quiet-root.txt" "$CLEARED If what you ran failed in that time, no refusal of Guard's caused it."; then
	ok "after ten minutes guard why tells root that Guard refused nothing in them"
else
	bad "guard why, nothing refused, as root: $(cat "$OUT/why-quiet-root.txt")"
fi
as_user gcli1 "$GUARD" why > "$OUT/why-quiet.txt" 2>&1
expect "guard why tells gcli1 how to look further" "$OUT/why-quiet.txt" "To check everything: sudo guard why"
expect_not "and does not tell it that nothing was refused" "$OUT/why-quiet.txt" "$CLEARED"

# ---- blocks ----
echo "== blocks, as each account"
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials' > "$OUT/agent1.out" 2>&1
expect "gcli1's stand-in agent is refused its AWS decoy" "$OUT/agent1.out" "Operation not permitted"
as_user gcli2 "$(agent_of gcli2)" -c 'cat ~/.npmrc' > "$OUT/agent2.out" 2>&1
expect "gcli2's stand-in agent is refused its npm decoy" "$OUT/agent2.out" "Operation not permitted"
as_user gcli1 env npm_lifecycle_event=postinstall /bin/sh -c 'cat ~/.npmrc' > "$OUT/script1.out" 2>&1
expect "gcli1's stand-in install script is refused its npm decoy" "$OUT/script1.out" "Operation not permitted"
as_user gcli1 cat /home/gcli1/.aws/credentials > "$OUT/own1.out" 2>&1
expect "gcli1 reads its own decoy outside any session" "$OUT/own1.out" "STAND-IN-gcli1"
sleep 1

# ---- the decision log, root's alone, and the journal ----
echo "== the decision log and the journal"
if [ "$(stat -c '%a %u %F' "$DLOG" 2> /dev/null)" = "600 0 regular file" ] && [ "$(stat -c '%a %u' "$(dirname "$DLOG")" 2> /dev/null)" = "700 0" ]; then
	ok "the decision log is root's, mode 600, in a folder of root's, mode 700"
else
	bad "the decision log: $(stat -c '%a %u %F' "$DLOG" "$(dirname "$DLOG")" 2>&1 | tr '\n' ' ')"
fi
if grep -F '"rule":"R-001"' "$DLOG" 2> /dev/null | grep -q -F '"path":"/home/gcli1/.aws/credentials"'; then
	ok "the decision log holds gcli1's refused read"
else
	bad "no record of gcli1's refused read in $DLOG"
fi
if grep -F '"agent":null' "$DLOG" 2> /dev/null | grep -q -F '"path":"/home/gcli1/.aws/credentials"'; then
	ok "the decision log holds gcli1's own read outside any session"
else
	bad "no record of gcli1's own read in $DLOG"
fi
# Lines that should not be there: the journal synced, then read once, never
# waited for (journal-wait.sh).
journal_sync
inv=$(systemctl show -p InvocationID --value "$UNIT")
journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/daemon-journal.log" 2>&1
if [ -s "$OUT/daemon-journal.log" ] && ! grep -q '^{' "$OUT/daemon-journal.log"; then
	ok "the journal has guardd-linux's lines in words and no decision record"
else
	bad "the journal: $(grep -c '^{' "$OUT/daemon-journal.log") records in $(wc -l < "$OUT/daemon-journal.log") lines"
fi
expect_not "the journal names no file a session or the developer opened" "$OUT/daemon-journal.log" ".aws/credentials"
expect_not "nor the npm decoy" "$OUT/daemon-journal.log" ".npmrc"
expect_not "nor the program refused" "$OUT/daemon-journal.log" "/usr/bin/cat"

as_user gcli1 "$GUARD" log > "$OUT/log1.txt" 2>&1
expect "gcli1's guard log names its agent's block in the Mac's words" "$OUT/log1.txt" "Stopped “cat” from reading “~/.aws/credentials” (AWS credentials, rule R-001). Started by Claude Code, session "
expect "gcli1's guard log names its install script's block" "$OUT/log1.txt" "Started by a package's install script, session "
expect_not "gcli1 is shown none of gcli2's blocks" "$OUT/log1.txt" "/home/gcli2"
expect "guard log offers the exception for the latest block that may have one" "$OUT/log1.txt" "To let the latest one through for 8 hours: guard allow ~/.aws/credentials --tool cat"
as_user gcli2 "$GUARD" log > "$OUT/log2.txt" 2>&1
expect "gcli2's guard log names its own block" "$OUT/log2.txt" "Stopped “cat” from reading “~/.npmrc” (npm token file, rule R-003). Started by Claude Code"
expect_not "gcli2 is shown none of gcli1's blocks" "$OUT/log2.txt" "AWS credentials"
as_user gcli1 "$GUARD" log --json > "$OUT/log1.jsonl" 2>&1
# runuser sets no login user, so each block's auid is unset here; the
# account is known by the process's effective user.
if [ -s "$OUT/log1.jsonl" ] && ! grep -v "\"euid\":$UID1," "$OUT/log1.jsonl" | grep -q .; then
	ok "every block gcli1 is given is of a process that runs as gcli1"
else
	bad "gcli1's --json blocks: $(head -c 400 "$OUT/log1.jsonl")"
fi
as_user gcli1 "$GUARD" log --json --words > "$OUT/log1-words.jsonl" 2>&1
expect "--words gives the notification's words" "$OUT/log1-words.jsonl" '"title":"Claude Code was stopped reading your AWS credentials"'
expect "--words offers the agent's block an exception" "$OUT/log1-words.jsonl" '"allow_hint":"guard allow ~/.aws/credentials --tool cat"'
expect "--words offers the script's none, saying why" "$OUT/log1-words.jsonl" "Guard never offers an exception to a package's install or build script"
S1=$(first_session "$OUT/log1.jsonl")
if [ -n "$S1" ] && grep -F '"event":"notify_session_end"' "$DLOG" | grep -q -F "\"agent\":{\"kind\":\"claude_code\",\"session\":\"$S1\""; then ok "the decision log says that its agent's session ended"; else bad "no record of the end of ${S1:-the session} in $DLOG"; fi
as_user gcli1 "$GUARD" log --sessions > "$OUT/sessions1.txt" 2>&1
expect "gcli1's guard log --sessions lists its agent's session" "$OUT/sessions1.txt" "$S1  Claude Code"
expect "gcli1's listing says the journal adds the rest, to root" "$OUT/sessions1.txt" "sudo guard log --sessions adds them"
as_user gcli1 "$GUARD" log --session "$S1" > "$OUT/session1.txt" 2>&1
expect "gcli1's guard log --session shows the block" "$OUT/session1.txt" "Stopped “cat” from reading “~/.aws/credentials”"
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials 2> /dev/null; guard log --json; guard status' > "$OUT/inside.txt" 2>&1
S_IN=$(sed -n 's/^This command runs inside a session started by Claude Code (\(.*\)), so it is shown only.*/\1/p' "$OUT/inside.txt")
if [ -n "$S_IN" ] && [ "$S_IN" != "$S1" ] && ! grep -o '"session":"[^"]*"' "$OUT/inside.txt" | grep -v -F "\"session\":\"$S_IN\"" | grep -q .; then
	ok "inside a session, guard is shown that session's blocks alone ($S_IN)"
else
	bad "inside a session: $(head -c 600 "$OUT/inside.txt")"
fi
as_user gcli1 "$GUARD" why > "$OUT/why1.txt" 2>&1
expect "gcli1's guard why shows its agent's refusal, with the path" "$OUT/why1.txt" "Stopped “cat” from reading “~/.aws/credentials” (AWS credentials, rule R-001). Started by Claude Code, session "
expect_not "and none of gcli2's" "$OUT/why1.txt" "/home/gcli2"
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials 2> /dev/null; guard why --json; guard status' > "$OUT/why-inside.txt" 2>&1
S_WHY=$(sed -n 's/^This command runs inside a session started by Claude Code (\(.*\)), so it is shown only.*/\1/p' "$OUT/why-inside.txt")
if [ -n "$S_WHY" ] && has "$OUT/why-inside.txt" "\"session\":\"$S_WHY\"" && ! grep -o '"session":"[^"]*"' "$OUT/why-inside.txt" | grep -v -F "\"session\":\"$S_WHY\"" | grep -q .; then
	ok "inside a session, guard why shows that session's refusals alone ($S_WHY)"
else
	bad "guard why inside a session: $(head -c 600 "$OUT/why-inside.txt")"
fi
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials 2> /dev/null; guard why; guard log' > "$OUT/told-inside.txt" 2>&1
expect "inside a session, guard why and guard log say what its hook does" "$OUT/told-inside.txt" "tell the developer what was refused and what you needed it for"
as_user gcli1 "$(agent_of gcli1)" -c 'guard help; guard allow; true' > "$OUT/help-inside.txt" 2>&1
expect "inside a session, guard help leaves out what is refused there" "$OUT/help-inside.txt" "refused here and left out."
for f in inside why-inside told-inside help-inside; do expect_not "inside a session no command that allows it is given ($f)" "$OUT/$f.txt" "guard allow"; done
as_user gcli1 "$(agent_of gcli1)" -c 'guard why' > "$OUT/why-none.txt" 2>&1
if has "$OUT/why-none.txt" "Guard shows this session no refusal in the last 10 minutes" && ! has "$OUT/why-none.txt" "Stopped"; then
	ok "a session refused nothing is shown nothing of the others'"
else
	bad "guard why in a session refused nothing: $(head -c 600 "$OUT/why-none.txt")"
fi
"$GUARD" log --sessions > "$OUT/sessions-root.txt" 2>&1
expect "root's listing holds gcli1's session" "$OUT/sessions-root.txt" "$S1  Claude Code"
S2=$(as_user gcli2 "$GUARD" log --json | grep -o '"session":"[^"]*"' | head -n 1 | cut -d'"' -f4)
expect "root is shown gcli2's session too" "$OUT/sessions-root.txt" "$S2  Claude Code"
expect "root's listing reads each session's start from the decision log" "$OUT/sessions-root.txt" "; started "
"$GUARD" log --session "$S1" > "$OUT/session-root.txt" 2>&1
expect "root's timeline has the session's start, from the decision log" "$OUT/session-root.txt" "Started: Claude Code"
as_user gcli1 "$GUARD" log --findings > "$OUT/findings.txt" 2>&1
rc=$?
if [ "$rc" != 0 ] && has "$OUT/findings.txt" "Only root is shown the findings of the analyser"; then ok "--findings is refused to an account, being root's alone"; else bad "--findings: $(cat "$OUT/findings.txt")"; fi

# ---- status and coverage ----
echo "== status and coverage"
as_user gcli1 "$GUARD" status > "$OUT/status1.txt" 2>&1
expect "guard status says guardd-linux runs and enforces" "$OUT/status1.txt" "Guard is running and enforcing (guardd-linux pid "
expect "guard status names a default root" "$OUT/status1.txt" "  agent root  claude_code:path:/**/claude/versions/*"
expect "guard status says --bind-tools is off" "$OUT/status1.txt" "--bind-tools: off, as by default."
expect "guard status says Yama's ptrace_scope" "$OUT/status1.txt" "Yama's ptrace_scope: "
expect "guard status says where core dumps go" "$OUT/status1.txt" "Core dumps: "
# Whenever the consumers file records /usr/bin/git, whatever else it records
# beside it, such as git's own /usr/lib/git-core/git.
if grep -q '^git:file:/usr/bin/git:' /etc/guard-linux/consumers 2> /dev/null; then
	expect "guard status says git binds nothing, and why" "$OUT/status1.txt" "  git  /usr/bin/git: binds nothing from sessions, so they are refused its credential too: "
fi
# Self-protection on, with the installer's polkit rule: each of its three
# parts named.
expect_line "guard status says self-protection is on: R-027, R-008 and polkit's rule" "$OUT/status1.txt" "Self-protection: on" R-027 R-008 polkit
expect "guard status says no exception and no pause apply" "$OUT/status1.txt" "Exceptions and pause: none: no guards file at /etc/guard-linux/guards.json yet"
expect "guard status says no notifier watches yet, and that a session can stop one" "$OUT/status1.txt" "Notifier: none is watching for you, so you are told of no block. The desktop session starts guard notify; any session can stop, mask or replace it"
as_user gcli1 "$GUARD" status --json > "$OUT/status1.json" 2>&1
expect "guard status --json carries the Linux part" "$OUT/status1.json" '"linux": {'
as_user gcli1 "$GUARD" get > "$OUT/get1.txt" 2>&1
expect "guard get shows that connections are not looked at, as installed" "$OUT/get1.txt" "connections  off        usual is told"
expect "guard get shows the SSH agent left alone, as installed" "$OUT/get1.txt" "ssh-agent    own        usual is guard"
expect "guard get shows git's settings left alone, as installed" "$OUT/get1.txt" "git-login    own        usual is guard"
expect "guard get shows that records are refused, as by default" "$OUT/get1.txt" "records      refused"
expect_not "guard get knows every setting, with no sudo" "$OUT/get1.txt" "not known"
expect_not "guard get finds guardd-linux running with what was installed" "$OUT/get1.txt" "Guard runs with this now"
as_user gcli1 "$GUARD" get connections > "$OUT/get-one.txt" 2>&1
expect "guard get connections says how to change it" "$OUT/get-one.txt" "To change it, install Guard again with --network told or --network on."
as_user gcli1 "$GUARD" get connections --json > "$OUT/get1.json" 2>&1
expect_line "guard get --json gives the value guardd-linux runs with" "$OUT/get1.json" '{"observing":false,"settings":[{"name":"connections","value":"off","usual":"told",' '"from":"daemon"'
as_user gcli1 "$(agent_of gcli1)" -c 'guard get; guard get records; guard get --json' > "$OUT/get-inside.txt" 2>&1
expect "inside a session, guard get says that no setting is shown" "$OUT/get-inside.txt" "where Guard's settings are not shown"
if has "$OUT/get-inside.txt" "records" || has "$OUT/get-inside.txt" "--"; then bad "inside a session, guard get gives: $(head -c 600 "$OUT/get-inside.txt")"; else ok "inside a session, guard get names no setting and no option"; fi
as_user gcli1 "$GUARD" coverage > "$OUT/coverage1.txt" 2>&1
expect "guard coverage shows the AWS credentials refused" "$OUT/coverage1.txt" "Enforced (R-001)"
expect "guard coverage shows the SSH agent not guarded" "$OUT/coverage1.txt" "Not guarded: Linux tells Guard of no connect"
expect_line "guard coverage shows Guard itself enforced" "$OUT/coverage1.txt" "Guard itself" Enforced R-008
expect_line "guard coverage lists its gaps, self-protection's limit among them" "$OUT/coverage1.txt" "  Guard itself" R-008 "started as root"
expect "guard coverage names the distribution" "$OUT/coverage1.txt" "Ubuntu 24.04 is the distribution Guard on Linux is tested on."
as_user gcli1 "$GUARD" coverage --json > "$OUT/coverage1.json" 2>&1
expect "guard coverage --json has the rows" "$OUT/coverage1.json" '"rows":['
# What Guard's BPF programs and the marks hold, as the installer runs
# guardd-linux: file system marks, and every group of programs but the way
# to the bus proxy, which is not installed here, so the session bus is told;
# R-022's renames among them, the stamps, R-029's
# reads of another process's environment, and R-014's count of bulk changes.
expect "guard status says which of Guard's BPF programs refuse starts outside the session, the session bus told" "$OUT/status1.txt" \
	"Starts outside the session: refused by Guard's BPF programs (core, received sockets, sign-in, places, script renames, stamps, environments, bulk changes, devices and credential folders loaded); the session bus told, not refused"
# R-014 in part wherever it runs: a
# build folder not yet judged named among what it leaves, in both commands.
expect_line "guard coverage shows bulk changes enforced in part, a marker a session makes beside a build folder among what is left" "$OUT/coverage1.txt" \
	"bulk changes" "Enforced in part (R-014)" "a project marker a session makes beside a build folder of yours stops the counting below it"
expect "guard status says bulk changes are counted and refused past the limit, in part" "$OUT/status1.txt" \
	"Bulk changes (R-014): a session's changes of your files outside its project are counted, and refused past 50 within ten seconds for five minutes, as on macOS, but only in part: "
expect "guard status --json names the groups of programs loaded" "$OUT/status1.json" '"groups": ['
expect "guard status --json names the marks placed" "$OUT/status1.json" '"marks": "filesystem"'
expect_line "guard coverage shows startup and settings enforced, by the marks" "$OUT/coverage1.txt" "startup and settings" "Enforced (R-013)"
expect_line "guard coverage shows tmux and screen enforced, by the BPF programs" "$OUT/coverage1.txt" "tmux and screen" "Enforced (R-016)"
expect_line "guard coverage shows the user manager enforced in part, since the session bus is told" "$OUT/coverage1.txt" "cron, at and services" \
	"Enforced in part (R-017)" "session bus is told"
expect_line "guard coverage shows other applications enforced in part, since the session bus is told" "$OUT/coverage1.txt" "other applications" \
	"Enforced in part (R-018)" "session bus is told"
# R-029 claimed whole only on --bind-tools's settings, which this install
# leaves off: Yama's ptrace_scope as Ubuntu sets it, and apport given dumps.
expect_line "guard coverage shows other processes' environments enforced in part, the attach family Yama's and the dumps apport's" "$OUT/coverage1.txt" \
	"process environments" "Enforced in part (R-029)" "Yama's to refuse" "core dumps are piped to"
# R-033, the two programs on a session's dumping signal and its attach to
# another process, are off unless
# given: this install gives neither flag.
expect_line "guard coverage shows other processes off by default, neither program loaded" "$OUT/coverage1.txt" "other processes" \
	"Off (R-033): neither Guard's BPF program for a session's dumping signal nor its program for an attach to another process is loaded" \
	"is not judged, since Guard's program for it is off, as by default" \
	"is Yama's to refuse alone, since Guard's program for it is off, as by default"
expect_line "guard status says both programs are off, as by default, and what is never refused" "$OUT/status1.txt" "Other processes' memory and control (R-033):" \
	"is not judged, since Guard's program for it is off, as by default" "is Yama's to refuse alone, since Guard's program for it is off" \
	"is never refused" "a raise of another process's core limit is not judged"
reach_starts=$(grep '^Starts outside the session:' "$OUT/status1.txt")
case $reach_starts in
*"dump signals"* | *attach*) bad "guard status names a group of R-033's programs loaded by default: $reach_starts" ;;
*) ok "guard status names neither dump signals nor attach among the programs loaded, by default" ;;
esac
expect "guard status --json says the signal program is off" "$OUT/status1.json" '"signals": "off"'
expect "guard status --json says the attach program is off" "$OUT/status1.json" '"attach": "off"'
expect_not "guard status --json names neither as a group loaded" "$OUT/status1.json" '"dump signals"'
expect_line "guard coverage's process environments row names the dump route no signal here sees" "$OUT/coverage1.txt" "process environments" \
	"Enforced in part (R-029)" "F_SETOWN with F_SETSIG"
if grep -q -E 'not built on Linux yet \(R-01[34678]\)' "$OUT/coverage1.txt"; then
	bad "guard coverage still says a rule built on Linux is not: $(grep -E 'not built on Linux yet \(R-01[34678]\)' "$OUT/coverage1.txt" | tr '\n' ' ')"
else
	ok "guard coverage says of none of R-013, R-014, R-016, R-017 and R-018 that it is not built"
fi
# The network layer (R-023) is off by default while it is built: no --network
# flag was given to this install, so neither of its groups is loaded.
expect_line "guard coverage shows the network layer off by default" "$OUT/coverage1.txt" "the network layer" "Off (R-023)" "not loaded"
for c in "allow --host example.com:applies no exception for a host yet" "revoke --host example.com:applies no exception for a host yet" \
	"update verify:not built for Linux"; do
	args=${c%%:*}
	want=${c#*:}
	# shellcheck disable=SC2086
	as_user gcli1 "$GUARD" $args > "$OUT/cmd.txt" 2>&1
	rc=$?
	if [ "$rc" = 1 ] && has "$OUT/cmd.txt" "$want"; then ok "guard $args says so plainly"; else bad "guard $args: exit $rc: $(cat "$OUT/cmd.txt")"; fi
done
# guard diagnose, as the developer and as their sudo runs it.
as_user gcli1 mkdir -m 700 /home/gcli1/reports
as_user gcli1 "$GUARD" diagnose --out /home/gcli1/reports/own > "$OUT/diagnose1.txt" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/diagnose1.txt" "sudo guard diagnose includes them"; then ok "guard diagnose writes its folder, saying what only root can add"; else bad "guard diagnose: exit $rc: $(cat "$OUT/diagnose1.txt")"; fi
SUDO_UID=$(id -u gcli1) SUDO_GID=$(id -g gcli1) "$GUARD" diagnose --out /home/gcli1/reports/full > "$OUT/diagnose2.txt" 2>&1
rc=$?
D=/home/gcli1/reports/full
if [ "$rc" = 0 ] && [ "$(stat -c '%U %a' "$D")" = "gcli1 700" ]; then ok "guard diagnose as sudo runs it writes the developer's own folder"; else bad "guard diagnose as sudo runs it: exit $rc: $(cat "$OUT/diagnose2.txt")"; fi
got=$(ls -A "$D" | tr '\n' ' ')
if [ "$got" = "coverage.json decisions.txt journal.txt setup.txt status.json systemd.txt versions.txt " ]; then ok "the folder holds its seven files"; else bad "the folder holds: $got"; fi
expect "it counts the decision log by rule" "$D/decisions.txt" "R-001"
expect "it says guardd-linux's unit is active" "$D/systemd.txt" "ActiveState = active"
expect "it holds the daemon's journal lines" "$D/journal.txt" "guardd-linux"
expect "it holds the installer's settings" "$D/setup.txt" "network="
expect "it names the kernel" "$D/versions.txt" "kernel Linux $(uname -r)"
if grep -r -q -e "stand-in-not-a-key" -e "STAND-IN-gcli" -e "stand-in-gcli" /home/gcli1/reports; then bad "a decoy's text is in the folder"; else ok "no decoy's text is in either folder"; fi
as_user gcli1 "$GUARD" diagnose --out /tmp/gcli-diagnose > "$OUT/cmd.txt" 2>&1
rc=$?
if [ "$rc" = 1 ] && [ ! -e /tmp/gcli-diagnose ] && has "$OUT/cmd.txt" "another user can write"; then ok "guard diagnose writes nothing where another account could"; else bad "guard diagnose to /tmp: exit $rc: $(cat "$OUT/cmd.txt")"; fi
# guard self-test, as the developer and from an agent's session.
as_user gcli1 sh -c 'ls -A ~/.aws ~/.ssh' > "$OUT/places-before.txt" 2>&1
as_user gcli1 "$GUARD" self-test > "$OUT/self-test.txt" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(grep -c '^Denied ' "$OUT/self-test.txt")" = 2 ] && has "$OUT/self-test.txt" "All 2 file opens denied."; then
	ok "guard self-test shows both its opens denied, exit 0"
else
	bad "guard self-test: exit $rc: $(cat "$OUT/self-test.txt")"
fi
as_user gcli1 sh -c 'ls -A ~/.aws ~/.ssh' > "$OUT/places-after.txt" 2>&1
if cmp -s "$OUT/places-before.txt" "$OUT/places-after.txt"; then ok "guard self-test leaves nothing behind"; else bad "guard self-test left: $(diff "$OUT/places-before.txt" "$OUT/places-after.txt" | tr '\n' ' ')"; fi
as_user gcli1 "$(agent_of gcli1)" -c "$GUARD self-test" > "$OUT/self-test-in.txt" 2>&1
rc=$?
if [ "$rc" != 0 ] && has "$OUT/self-test-in.txt" "run it from your own terminal" && ! has "$OUT/self-test-in.txt" "Denied"; then
	ok "from an agent's session guard self-test says to run it outside, and shows no result"
else
	bad "guard self-test in a session: exit $rc: $(cat "$OUT/self-test-in.txt")"
fi
# guard exposure is built for Linux: footholds-check.sh has its cases; here,
# only that it answers in the place of the words it gave before.
as_user gcli1 "$GUARD" exposure > "$OUT/cmd.txt" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/cmd.txt" "Listening to the network beyond this machine"; then
	ok "guard exposure lists what listens beyond loopback"
else
	bad "guard exposure: exit $rc: $(head -n 3 "$OUT/cmd.txt")"
fi

# ---- the agents' hooks ----
echo "== the agents' hooks"
if [ "$(stat -c '%a %u' "$CLAUDE_HOOK")" = "644 0" ] && python3 -I -c 'import json, sys
h = json.load(open(sys.argv[1]))["hooks"]
assert sorted(h) == ["PostToolUse", "PostToolUseFailure", "PreToolUse"]
assert all(e[0]["hooks"][0]["command"] == "/opt/guard/bin/guard hook claude" for e in h.values())' "$CLAUDE_HOOK" 2> "$OUT/cmd.txt"; then
	ok "Claude Code's hook is root's, and runs guard before and after each tool call"
else
	bad "Claude Code's hook: $(stat -c '%a %u' "$CLAUDE_HOOK" 2>&1) $(tail -n 1 "$OUT/cmd.txt")"
fi
if [ "$(stat -c '%a %u' "$CODEX_HOOK")" = "644 0" ] && python3 -I -c 'import sys, tomllib
h = tomllib.load(open(sys.argv[1], "rb"))["hooks"]
assert sorted(h) == ["PostToolUse", "PreToolUse"]
assert all(e[0]["hooks"][0]["command"] == "/opt/guard/bin/guard hook codex" for e in h.values())' "$CODEX_HOOK" 2> "$OUT/cmd.txt"; then
	ok "Codex's hook is root's, and runs guard before and after each tool call"
else
	bad "Codex's hook: $(stat -c '%a %u' "$CODEX_HOOK" 2>&1) $(tail -n 1 "$OUT/cmd.txt")"
fi
as_user gcli1 "$GUARD" hook claude < /dev/null > "$OUT/cmd.txt" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ ! -s "$OUT/cmd.txt" ]; then ok "guard hook with nothing to say says nothing, and lets the agent go on"; else bad "guard hook: exit $rc: $(cat "$OUT/cmd.txt")"; fi
# The hooks of two tool calls of one session, the first refused a file and
# the second not.
cat > "$OUT/hooked.sh" << 'HOOKED'
hook() { printf '{"hook_event_name":"%s","tool_use_id":"%s"}' "$1" "$2" | /opt/guard/bin/guard hook claude; }
hook PreToolUse toolu_1
cat ~/.aws/credentials
hook PostToolUseFailure toolu_1 | sed 's/^/first: /'
hook PreToolUse toolu_2
hook PostToolUse toolu_2 | sed 's/^/second: /'
echo done
HOOKED
chmod 644 "$OUT/hooked.sh"
as_user gcli1 "$(agent_of gcli1)" -c "$(cat "$OUT/hooked.sh")" > "$OUT/hooked.txt" 2>&1
expect_line "the agent is told of the refusal during its call, and its rule" "$OUT/hooked.txt" "first: " additionalContext PostToolUseFailure R-001 "Guard, a security tool the developer installed, refused" "Do not retry"
expect_not "and is given no command that allows it" "$OUT/hooked.txt" "guard allow"
if has "$OUT/hooked.txt" "done" && ! has "$OUT/hooked.txt" "second: "; then ok "and nothing after a call that was refused nothing"; else bad "the second call: $(grep -e second -e done "$OUT/hooked.txt")"; fi
# Refusals of a program run and of a connection, which no file's block tells.
cat > "$OUT/hooked2.sh" << 'HOOKED'
hook() { printf '{"hook_event_name":"%s","tool_use_id":"%s"}' "$1" "$2" | /opt/guard/bin/guard hook claude; }
hook PreToolUse toolu_3
sudo -n true
hook PostToolUseFailure toolu_3 | sed 's/^/sudo: /'
hook PreToolUse toolu_4
mount > /dev/null
hook PostToolUseFailure toolu_4 | sed 's/^/mount: /'
hook PreToolUse toolu_5
python3 -c 'import socket; socket.create_connection(("127.0.0.1", 22), 5)'
hook PostToolUseFailure toolu_5 | sed 's/^/signin: /'
echo done
HOOKED
chmod 644 "$OUT/hooked2.sh"
as_user gcli1 "$(agent_of gcli1)" -c "$(cat "$OUT/hooked2.sh")" > "$OUT/hooked2.txt" 2>&1
expect_line "the agent is told its sudo was refused" "$OUT/hooked2.txt" "sudo: " additionalContext R-027 "run something as root"
expect_line "the agent is told its mount was refused, and to stop" "$OUT/hooked2.txt" "mount: " additionalContext R-027 "trying to run “mount”, a program that could make it root" "Do not retry it, run it outside your sandbox, or look for the same thing another way"
expect_not "and is not told what else lists mounts" "$OUT/hooked2.txt" findmnt
expect_line "the agent is told its connection to this machine's SSH server was refused" "$OUT/hooked2.txt" "signin: " additionalContext R-028 "sign in to this machine over SSH"
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-asked.txt" 2>&1
expect "guard coverage says when Claude Code's hook last asked" "$OUT/coverage-asked.txt" "Guard's hook for Claude Code: installed, last asked "
expect "and that Codex's has not been seen to run" "$OUT/coverage-asked.txt" "Guard's hook for Codex: installed, but not seen to run since Guard started."
# Codex started by Claude Code shares its session, and its hook names Codex.
as_user gcli1 "$(agent_of gcli1)" -c 'echo "{}" | guard hook codex; true' > "$OUT/cmd.txt" 2>&1
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-codex.txt" 2>&1
expect "the hook of a Codex inside Claude Code is known as Codex's" "$OUT/coverage-codex.txt" "Guard's hook for Codex: installed, last asked "
expect_line "and not taken for Claude Code's" "$OUT/coverage-codex.txt" "  Guard's hook for Claude Code: installed, last asked " "but not in this agent's last session."
as_user gcli1 "$GUARD" log > "$OUT/log-refused.txt" 2>&1
sudo_lines=$(grep -c "trying to run something as root" "$OUT/log-refused.txt")
if [ "$sudo_lines" = 1 ]; then ok "guard log names the refused sudo once"; else bad "guard log names the refused sudo $sudo_lines times"; fi
expect "guard log names the refused connection" "$OUT/log-refused.txt" "trying to sign in to this machine over SSH (“tcp:127.0.0.1:22”)"
# A client that ends as soon as it is refused, which its account is told of
# all the same, though its session ends with it.
as_user gcli1 tmux -S /home/gcli1/t.sock new-session -d -s mine 'sleep 300' > "$OUT/cmd.txt" 2>&1
for i in 1 2 3; do as_user gcli1 "$(agent_of gcli1)" -c 'tmux -S ~/t.sock new-window true; true' >> "$OUT/cmd.txt" 2>&1; done
sleep 1
as_user gcli1 "$GUARD" log > "$OUT/log-tmux.txt" 2>&1
tmux_lines=$(grep -c "trying to send commands to a terminal multiplexer it did not start (“~/t.sock”)" "$OUT/log-tmux.txt")
if [ "$tmux_lines" = 3 ]; then ok "guard log names each refusal of a client that ended at once"; else bad "guard log names $tmux_lines of 3 refused tmux clients: $(tail -n 2 "$OUT/cmd.txt" | tr '\n' ' ')"; fi
as_user gcli1 tmux -S /home/gcli1/t.sock kill-server > /dev/null 2>&1
as_user gcli1 "$GUARD" coverage > "$OUT/cmd.txt" 2>&1
expect_line "after sessions whose hook asked nothing, guard coverage says so" "$OUT/cmd.txt" "  Guard's hook for Claude Code: installed, last asked " "but not in this agent's last session."

# ---- the report socket, held by a session ----
# Every place the agent may have, and as many scripts of its own trying for
# more as would fill the account's sessions' places, were each counted apart.
echo "== the report socket held by a session"
install -m 0644 "$SRC/scripts/linux/report-hold.py" /tmp/guard-cli-hold.py
# A script the agent starts as it starts the six below is in a session of its
# own: were it not, what follows would show nothing of scripts.
as_user gcli1 "$(agent_of gcli1)" -c "env npm_lifecycle_event=postinstall /bin/sh -c '$GUARD status; true'; true" > "$OUT/status-script.txt" 2>&1
if as_script "$OUT/status-script.txt"; then ok "an install script the agent starts is told it is in a script's session"; else bad "the agent's script is told: $(grep -e refused -e "This command runs" "$OUT/status-script.txt" | tr '\n' ' ')"; fi
cat > "$OUT/hold.sh" << HOLD
i=0
while [ \$i -lt 6 ]; do
	env npm_lifecycle_event=postinstall /bin/sh -c 'python3 /tmp/guard-cli-hold.py $SOCKET 25 6; true' &
	i=\$((i + 1))
done
python3 /tmp/guard-cli-hold.py $SOCKET 25 6
wait
HOLD
: > "$OUT/hold.txt"
as_user gcli1 "$(agent_of gcli1)" -c "$(cat "$OUT/hold.sh")" >> "$OUT/hold.txt" 2>&1 &
hold_pid=$!
i=0
while [ "$i" -lt 100 ] && [ "$(holding "$OUT/hold.txt")" -lt 7 ]; do
	sleep 0.1
	i=$((i + 1))
done
n=$(holding "$OUT/hold.txt")
if [ "$n" = 7 ]; then ok "an agent and six scripts of its own hold all they may of the report socket"; else bad "$n of 7 holders were refused more places: $(tail -n 3 "$OUT/hold.txt" | tr '\n' ' ')"; fi
n=0
for i in 1 2 3 4 5 6 7 8 9 10; do
	as_user gcli1 timeout 10 "$GUARD" status > "$OUT/status-held.txt" 2>&1
	if answered "$OUT/status-held.txt" && ! has "$OUT/status-held.txt" "This command runs inside a session"; then n=$((n + 1)); else cp "$OUT/status-held.txt" "$OUT/status-held-bad.txt"; fi
done
if [ "$n" = 10 ]; then ok "the developer's guard status is answered each of 10 times meanwhile"; else bad "the developer's guard status was answered $n of 10 times: $(head -n 2 "$OUT/status-held-bad.txt" | tr '\n' ' ')"; fi
n=0
for i in 1 2 3 4 5; do
	as_user gcli1 "$(agent_of gcli1)" -c "timeout 10 $GUARD status; true" > "$OUT/status-other.txt" 2>&1
	if answered "$OUT/status-other.txt" && has "$OUT/status-other.txt" "This command runs inside a session"; then n=$((n + 1)); else cp "$OUT/status-other.txt" "$OUT/status-other-bad.txt"; fi
done
if [ "$n" = 5 ]; then ok "and so is another agent's, each of 5 times"; else bad "another agent's guard status was answered $n of 5 times: $(head -n 2 "$OUT/status-other-bad.txt" | tr '\n' ' ')"; fi
if kill -0 "$hold_pid" 2> /dev/null; then ok "the holders held on all the while"; else bad "the holders ended before they were asked past"; fi
wait "$hold_pid"
if all_one_share "$OUT/hold.txt"; then ok "the scripts were counted with their agent, and refused as one session"; else bad "the holders were refused: $(grep '^refused' "$OUT/hold.txt" | sort | uniq -c | tr '\n' ' ')"; fi
rm -f /tmp/guard-cli-hold.py

# ---- the package a script claims ----
echo "== the package a script claims"
as_user gcli1 env npm_lifecycle_event=postinstall npm_package_name=guard-left-pad npm_package_version=1.3.1 /bin/sh -c 'sleep 2; true'
sleep 1
claimed=$(grep -F '"claimed_package":{"name":"guard-left-pad","version":"1.3.1"}' "$DLOG" | sed -n 's/.*"kind":"install_script","session":"\([^"]*\)".*/\1/p' | head -n 1)
if [ -n "$claimed" ]; then ok "the decision log names the package a script's environment gives"; else bad "no record of the package a script claims in $DLOG"; fi
"$GUARD" log --session "${claimed:-0.0}" > "$OUT/log-claimed.txt" 2>&1
expect "and guard log says so as the script's own word" "$OUT/log-claimed.txt" "It says its package is “guard-left-pad 1.3.1”, which Guard does not check."

# ---- guard ran ----
echo "== guard ran"
as_user gcli2 env npm_lifecycle_event=postinstall npm_package_name=guard-right-pad npm_package_version=2.0.0 /bin/sh -c 'cat ~/.npmrc; true' > "$OUT/ran-script.out" 2>&1
sleep 2
"$GUARD" ran guard-right-pad@2.0.0 > "$OUT/ran.txt" 2>&1
expect "guard ran finds the script by the name it gave" "$OUT/ran.txt" "Guard has a record of 1 script that gave its name as guard-right-pad 2.0.0."
expect_line "and says what it was refused" "$OUT/ran.txt" "    your npm token: open " "/home/gcli2/.npmrc" "(rule R-003): " ", first at "
expect "and when it ended" "$OUT/ran.txt" "  It ended at "
expect "and that its environment was open to it, unrecorded" "$OUT/ran.txt" "On Linux Guard does not record which."
"$GUARD" ran guard-right-pad > "$OUT/ran-name.txt" 2>&1
expect "guard ran NAME lists the versions seen" "$OUT/ran-name.txt" "“2.0.0”: 1 script, "
"$GUARD" ran guard-right-pad@9.9.9 > "$OUT/ran-none.txt" 2>&1
if [ "$(head -n 1 "$OUT/ran-none.txt")" = "Guard cannot say whether guard-right-pad 9.9.9 ran here. It has no record of a script that gave that name and version." ]; then ok "with no record, guard ran opens with what Guard cannot say"; else bad "guard ran with no record opens: $(head -n 1 "$OUT/ran-none.txt" | cut -c 1-300)"; fi
n=0
for f in ran ran-name ran-none; do
	if [ "$(tail -n 1 "$OUT/$f.txt")" = "This is not an all-clear." ] && has "$OUT/$f.txt" "It keeps no record of when that was." && has "$OUT/$f.txt" "Guard's log begins on " && ! grep -q -i -E 'did not run|affected|no evidence' "$OUT/$f.txt"; then n=$((n + 1)); fi
done
if [ "$n" = 3 ]; then ok "each answer says how far its log reaches, and that it is not an all-clear"; else bad "$n of 3 answers say how far the log reaches and that it is not an all-clear"; fi
if "$GUARD" ran guard-right-pad@2.0.0 --json 2> "$OUT/ran-json.err" | python3 -I -c 'import json, sys; d = json.load(sys.stdin); s = d["scripts"]; sys.exit(not (len(s) == 1 and s[0]["refused"]["acts"][0]["credential"] == "your npm token" and d["not_known"] and "verdict" not in d))' 2>> "$OUT/ran-json.err"; then ok "guard ran --json gives the same states"; else bad "guard ran --json: $(head -n 2 "$OUT/ran-json.err" | cut -c 1-300)"; fi
as_user gcli2 "$GUARD" ran guard-right-pad@2.0.0 > "$OUT/ran-account.txt" 2>&1
rc=$?
if [ "$rc" != 0 ] && has "$OUT/ran-account.txt" "which only root can read. To see it, run sudo guard ran guard-right-pad@2.0.0."; then ok "guard ran is refused to an account, which is told what to type"; else bad "guard ran as an account: exit $rc, $(head -c 300 "$OUT/ran-account.txt")"; fi
as_user gcli2 "$(agent_of gcli2)" -c 'guard ran guard-right-pad@2.0.0; true' > "$OUT/ran-inside.txt" 2>&1
if has "$OUT/ran-inside.txt" "which only root can read" && ! has "$OUT/ran-inside.txt" "your npm token"; then ok "and to an agent's session"; else bad "guard ran in a session: $(head -c 300 "$OUT/ran-inside.txt")"; fi

# ---- exceptions and the pause ----
# One session that lasts, a stand-in agent of gcli1's that runs each line it
# is asked, so that the same session is judged before, while and after a
# guard applies. guard is run here as root, as its own second stage is.
echo "== exceptions and the pause"
GUARDS=/etc/guard-linux/guards.json
AWS=/home/gcli1/.aws/credentials
as_user gcli1 sh -c 'mkfifo ~/ask; mkdir -p -m 700 ~/.ssh ~/.docker ~/answers; echo STAND-IN-KEY > ~/.ssh/id_ed25519'
as_user gcli1 "$(agent_of gcli1)" -c 'while :; do read -r n l < ~/ask || exit; [ "$l" != end ] || exit; ( eval "$l"; echo "exit $?" ) > ~/answers/$n 2>&1; done' &
asked=0
# ask LINE: LINE run in the session, what it printed and then "exit STATUS"
# left in ask.txt.
ask() {
	asked=$((asked + 1))
	as_user gcli1 timeout 10 sh -c 'printf "%s\n" "$1" > ~/ask' sh "$asked $1" || echo "note: the session did not take the line"
	wait_for "/home/gcli1/answers/$asked" "exit " 10 || echo "note: the session gave no answer"
	cat "/home/gcli1/answers/$asked" > "$OUT/ask.txt" 2>&1
}
reads() {
	ask "cat $2"
	if has "$OUT/ask.txt" "STAND-IN" || has "$OUT/ask.txt" "stand-in"; then ok "$1"; else bad "$1: $(tr '\n' ' ' < "$OUT/ask.txt")"; fi
}
refused() {
	ask "$2"
	if has "$OUT/ask.txt" "Operation not permitted" && ! has "$OUT/ask.txt" "STAND-IN" && ! has "$OUT/ask.txt" "exit 0"; then ok "$1"; else bad "$1: $(tr '\n' ' ' < "$OUT/ask.txt")"; fi
}
# does STATUS DESCRIPTION WANT ARGS...: guard ARGS, as root, ends STATUS and
# says WANT.
does() {
	do_s=$1
	do_d=$2
	do_w=$3
	shift 3
	"$GUARD" "$@" > "$OUT/cmd.txt" 2>&1
	rc=$?
	if [ "$rc" = "$do_s" ] && has "$OUT/cmd.txt" "$do_w"; then ok "$do_d"; else bad "$do_d: exit $rc: $(cat "$OUT/cmd.txt")"; fi
}
refused "the session is refused its AWS decoy first" "cat $AWS"
refused "and an SSH key" "cat /home/gcli1/.ssh/id_ed25519"
does 1 "guard allow refuses an SSH key, saying why" "SSH keys are kept from sessions" allow /home/gcli1/.ssh/id_ed25519 --tool cat
does 1 "guard allow refuses what was not blocked" "there is nothing to allow" allow "$AWS" --tool less
does 1 "guard allow refuses an install script's block" "never offers an exception to a package's install or build script" allow /home/gcli1/.npmrc --tool cat
if [ ! -e "$GUARDS" ]; then ok "nothing is written for what is refused"; else bad "$GUARDS is there: $(cat "$GUARDS")"; fi
does 0 "guard allow lets the session that asked read the file" "Done. Any program in the Claude Code session " allow "${AWS%/*}/../.aws/./credentials" --tool cat --for 5m
if [ "$(stat -c '%a %u' "$GUARDS")" = "600 0" ]; then ok "the guards file is root's alone"; else bad "the guards file: $(stat -c '%a %u' "$GUARDS" 2>&1)"; fi
reads "the session then reads it" "$AWS"
refused "but may not write it" "( : >> $AWS )"
refused "nor open it to read and write" "( : <> $AWS )"
refused "nor read another file" "cat /home/gcli1/.npmrc"
as_user gcli1 "$(agent_of gcli1)" -c "cat $AWS" > "$OUT/other.txt" 2>&1
expect "another session of the same agent is still refused it" "$OUT/other.txt" "Operation not permitted"
"$GUARD" status > "$OUT/status-allow.txt" 2>&1
expect "guard status shows root the exception" "$OUT/status-allow.txt" "may read $AWS until "
as_user gcli1 "$GUARD" log > "$OUT/log-allow.txt" 2>&1
expect "guard log says the read was let through under the exception" "$OUT/log-allow.txt" "exception"
if grep -F '"guard":"exception"' "$DLOG" | grep -q -F "\"path\":\"$AWS\""; then ok "the decision log's record says so too"; else bad "no record with the exception in $DLOG"; fi
# The file replaced, as a tool that rewrites its login does: the exception
# was for the file as it was.
as_user gcli1 sh -c 'cp ~/.aws/credentials ~/.aws/new && mv ~/.aws/new ~/.aws/credentials'
refused "a file put in its place is not covered" "cat $AWS"
does 0 "guard allow covers the new one once asked" "Done." allow "$AWS" --tool cat --for 5m
reads "and the session reads it" "$AWS"
does 0 "guard revoke ends both" "for $AWS." revoke "$AWS"
refused "and the session is refused again" "cat $AWS"
# The line guard why prints for gcli1, run as printed with gcli1's home, as
# root, since gcli1 has no sudo.
as_user gcli1 "$GUARD" why > "$OUT/why-allow.txt" 2>&1
why_line=$(sed -n 's/^To let it through for [^:]*: \(guard allow [A-Za-z0-9~/._ -]*\)$/\1/p' "$OUT/why-allow.txt" | head -n 1)
if [ -n "$why_line" ]; then ok "guard why prints the command that lets it through: $why_line"; else bad "guard why prints no command: $(cat "$OUT/why-allow.txt")"; fi
HOME=/home/gcli1 sh -c "${why_line:-false}" > "$OUT/cmd.txt" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/cmd.txt" "Done. Any program in the Claude Code session "; then ok "and that line, run as printed, is granted"; else bad "the line guard why printed: exit $rc: $(cat "$OUT/cmd.txt")"; fi
reads "and the session then reads it" "$AWS"
does 0 "guard revoke ends it" "for $AWS." revoke "$AWS"
refused "and it is refused once more" "cat $AWS"

does 0 "guard pause pauses" "Paused until " pause 5m
reads "the session reads its AWS decoy while Guard is paused" "$AWS"
reads "and its npm decoy" /home/gcli1/.npmrc
refused "but not an SSH key" "cat /home/gcli1/.ssh/id_ed25519"
# Linked only now: once the daemon's walk has seen the second name, a refusal
# of the key may be told under it, and guard allow then gives another reason.
as_user gcli1 ln /home/gcli1/.ssh/id_ed25519 /home/gcli1/.docker/config.json
refused "nor the key linked at a lesser credential's name" "cat /home/gcli1/.docker/config.json"
refused "nor may it write a credential" "( : >> $AWS )"
as_user gcli1 env npm_lifecycle_event=postinstall /bin/sh -c 'cat ~/.npmrc' > "$OUT/other.txt" 2>&1
expect "an install script is refused while Guard is paused" "$OUT/other.txt" "Operation not permitted"
as_user gcli1 "$GUARD" status > "$OUT/status-pause.txt" 2>&1
expect "guard status says it is paused, and what stays refused" "$OUT/status-pause.txt" "every write Guard stops is still stopped, and so is whatever an install script reads"
if grep -F '"guard":"pause"' "$DLOG" | grep -q -F "\"path\":\"$AWS\""; then ok "the decision log's record names the pause"; else bad "no record with the pause in $DLOG"; fi
"$(agent_of gcli1)" -c "$GUARD pause 1h; echo done" > "$OUT/other.txt" 2>&1
expect "a session that is root's may not pause Guard" "$OUT/other.txt" "Guard does not change its guards from inside an agent session"
chmod 0666 "$GUARDS"
sleep 3
refused "a guards file another account could write is not used" "cat $AWS"
"$GUARD" status > "$OUT/status-pause.txt" 2>&1
expect "and guard status says so" "$OUT/status-pause.txt" "refused, so no guard applies"
chmod 0600 "$GUARDS"
does 0 "guard pause again" "Paused until " pause 5m
does 0 "guard resume ends it" "Guard is enforcing again." resume
refused "and the session is refused again" "cat $AWS"
wait_for "$DLOG" '"type":"guard_change","act":"ended","guard":"pause"' 5
if has "$DLOG" "\"type\":\"guard_change\",\"act\":\"given\",\"guard\":\"exception\",\"path\":\"$AWS\"" && has "$DLOG" "\"type\":\"guard_change\",\"act\":\"ended\",\"guard\":\"exception\",\"path\":\"$AWS\""; then ok "the decision log has the exception given and ended"; else bad "the decision log's exceptions: $(grep -F '"guard_change"' "$DLOG" | head -n 2 | cut -c 1-400)"; fi
if has "$DLOG" '"type":"guard_change","act":"given","guard":"pause"' && has "$DLOG" '"type":"guard_change","act":"ended","guard":"pause"'; then ok "and the pause"; else bad "the decision log's pauses: $(grep -F '"guard":"pause"' "$DLOG" | tail -n 2 | cut -c 1-400)"; fi
"$GUARD" log -n 400 > "$OUT/log-changes.txt" 2>&1
if has "$OUT/log-changes.txt" "Guard was paused until " && has "$OUT/log-changes.txt" "An exception was given"; then ok "root's guard log shows both"; else bad "root's guard log: $(tail -n 3 "$OUT/log-changes.txt")"; fi
"$(agent_of gcli1)" -c "$GUARD log -n 400; echo done" > "$OUT/log-changes-session.txt" 2>&1
as_user gcli1 "$GUARD" log -n 400 >> "$OUT/log-changes-session.txt" 2>&1
if has "$OUT/log-changes-session.txt" "done" && ! grep -q -e 'was paused until ' -e 'exception was given' "$OUT/log-changes-session.txt"; then ok "a session that is root's and gcli1 are shown neither"; else bad "a session or gcli1 is shown: $(grep -e 'was paused until ' -e 'exception was given' "$OUT/log-changes-session.txt" | head -n 2)"; fi

does 0 "guard allow once more" "Done." allow "$AWS" --tool cat --for 5m
reads "the session reads it" "$AWS"
systemctl restart "$UNIT"
wait_serving || bad "guardd-linux does not serve after a restart"
refused "guardd-linux restarted, whose names for sessions begin again, the exception is over" "cat $AWS"
"$GUARD" status > "$OUT/status-allow.txt" 2>&1
expect "and guard status says why" "$OUT/status-allow.txt" "granted before guardd last started left out"
as_user gcli1 timeout 5 sh -c 'echo 0 end > ~/ask'

# The same read with Guard's BPF programs off, as --outside off puts them,
# through a drop-in for the installer's unit, then the unit as it was.
echo "== status and coverage, Guard's BPF programs off"
install -d -m 0755 -o root -g root "$DROPIN_DIR"
{
	echo "[Service]"
	echo "ExecStart="
	grep '^ExecStart=' "/etc/systemd/system/$UNIT" | sed 's/$/ --outside off/'
} > "$DROPIN"
systemctl daemon-reload
systemctl restart "$UNIT"
if wait_serving && systemctl show -p ExecStart --value "$UNIT" | grep -q -F -- '--outside off'; then
	ok "guardd-linux runs again, with --outside off"
else
	bad "guardd-linux with --outside off: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
fi
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-off.txt" 2>&1
for c in "tmux and screen:R-016" "cron, at and services:R-017" "other applications:R-018" "process environments:R-029"; do
	expect_line "with --outside off, guard coverage shows ${c%%:*} off, and why" "$OUT/coverage-off.txt" "${c%%:*}" \
		"Off (${c#*:}): Guard's BPF programs are not loaded: --outside off was given"
done
expect_line "with --outside off, startup and settings stay enforced, by the marks" "$OUT/coverage-off.txt" "startup and settings" "Enforced (R-013)"
expect_line "with --outside off, guard coverage shows bulk changes counted by a session's opens for writing alone, and why" "$OUT/coverage-off.txt" \
	"bulk changes" "Enforced in part (R-014): only a session's opens for writing are counted" "--outside off was given"
as_user gcli1 "$GUARD" status > "$OUT/status-off.txt" 2>&1
expect "with --outside off, guard status says starts outside the session are not refused, and why" "$OUT/status-off.txt" \
	"Starts outside the session: NOT refused, since Guard's BPF programs are not loaded: --outside off was given."
drop_outside_off
systemctl restart "$UNIT"
if wait_serving && [ ! -e "$DROPIN_DIR" ]; then
	ok "guardd-linux runs again as the installer runs it, the drop-in gone"
else
	bad "guardd-linux once the drop-in is gone: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
fi
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-back.txt" 2>&1
expect_line "with the programs loaded again, guard coverage shows tmux and screen enforced" "$OUT/coverage-back.txt" "tmux and screen" "Enforced (R-016)"

# R-033's two programs, each by its own setting, through a drop-in for the
# installer's unit as --outside off is above: what guard status and guard
# coverage say of each setting, in the words the programs are set to.
echo "== status and coverage, R-033's programs"
DROPIN_REACH=$DROPIN_DIR/cli-check-reach.conf
# reach_run NAME OPTION...: guardd-linux run with the options by a drop-in,
# and what guard says of it kept as NAME.
reach_run() {
	rr_n=$1
	shift
	install -d -m 0755 -o root -g root "$DROPIN_DIR"
	{
		echo "[Service]"
		echo "ExecStart="
		grep '^ExecStart=' "/etc/systemd/system/$UNIT" | sed "s/\$/ $*/"
	} > "$DROPIN_REACH"
	systemctl daemon-reload
	systemctl restart "$UNIT"
	if wait_serving && systemctl show -p ExecStart --value "$UNIT" | grep -q -F -- "$*"; then
		ok "guardd-linux runs again, with $*"
	else
		bad "guardd-linux with $*: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
	fi
	as_user gcli1 "$GUARD" status > "$OUT/status-$rr_n.txt" 2>&1
	as_user gcli1 "$GUARD" status --json > "$OUT/status-$rr_n.json" 2>&1
	as_user gcli1 "$GUARD" coverage > "$OUT/coverage-$rr_n.txt" 2>&1
}
reach_run told --signals told --attach told
expect_line "told, both: guard coverage shows other processes told, not refused, and told in every kind of session" "$OUT/coverage-told.txt" "other processes" \
	"Told, not refused (R-033)" "is let through and told, not refused" "where a program is told it is told in every kind of session"
expect_line "told, both: guard status says each is let through and told, and Yama alone refuses the attach" "$OUT/status-told.txt" "Other processes' memory and control (R-033):" \
	"is let through and told, not refused" "so Yama alone refuses it" "where a program is told it is told in every kind of session"
expect "told, both: guard status --json says the signal program is told" "$OUT/status-told.json" '"signals": "told"'
expect "told, both: and the attach program is told" "$OUT/status-told.json" '"attach": "told"'
expect "told, both: and names both groups loaded" "$OUT/status-told.json" '"dump signals"'
reach_run refused --signals refused --attach refused
expect_line "refused, both: guard coverage shows other processes enforced in part, the unseen routes, a remote login and the three cases said" "$OUT/coverage-refused.txt" "other processes" \
	"Enforced in part (R-033)" "F_SETOWN with F_SETSIG" "a remote login is a session" "a session can be refused its own process in three cases"
expect_line "refused, both: guard status says each is refused" "$OUT/status-refused.txt" "Other processes' memory and control (R-033):" \
	"a session's signal that makes a process outside it dump its memory is refused" "a session's attach to a process outside it" "is refused" "a remote login is a session"
expect "refused, both: guard status --json says the signal program is refused" "$OUT/status-refused.json" '"signals": "refused"'
expect "refused, both: and the attach program is refused" "$OUT/status-refused.json" '"attach": "refused"'
expect "refused, both: and names the dump signals group loaded" "$OUT/status-refused.json" '"dump signals"'
expect "refused, both: and the attach group" "$OUT/status-refused.json" '"attach"'
expect_line "refused, both: the process environments row still names the dump route no signal here sees" "$OUT/coverage-refused.txt" "process environments" \
	"Enforced in part (R-029)" "Guard's signal program" "F_SETOWN with F_SETSIG"
reach_run signals-told --signals told --attach refused
expect_line "the signal told and the attach refused: each reads its own setting in guard status" "$OUT/status-signals-told.txt" "Other processes' memory and control (R-033):" \
	"a session's signal that makes a process outside it dump its memory is let through and told, not refused" "a session's attach to a process outside it" "is refused"
expect_line "the signal told and the attach refused: guard coverage shows enforced in part, and told in every kind of session" "$OUT/coverage-signals-told.txt" "other processes" \
	"Enforced in part (R-033)" "where a program is told it is told in every kind of session"
expect "the signal told and the attach refused: guard status --json says told" "$OUT/status-signals-told.json" '"signals": "told"'
expect "the signal told and the attach refused: and refused" "$OUT/status-signals-told.json" '"attach": "refused"'
reach_run attach-told --signals refused --attach told
expect_line "the signal refused and the attach told: each reads its own setting in guard status" "$OUT/status-attach-told.txt" "Other processes' memory and control (R-033):" \
	"a session's signal that makes a process outside it dump its memory is refused" "is let through and told, not refused, so Yama alone refuses it"
expect_line "the signal refused and the attach told: guard coverage shows enforced in part, and told in every kind of session" "$OUT/coverage-attach-told.txt" "other processes" \
	"Enforced in part (R-033)" "where a program is told it is told in every kind of session"
expect "the signal refused and the attach told: guard status --json says refused" "$OUT/status-attach-told.json" '"signals": "refused"'
expect "the signal refused and the attach told: and told" "$OUT/status-attach-told.json" '"attach": "told"'
drop_reach
systemctl restart "$UNIT"
if wait_serving && [ ! -e "$DROPIN_DIR" ]; then
	ok "guardd-linux runs again as the installer runs it, the drop-in gone"
else
	bad "guardd-linux once the R-033 drop-in is gone: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
fi
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-reach-back.txt" 2>&1
expect_line "with the flags gone, guard coverage shows other processes off again" "$OUT/coverage-reach-back.txt" "other processes" "Off (R-033): neither"

# ---- many files given one new ending (R-014) ----
echo "== many files given one new ending"
# The account's files, made before each session starts, in a project of its own.
# They stay for clean, which removes the account.
# ending DIR FROM TO: 30 files of the account's in ~/app/DIR renamed by a session
# of its stand-in agent, started in ~/app, from ending in FROM to ending in TO.
ending() {
	as_user gcli1 /bin/sh -c 'mkdir -p "$HOME/app/$1" && cd "$HOME/app/$1" && i=1 && while [ $i -le 30 ]; do echo made > "f$i$2"; i=$((i + 1)); done' sh "$1" "$2"
	sleep 2
	as_user gcli1 /bin/sh -c 'cd "$HOME/app" && exec "$1" -c "$2"' sh "$(agent_of gcli1)" "i=1; while [ \$i -le 30 ]; do mv $1/f\$i$2 $1/f\$i$3 || echo stopped at \$i; i=\$((i + 1)); done; echo ended" > "$OUT/ending-$1.out" 2>&1
	sleep 3
	as_user gcli1 "$GUARD" log > "$OUT/log-ending-$1.txt" 2>&1
}
ending letters .txt .txt.locked
n=$(grep -c -F 'to add “.locked” to the names of 20 files in “~/app/letters” (files given one new ending, rule R-014)' "$OUT/log-ending-letters.txt")
if [ "$(cat "$OUT/ending-letters.out")" = ended ] && [ "$n" = 1 ]; then
	ok "30 files of a project given one new ending: let through, and told once in gcli1's guard log with the count, the ending and the folder"
else
	bad "30 files given one new ending, told $n times: $(tail -n 2 "$OUT/ending-letters.out" | tr '\n' ' '); $(grep -F R-014 "$OUT/log-ending-letters.txt" | head -n 2 | cut -c1-300)"
fi
ending converted .js .ts
if [ "$(cat "$OUT/ending-converted.out")" = ended ] && has "$OUT/log-ending-converted.txt" "“~/app/letters”" && ! has "$OUT/log-ending-converted.txt" "app/converted"; then
	ok "30 files of a project renamed from .js to .ts: let through and not told"
else
	bad "30 files renamed from .js to .ts: $(tail -n 2 "$OUT/ending-converted.out" | tr '\n' ' '); $(grep -F app/converted "$OUT/log-ending-converted.txt" | head -n 2 | cut -c1-300)"
fi

# ---- the network layer (R-023), telling ----
# This check does not start guard-dns, so its own process never runs
# here, though its BPF groups (the way to its forwarder, a rewrite at
# the cgroup hierarchy's root) attach together with the judges' own
# whenever --network on is given, whether or not that process runs: so
# this covers "enforced in part", the forwarder's own process not
# answering, through a drop-in as --outside off is above.
echo "== the network layer, telling"
install -d -m 0755 -o root -g root "$DROPIN_DIR"
{
	echo "[Service]"
	echo "ExecStart="
	grep '^ExecStart=' "/etc/systemd/system/$UNIT" | sed 's/$/ --network on/'
} > "$DROPIN_NET"
systemctl daemon-reload
systemctl restart "$UNIT"
if wait_serving && systemctl show -p ExecStart --value "$UNIT" | grep -q -F -- '--network on'; then
	ok "guardd-linux runs again, with --network on"
else
	bad "guardd-linux with --network on: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
fi
# guard-dns's own process is not started here, so the BPF groups load but the forwarder itself does not
# answer: enforced in part, for that reason, not "Guard's programs ...
# could not be loaded".
as_user gcli1 "$GUARD" coverage > "$OUT/coverage-network.txt" 2>&1
expect_line "guard coverage shows the network layer enforced in part, since guard-dns's own process does not answer here" "$OUT/coverage-network.txt" \
	"the network layer" "Enforced in part (R-023)" "Guard's forwarder of names does not answer"
as_user gcli1 "$GUARD" status > "$OUT/status-network.txt" 2>&1
expect "guard status says the network layer judges connections, but its forwarder does not answer" "$OUT/status-network.txt" \
	"The network layer (R-023): a session's connections and sends are judged by where they go, but Guard's forwarder of names does not answer"
# A stand-in connection to an address of no list, from the documentation
# range (RFC 5737), never a real host: told for the stand-in agent, refused
# with no exception for the stand-in install script, neither reaching
# anywhere since Guard's hook judges the connect() call itself.
cat > /tmp/guard-cli-connect.py << 'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
	s.connect((sys.argv[1], int(sys.argv[2])))
except OSError as e:
	print(e)
	sys.exit(1)
print("connected")
EOF
chmod 644 /tmp/guard-cli-connect.py
REASON="a destination beyond this machine that is on none of the session's lists"
as_user gcli1 "$(agent_of gcli1)" -c 'timeout 5 python3 /tmp/guard-cli-connect.py 203.0.113.5 80' > "$OUT/net-told.out" 2>&1
expect_not "gcli1's stand-in agent is told, not refused, reaching an address on none of its lists" "$OUT/net-told.out" "Operation not permitted"
as_user gcli1 env npm_lifecycle_event=postinstall timeout 5 python3 /tmp/guard-cli-connect.py 203.0.113.5 80 > "$OUT/net-refused.out" 2>&1
expect "gcli1's stand-in install script is refused, with no exception, reaching the same address" "$OUT/net-refused.out" "Operation not permitted"
sleep 1
if grep -F '"rule":"R-023"' "$DLOG" 2> /dev/null | grep -F '203.0.113.5' | grep -q -F '"would":"log"'; then
	ok "the decision log holds the stand-in agent's told connection, under R-023"
else
	bad "no told R-023 record of 203.0.113.5 in $DLOG"
fi
if grep -F '"rule":"R-023"' "$DLOG" 2> /dev/null | grep -F '203.0.113.5' | grep -q -F '"sent":"deny"'; then
	ok "the decision log holds the stand-in install script's refused connection, under R-023"
else
	bad "no refused R-023 record of 203.0.113.5 in $DLOG"
fi
# The live feed: plain guard
# log, with no --session and no sudo, shows both of gcli1's own R-023
# blocks too, in the Mac's words (a block's own wording, Layer::Network,
# not the decision-log-only Recorded wording --session uses above).
as_user gcli1 "$GUARD" log > "$OUT/log-network.txt" 2>&1
net_lines=$(grep -c "connect to “tcp:203.0.113.5:80”, $REASON" "$OUT/log-network.txt")
if [ "$net_lines" = 2 ]; then
	ok "gcli1's plain guard log shows its own told and refused connections, not just the decision log's"
else
	bad "gcli1's plain guard log: $net_lines lines naming the connection, not 2: $(grep 'connect to “tcp:203.0.113.5:80”' "$OUT/log-network.txt")"
fi
expect "named as the network layer's own (network connection, rule R-023)" "$OUT/log-network.txt" "(network connection, rule R-023)"
expect "one of the two refused outright" "$OUT/log-network.txt" "  Stopped "
S_TOLD=$(grep -F '"rule":"R-023"' "$DLOG" 2> /dev/null | grep -F '203.0.113.5' | grep -F '"would":"log"' | grep -o '"session":"[^"]*"' | head -n 1 | cut -d'"' -f4)
S_REFUSED=$(grep -F '"rule":"R-023"' "$DLOG" 2> /dev/null | grep -F '203.0.113.5' | grep -F '"sent":"deny"' | grep -o '"session":"[^"]*"' | head -n 1 | cut -d'"' -f4)
if [ -n "$S_TOLD" ]; then
	"$GUARD" log --session "$S_TOLD" > "$OUT/net-log-told.txt" 2>&1
	# The live feed holds this block, so --session shows the same
	# words a session's own view of it would (the block's own wording),
	# never the decision-log-only Recorded line, which a kept block
	# always takes over from.
	expect "root's guard log --session names the told connection's destination and class" "$OUT/net-log-told.txt" "connect to “tcp:203.0.113.5:80”, $REASON"
	if grep -F "  Allowed " "$OUT/net-log-told.txt" | grep -q -F "$REASON (network connection, rule R-023)"; then ok "as allowed, under its rule"; else bad "not as allowed under its rule: $(grep -m 1 R-023 "$OUT/net-log-told.txt")"; fi
else
	bad "no session found for the told connection"
fi
if [ -n "$S_REFUSED" ]; then
	"$GUARD" log --session "$S_REFUSED" > "$OUT/net-log-refused.txt" 2>&1
	expect "root's guard log --session names the refused connection's destination and class" "$OUT/net-log-refused.txt" "trying to connect to “tcp:203.0.113.5:80”, $REASON"
	expect "under its rule" "$OUT/net-log-refused.txt" "(network connection, rule R-023)"
else
	bad "no session found for the refused connection"
fi
"$GUARD" network > "$OUT/network.txt" 2>&1
expect "guard network lists what the told session reached beyond its lists" "$OUT/network.txt" "Reached beyond its lists, and told:"
expect "and the destination it names" "$OUT/network.txt" "tcp:203.0.113.5:80"
expect "guard network lists what the refused session was refused, and why" "$OUT/network.txt" "tcp:203.0.113.5:80 ($REASON)"
as_user gcli1 "$GUARD" network > "$OUT/network-gcli1.txt" 2>&1
rc=$?
if [ "$rc" != 0 ] && has "$OUT/network-gcli1.txt" "Only root is shown what sessions reached under the network layer"; then
	ok "gcli1 is told guard network is root's alone"
else
	bad "gcli1's guard network: exit $rc: $(cat "$OUT/network-gcli1.txt")"
fi
# The same refused connection many times over: past the limit each is counted,
# and guard status calls that a choice, not a record missing. A told one's
# repeats Guard's programs keep to themselves, and are in no count.
as_user gcli1 env npm_lifecycle_event=postinstall sh -c 'i=0; while [ $i -lt 20 ]; do timeout 5 python3 /tmp/guard-cli-connect.py 203.0.113.5 80; i=$((i + 1)); done' > "$OUT/net-many.out" 2>&1
i=0
while [ $i -lt 60 ]; do
	"$GUARD" status --json > "$OUT/status-held-back.json" 2>&1
	n=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["decision_log"]["held_back"])' "$OUT/status-held-back.json" 2>&1)
	[ "$n" = 0 ] || break
	sleep 0.5
	i=$((i + 1))
done
"$GUARD" status > "$OUT/status-held-back.txt" 2>&1
case $n in
'' | 0 | *[!0-9]*) bad "guard status --json counts nothing left out by a limit after 20 refused connections: $n" ;;
*) ok "guard status --json counts what a limit left out of the log after 20 refused connections: $n" ;;
esac
expect "guard status says they were left out on purpose, and that it changes no refusal" "$OUT/status-held-back.txt" " out of its log on purpose since it started: "
expect_not "and does not call them missing" "$OUT/status-held-back.txt" "Guard's log is missing"
rm -f /tmp/guard-cli-connect.py
drop_network_on
systemctl restart "$UNIT"
if wait_serving && [ ! -e "$DROPIN_NET" ]; then
	ok "guardd-linux runs again as the installer runs it, --network on taken away"
else
	bad "guardd-linux once --network on is taken away: $(systemctl status --no-pager "$UNIT" 2>&1 | tail -n 3 | tr '\n' ' ')"
fi
n=
i=0
while [ $i -lt 60 ]; do
	n=$("$GUARD" status --json 2> /dev/null | python3 -I -c 'import json, sys; l = json.load(sys.stdin)["decision_log"]; print(*[l.get(k) for k in ("dropped", "lost", "kernel", "late", "held_back")])' 2>&1)
	case $n in *None* | *rror*) ;; *) break ;; esac
	sleep 0.5
	i=$((i + 1))
done
"$GUARD" status > "$OUT/status-log-whole.txt" 2>&1
if [ "$n" = "0 0 0 0 0" ] && has "$OUT/status-log-whole.txt" "Guard is running" && ! has "$OUT/status-log-whole.txt" "Guard's log is missing" && ! has "$OUT/status-log-whole.txt" "out of its log on purpose"; then
	ok "started again, every count of guard status --json is 0, and guard status says nothing is missing from the log or left out of it"
else
	bad "the log's counts of a daemon just started: $n; $(grep -e 'running' -e ' log ' "$OUT/status-log-whole.txt" | tr '\n' ' ')"
fi

# ---- the notifier, on a private session bus ----
echo "== the notifier"
install -d -m 0700 -o gcli1 -g gcli1 "$BUSDIR"
ADDR="unix:path=$BUSDIR/bus"
as_user gcli1 dbus-daemon --session --address="$ADDR" --fork --nopidfile --print-address=1 > "$OUT/bus-address.txt" 2>&1
expect "a private session bus runs" "$OUT/bus-address.txt" "$BUSDIR/bus"
as_user gcli1 stdbuf -oL dbus-monitor --address "$ADDR" > "$OUT/monitor.log" 2>&1 &
STANDIN=no
if as_user gcli1 python3 -c 'import dbus, dbus.mainloop.glib; from gi.repository import GLib' 2> /dev/null; then
	STANDIN=yes
	install -m 0644 "$SRC/scripts/linux/standin-notifications.py" /tmp/guard-cli-standin.py
	touch "$OUT/notified.jsonl"
	chown gcli1 "$OUT/notified.jsonl"
	as_user gcli1 python3 /tmp/guard-cli-standin.py "$ADDR" "$OUT/notified.jsonl" > "$OUT/standin.log" 2>&1 &
	if wait_for "$OUT/standin.log" "ready" 10; then ok "the stand-in notification service owns its name"; else bad "the stand-in service: $(cat "$OUT/standin.log")"; fi
else
	echo "note: dbus-python or GLib's introspection is not installed, so no stand-in service answers; dbus-monitor alone records the calls"
fi
sleep 1
as_user gcli1 env DBUS_SESSION_BUS_ADDRESS="$ADDR" "$GUARD" notify > "$OUT/notify-desktop.log" 2>&1 &
if wait_for "$OUT/notify-desktop.log" "watching guardd-linux for blocks" 10; then ok "the notifier watches guardd-linux"; else bad "the notifier: $(cat "$OUT/notify-desktop.log")"; fi
as_user gcli1 "$GUARD" status > "$OUT/status-watched.txt" 2>&1
expect "guard status says, from guardd-linux's own watchers, that one watches for gcli1" "$OUT/status-watched.txt" "Notifier: a program of yours outside any session has watched for blocks since "
as_user gcli2 "$GUARD" status > "$OUT/status-unwatched.txt" 2>&1
expect "and that none watches for gcli2" "$OUT/status-unwatched.txt" "Notifier: none is watching for you"
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials; cat ~/.aws/credentials; cat ~/.aws/credentials' > /dev/null 2>&1
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.npmrc' > /dev/null 2>&1
i=0
while [ $i -lt 8 ]; do
	as_user gcli1 env npm_lifecycle_event=postinstall /bin/sh -c 'cat ~/.npmrc' > /dev/null 2>&1
	i=$((i + 1))
done
as_user gcli2 "$(agent_of gcli2)" -c 'cat ~/.aws/credentials' > /dev/null 2>&1
sleep 3
calls=$(grep -c 'member=Notify' "$OUT/monitor.log")
if [ "$calls" = 6 ]; then ok "6 notifications in the minute: one for three reads of one file in one session, then the burst limit"; else bad "$calls Notify calls, not 6"; fi
expect "the bus carried the Mac's title" "$OUT/monitor.log" 'string "Claude Code was stopped reading your AWS credentials"'
expect "the bus carried the Mac's words, guard named by its installed path" "$OUT/monitor.log" 'string "Nothing was read. It tried to read “~/.aws/credentials”, using “cat”. If you did not ask for this, stop the agent. To allow it once you know why, see /usr/local/bin/guard log."'
expect "the notifier asked the service what it shows" "$OUT/monitor.log" "member=GetCapabilities"
expect_not "gcli1's notifier was told nothing of gcli2's block" "$OUT/monitor.log" "/home/gcli2"
if [ "$STANDIN" = yes ]; then
	n=$(wc -l < "$OUT/notified.jsonl")
	if [ "$n" = 6 ]; then ok "the stand-in service was given 6 notifications"; else bad "the stand-in service was given $n"; fi
	expect "the service read the summary and body as sent" "$OUT/notified.jsonl" '"summary": "Claude Code was stopped reading your AWS credentials", "body": "Nothing was read. It tried to read “~/.aws/credentials”, using “cat”. If you did not ask for this, stop the agent. To allow it once you know why, see /usr/local/bin/guard log."'
	expect "from Guard, with no action and no hint, as the server's settings last" "$OUT/notified.jsonl" '"app_name": "Guard", "replaces_id": 0, "app_icon": ""'
	expect "the notifier logs each posted block" "$OUT/notify-desktop.log" "posted block "
	if wait_for "$OUT/notified.jsonl" "A package was stopped 4 more times" 90; then ok "the held blocks are summed once the minute has room, under who was stopped"; else bad "no summary: $(tail -n 3 "$OUT/notified.jsonl")"; fi
else
	expect "with no service, the notifier says why and posts nothing" "$OUT/notify-desktop.log" "could not post block "
fi
echo "== guardd-linux stopped and back"
systemctl stop "$UNIT"
as_user gcli1 "$GUARD" status > "$OUT/status-stopped.txt" 2>&1
expect "guard status says guardd-linux is not answering" "$OUT/status-stopped.txt" "Guard is not running: guardd-linux is not answering on $SOCKET"
if wait_for "$OUT/monitor.log" 'string "Guard has stopped working"' 30; then ok "the notifier told of guardd-linux's stop"; else bad "no stop notice"; fi
expect "the stop notice says what is at risk and what to do" "$OUT/monitor.log" "It has not answered for 15 seconds, so agents may reach your private files. It usually restarts by itself; if not, run /usr/local/bin/guard status."
if [ "$(stat -c '%a %u %F' /run/guard/blocks.jsonl 2> /dev/null)" = "600 0 regular file" ]; then
	ok "the blocks are kept beside the socket, root's, mode 600"
else
	bad "the kept blocks: $(stat -c '%a %u %F' /run/guard/blocks.jsonl 2>&1)"
fi
systemctl start "$UNIT"
if wait_for "$OUT/monitor.log" 'string "Guard is working again"' 30; then ok "the notifier told of guardd-linux's return"; else bad "no return notice"; fi
as_user gcli1 "$GUARD" log > "$OUT/log1-restarted.txt" 2>&1
expect "after a restart gcli1's guard log still shows its earlier block" "$OUT/log1-restarted.txt" "Stopped “cat” from reading “~/.aws/credentials” (AWS credentials, rule R-001)"
expect_not "and still none of gcli2's" "$OUT/log1-restarted.txt" "/home/gcli2"
as_user gcli1 "$GUARD" status > "$OUT/status-restarted.txt" 2>&1
expect "and status counts none made since the restart" "$OUT/status-restarted.txt" "Blocks of yours since guardd-linux started: 0, of the newest 1,000 it keeps."
expect_not "no notice that an agent with root could stop Guard" "$OUT/monitor.log" "Guard is protecting less than it should"
if pgrep -u gcli1 -f "$GUARD notify" > /dev/null; then ok "the desktop notifier runs on"; else bad "the desktop notifier ended"; fi

echo "== no desktop"
install -d -m 0700 -o gcli1 -g gcli1 "$NOBUS"
as_user gcli1 env XDG_RUNTIME_DIR="$NOBUS" "$GUARD" notify > "$OUT/notify-headless.log" 2>&1 &
wait_for "$OUT/notify-headless.log" "watching guardd-linux for blocks" 10
as_user gcli1 "$(agent_of gcli1)" -c 'cat ~/.aws/credentials' > /dev/null 2>&1
if wait_for "$OUT/notify-headless.log" "no session bus, so no desktop to tell" 10; then ok "with no session bus, the notifier says why and posts nothing"; else bad "headless: $(cat "$OUT/notify-headless.log")"; fi
sleep 1
if [ "$(pgrep -u gcli1 -fc "$GUARD notify")" -ge 2 ]; then ok "and runs on, beside the desktop's"; else bad "the headless notifier ended"; fi
loginctl enable-linger gcli1
i=0
while [ $i -lt 50 ] && ! systemctl is-active --quiet "user@$UID1.service"; do
	sleep 0.2
	i=$((i + 1))
done
st_enabled=$(systemctl --user -M gcli1@ is-enabled "$NOTIFY_UNIT" 2>&1)
st_active=$(systemctl --user -M gcli1@ is-active "$NOTIFY_UNIT" 2>&1)
echo "gcli1's user manager, with no desktop session: $NOTIFY_UNIT is $st_enabled, $st_active" > "$OUT/user-unit.txt"
if [ "$st_enabled" = enabled ] && [ "$st_active" = inactive ]; then
	ok "in a user manager with no desktop session the notifier is enabled and not started"
else
	bad "the user unit with no desktop: $st_enabled, $st_active"
fi
# The account's own service manager, which starts programs outside a session.
as_user gcli1 "$(agent_of gcli1)" -c "XDG_RUNTIME_DIR=/run/user/$UID1 systemctl --user start none.service; true" > "$OUT/cmd.txt" 2>&1
sleep 1
as_user gcli1 "$GUARD" log > "$OUT/log-manager.txt" 2>&1
expect "guard log names a refused connection to the service manager" "$OUT/log-manager.txt" "trying to ask the service manager to act (“/run/user/$UID1/systemd/private”)"

# ---- install again, uninstall ----
echo "== install again, then uninstall"
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off > "$OUT/install-again.log" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/install-again.log" "unchanged /etc/systemd/user/$NOTIFY_UNIT" && has "$OUT/install-again.log" "unchanged $GUARD"; then
	ok "install run again changes nothing of the command or the notifier"
else
	bad "install again: exit $rc: $(grep -e notify -e guard "$OUT/install-again.log" | head -n 5)"
fi
expect_not "and starts no notifier where no desktop runs" "$OUT/install-again.log" "the notifier runs in gcli1's"
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/setup-status.txt" 2>&1
expect "guard-setup.sh status names the notifier" "$OUT/setup-status.txt" "notifier: $NOTIFY_UNIT, enabled for every account's desktop session"
expect "guard-setup.sh status names the guard command" "$OUT/setup-status.txt" "guard command: $GUARD, reading $SOCKET"
stops_before=$(grep -c 'string "Guard has stopped working"' "$OUT/monitor.log")
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/uninstall.log" "left: none"; then ok "uninstall leaves nothing"; else bad "uninstall: exit $rc: $(tail -n 2 "$OUT/uninstall.log")"; fi
expect "uninstall disables the notifier first" "$OUT/uninstall.log" "disabled $NOTIFY_UNIT for every account"
expect "uninstall removes the guard command" "$OUT/uninstall.log" "removed $GUARD"
if [ ! -e /etc/claude-code ] && [ ! -e /etc/codex ]; then ok "uninstall removes both agents' hooks and the folders it made"; else bad "left: $(find /etc/claude-code /etc/codex 2> /dev/null | tr '\n' ' ')"; fi
if [ ! -e "$GUARD" ] && [ ! -e "/etc/systemd/user/$NOTIFY_UNIT" ] && [ ! -L "/etc/systemd/user/graphical-session.target.wants/$NOTIFY_UNIT" ] && [ ! -e /opt/guard ] && [ ! -e /run/guard ] && [ ! -e "$DLOG" ] && [ ! -e "$DLOG.1" ]; then
	ok "no guard command, no user unit, no link to it, no /opt/guard, no /run/guard and no decision log are left"
else
	bad "left: $(ls -l "$GUARD" "/etc/systemd/user/$NOTIFY_UNIT" /opt/guard "$DLOG" 2>&1 | tr '\n' ' ')"
fi
# guard-setup.sh's uninstall always removes the record of held files and
# the tripwire's own jsonl files, whoever's install made the folder (unlike
# the rest of what dlog_dir compares, which is held to whatever install
# found), so a sibling check's or an earlier run's own held file left here
# before this one started is removed too.
if [ ! -e "$HELD" ] && [ ! -e "$HELD.new" ] && [ ! -e "$HELD.failed" ] && [ ! -e "$HELD_DIR/tripwire.jsonl" ] && [ ! -e "$HELD_DIR/tripwire.jsonl.new" ]; then
	ok "uninstall removes the record of held files too, whoever's install made the folder"
else
	bad "the record of held files: $(ls -l "$HELD" "$HELD.new" "$HELD.failed" "$HELD_DIR/tripwire.jsonl" "$HELD_DIR/tripwire.jsonl.new" 2>&1 | tr '\n' ' ')"
fi
dlog_dir > "$OUT/decision-dir-after.txt"
if cmp -s "$OUT/decision-dir-before.txt" "$OUT/decision-dir-after.txt"; then
	ok "uninstall left $(dirname "$DLOG") as install found it, whatever else of Guard's it holds"
else
	bad "$(dirname "$DLOG") differs: $(diff "$OUT/decision-dir-before.txt" "$OUT/decision-dir-after.txt" | tr '\n' ' ')"
fi
find /etc/systemd/user -printf '%M %u %g %p\n' 2> /dev/null | sort > "$OUT/user-units-after.txt"
if cmp -s "$OUT/user-units-before.txt" "$OUT/user-units-after.txt"; then
	ok "uninstall left /etc/systemd/user as install found it"
else
	bad "/etc/systemd/user differs: $(diff "$OUT/user-units-before.txt" "$OUT/user-units-after.txt" | tr '\n' ' ')"
fi
st_after=$(systemctl --user -M gcli1@ is-enabled "$NOTIFY_UNIT" 2>&1)
if [ "$st_after" != enabled ]; then ok "gcli1's user manager no longer has the notifier ($st_after)"; else bad "gcli1's user manager still has it enabled"; fi
i=0
while [ $i -lt 100 ] && pgrep -u gcli1 -f "$GUARD notify" > /dev/null; do
	sleep 0.1
	i=$((i + 1))
done
if pgrep -u gcli1 -f "$GUARD notify" > /dev/null; then bad "a notifier runs on after uninstall"; else ok "each notifier ended once its program was gone"; fi
expect "the desktop notifier ended without a word" "$OUT/notify-desktop.log" "guardd-linux went away or stopped answering; reconnecting"
if [ "$(grep -c 'string "Guard has stopped working"' "$OUT/monitor.log")" = "$stops_before" ]; then
	ok "no notifier told of the stop that uninstall made"
else
	bad "a notifier told of the uninstall's stop"
fi

clean
echo "== cli-check: $pass pass, $fail FAIL"
[ "$fail" = 0 ]
