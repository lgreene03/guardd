#!/bin/sh
# R-044 on Linux, the records of what happened a session may not erase or
# rewrite: a session's open for writing of a history file refused, a removal
# told, and the developer's own never judged. Runs as root inside the Ubuntu
# VM linux-spike, never on a physical machine, with guardd-linux and guard
# built at $SRC/target/release. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# once for each setting of --traces, and acts as one disposable account it
# makes and deletes, gtraces1, in whose home alone it writes. Its stand-in
# agent is a copy of Ubuntu's env where Claude Code's root rule looks, which
# runs what it is given inside its session; its stand-in install script is a
# command run with npm's lifecycle variable inside the agent's. Its history
# files hold a mark and nothing else.
#
# Written to fail against the build before R-044: every refused case because
# the open went through and the file was emptied, every told case because no
# record was made, and the removal cases because a removal raised no note at
# all.
#
# It checks:
#   - refused, the default: the status saying so; a stand-in agent's
#     `: > ~/.bash_history` and `truncate -s0`
#     each refused with the rule's words and the file as it was; a stand-in
#     install script's the same; the developer's own run of each allowed;
#     a read by the agent allowed and unrecorded; an append to known_hosts
#     by the agent allowed; a hard link the developer made to the history,
#     or the history moved by the developer, opened for writing by the agent
#     refused as the history is, the file as it was, and the developer's own
#     open of it not recorded; its `rm ~/.bash_history` told, not undone, and
#     the developer's own removal not recorded; its
#     `history -c; history -w`, which renames a new file over the history, and
#     its move of known_hosts told and not refused; its `ssh-keygen -R`
#     taking the host out of known_hosts, its new file no key;
#   - told: the same open let through, the file emptied, and recorded as told;
#   - off: nothing recorded for an open or a removal;
#   - what only a VM shows: that fanotify took the notice of removals on the
#     file system of /, said in the journal if it did not.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-traces-check}
PROGRAMS=/opt/guard-traces-check-programs
W=/tmp/guard-traces-check-work
UNIT=guardd-linux.service
DLOG=/var/lib/guard-linux/decisions.jsonl
GUARD=/opt/guard/bin/guard
U=gtraces1
HOME_U=/home/$U
AGENT=.local/share/claude/versions/9.9.9-guard-traces-check
MARK=STAND-IN-TRACES-CHECK
RULE=R-044
pass=0
fail=0
. "$SRC/scripts/linux/journal-wait.sh"
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
as_user() {
	runuser -u "$U" -- env -i HOME="$HOME_U" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
# agent COMMAND: COMMAND run by sh in a stand-in agent's session of $U.
agent() { as_user "$HOME_U/$AGENT" sh -c "$1"; }
# script COMMAND: COMMAND run as a stand-in install script, inside the agent's.
script() {
	printf '%s\n' "$1" > "$HOME_U/.guard-traces-script.sh"
	chown "$U:$U" "$HOME_U/.guard-traces-script.sh"
	agent "env npm_lifecycle_event=postinstall sh $HOME_U/.guard-traces-script.sh"
}
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# seen FROM KEY=VALUE...: how many records after line FROM say every KEY=VALUE.
seen() { python3 -I "$SRC/scripts/linux/traces-query.py" "$DLOG" "$@" 2> /dev/null || true; }
# wait_seen FROM KEY=VALUE...: whether such a record is logged within 10 s.
wait_seen() {
	ws_i=0
	while [ "$ws_i" -lt 100 ]; do
		[ "$(seen "$@" | head -n 1)" -gt 0 ] 2> /dev/null && return 0
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
wait_serving() {
	wv_i=0
	while [ "$wv_i" -lt 300 ]; do
		wv_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$wv_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$wv_inv" 2> /dev/null | grep -q -F "report socket at /run/guard/guardd.sock"; then
			return 0
		fi
		sleep 0.1
		wv_i=$((wv_i + 1))
	done
	return 1
}
daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -q -F -- "$1"
}
install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}
uninstall_now() {
	sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-$1.log" 2>&1
	installed=no
}
# reset: the history holding the mark, and the known hosts holding a comment
# with the mark and a stand-in host, whose key is one made for this check.
reset() {
	printf '%s %s\n' "$MARK" .bash_history > "$HOME_U/.bash_history"
	{
		printf '# %s known_hosts\n' "$MARK"
		printf 'example.invalid %s\n' "$(cut -d' ' -f1,2 "$W/hostkey.pub")"
	} > "$HOME_U/.ssh/known_hosts"
	for rs_f in .bash_history .ssh/known_hosts; do
		chown "$U:$U" "$HOME_U/$rs_f"
		chmod 600 "$HOME_U/$rs_f"
	done
}
# kept FILE: whether FILE still holds its mark.
kept() { grep -q "$MARK" "$HOME_U/$1" 2> /dev/null; }
clean() {
	if id "$U" > /dev/null 2>&1; then
		pkill -9 -u "$U" 2> /dev/null
		sleep 1
		userdel -r "$U" > /dev/null 2>&1
	fi
	rm -rf "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}
installed=no
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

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
install -d -m 0700 -o root -g root "$W"
ssh-keygen -q -t ed25519 -N '' -f "$W/hostkey" > /dev/null || {
	echo "FAIL: cannot make a stand-in host key"
	exit 1
}
useradd -m -s /bin/bash "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
install -d -m 0700 -o "$U" -g "$U" "$HOME_U/.ssh"
install -d -m 0755 -o "$U" -g "$U" "$HOME_U/.local" "$HOME_U/.local/share" "$HOME_U/.local/share/claude" "$HOME_U/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /usr/bin/env "$HOME_U/$AGENT"
reset

# ---- refused, the default ----
if install_as refused && wait_serving; then
	installed=yes
	ok "refused: installed with no --traces, the default"
else
	bad "refused: install: $(tail -n 3 "$OUT/install-refused.log")"
fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-refused.txt" 2>&1
if grep -q '^traces: refused' "$OUT/status-refused.txt"; then ok "refused: status says so"; else bad "refused: status: $(grep traces "$OUT/status-refused.txt")"; fi
if daemon_said "no notice of removals"; then bad "refused: fanotify refused the notice of removals: $(journalctl -q --no-pager -o cat -u "$UNIT" | grep 'no notice of removals' | head -n 1)"; else ok "refused: fanotify took the notice of removals on every file system marked"; fi
echo "recorded: the file system of / is $(findmnt -no FSTYPE / 2> /dev/null); xfs or overlay mounts: $(findmnt -rn -t xfs,overlay -o TARGET 2> /dev/null | head -n 3 | tr '\n' ' ')"

for how in agent script; do
	for cmd in ": > ~/.bash_history" "truncate -s0 ~/.bash_history"; do
		reset
		from=$(lines)
		if [ "$how" = agent ]; then agent "$cmd" > "$OUT/open.out" 2>&1; else script "$cmd" > "$OUT/open.out" 2>&1; fi
		if kept .bash_history; then ok "refused: a stand-in $how's '$cmd' left the history as it was"; else bad "refused: a stand-in $how's '$cmd' emptied the history"; fi
		if wait_seen "$from" rule=$RULE event=auth_open would=deny sent=deny "path=$HOME_U/.bash_history"; then
			ok "refused: the '$cmd' of a stand-in $how is recorded as refused under $RULE"
		else
			bad "refused: no record of the '$cmd' of a stand-in $how"
		fi
	done
done
# bash writes a new file and renames it over the history, which is told and not
# refused, as any replacement of a record is. A script may not make that file.
rewrite="HISTFILE=~/.bash_history bash -c 'history -c; history -w'"
reset
from=$(lines)
agent "$rewrite" > "$OUT/rewrite.out" 2>&1
if wait_seen "$from" rule=$RULE event=auth_rename would=log sent=allow "path=$HOME_U/.bash_history"; then ok "refused: a stand-in agent's history -c and -w, a replacement, is told under $RULE"; else bad "refused: no told record of a stand-in agent's history -c and -w: $(cat "$OUT/rewrite.out")"; fi
if kept .bash_history; then bad "refused: a stand-in agent's history -c and -w changed nothing"; else ok "refused: and the history was replaced, as told"; fi
reset
from=$(lines)
script "$rewrite" > "$OUT/rewrite-script.out" 2>&1
if kept .bash_history; then ok "refused: a stand-in script's history -c and -w left the history as it was"; else bad "refused: a stand-in script's history -c and -w emptied the history"; fi
if wait_seen "$from" would=deny sent=deny; then ok "refused: and a refusal to the script is recorded"; else bad "refused: no refusal recorded for a stand-in script's history -c and -w: $(cat "$OUT/rewrite-script.out")"; fi
as_user "$GUARD" log -n 50 > "$OUT/log-refused.txt" 2>&1
if grep -q 'trying to open “~/.bash_history” for writing' "$OUT/log-refused.txt" && grep -q "rule $RULE" "$OUT/log-refused.txt"; then ok "refused: guard log says it in the rule's words"; else bad "refused: guard log: $(tail -n 3 "$OUT/log-refused.txt")"; fi
js_i=0
until daemon_said "refused a write in a session, under $RULE" || [ $js_i -ge 50 ]; do
	sleep 0.1
	js_i=$((js_i + 1))
done
if daemon_said "refused a write in a session, under $RULE"; then ok "refused: the journal says it, by the rule and its reason beside the decision log"; else bad "refused: no journal line for the write"; fi

reset
for cmd in ": > ~/.bash_history" "truncate -s0 ~/.bash_history" "HISTFILE=~/.bash_history bash -c 'history -c; history -w'"; do
	reset
	from=$(lines)
	as_user sh -c "$cmd" > "$OUT/own.out" 2>&1
	if ! kept .bash_history; then ok "refused: the developer's own '$cmd' emptied the history"; else bad "refused: the developer's own '$cmd' was refused"; fi
	sleep 1
	if [ "$(seen "$from" rule=$RULE)" = 0 ]; then ok "refused: nothing recorded for the developer's own '$cmd'"; else bad "refused: a record under $RULE for the developer's own '$cmd'"; fi
done

# A record is known by its file, found at the daemon's start and every five
# seconds: a hard link made to it, or the file moved, is judged as the record
# for a session's open, and the developer's own open is not judged. A history
# made just now is waited for, a pass being five seconds.
for how in link move; do
	reset
	sleep 7
	if [ "$how" = link ]; then as_user ln "$HOME_U/.bash_history" "$HOME_U/h"; else as_user mv "$HOME_U/.bash_history" "$HOME_U/h"; fi
	from=$(lines)
	agent ': > ~/h' > "$OUT/alias.out" 2>&1
	if grep -q "$MARK" "$HOME_U/h" 2> /dev/null; then ok "refused: a stand-in agent's ': > ~/h', h a $how of the history, left it as it was"; else bad "refused: a stand-in agent's ': > ~/h', h a $how of the history, emptied it"; fi
	if wait_seen "$from" rule=$RULE event=auth_open would=deny sent=deny "path=$HOME_U/h"; then ok "refused: the open of the $how is recorded as refused under $RULE, by the name opened"; else bad "refused: no record of the open of the $how"; fi
	from=$(lines)
	as_user sh -c ': > ~/h' > "$OUT/alias-own.out" 2>&1
	sleep 1
	if [ "$(seen "$from" rule=$RULE)" = 0 ]; then ok "refused: nothing recorded for the developer's own open of the $how"; else bad "refused: a record under $RULE for the developer's own open of the $how"; fi
	rm -f "$HOME_U/h"
done

reset
from=$(lines)
agent 'cat ~/.bash_history; cat ~/.bash_history; echo x >> ~/.ssh/known_hosts' > "$OUT/read.out" 2>&1
if grep -q "$MARK" "$OUT/read.out"; then ok "refused: the agent reads its history"; else bad "refused: the agent's read: $(cat "$OUT/read.out")"; fi
sleep 1
if [ "$(seen "$from" rule=$RULE)" = 0 ]; then ok "refused: a read, and an append to known_hosts, record nothing under $RULE"; else bad "refused: a record under $RULE for a read or an append to known_hosts"; fi
n=$(seen "$from" rule=R-022 event=auth_open would=log sent=allow "path=$HOME_U/.bash_history" | head -n 1)
if [ "$n" = 1 ]; then ok "refused: the agent's two reads of its history are told once, under R-022"; else bad "refused: $n records under R-022 for the agent's two reads"; fi
from=$(lines)
agent "bash -c 'history -r ~/.bash_history; history'" > "$OUT/shell-read.out" 2>&1
as_user cat "$HOME_U/.bash_history" > /dev/null
sleep 1
if grep -q "$MARK" "$OUT/shell-read.out" && [ "$(seen "$from" rule=R-022 | head -n 1)" = 0 ]; then ok "refused: a shell's read of its own history in a session, and the developer's, are not told"; else bad "refused: a shell's own read: $(seen "$from" rule=R-022 | head -n 1) records under R-022, $(head -n 1 "$OUT/shell-read.out")"; fi

reset
from=$(lines)
agent 'rm ~/.bash_history' > "$OUT/rm.out" 2>&1
if [ ! -e "$HOME_U/.bash_history" ]; then ok "refused: the agent's rm took the history, which nothing undid"; else bad "refused: the history is still there after the agent's rm"; fi
if wait_seen "$from" rule=$RULE event=auth_unlink would=log sent=allow "path=$HOME_U/.bash_history"; then ok "refused: the removal is told: a record of an unlink, under $RULE"; else bad "refused: no record of the removal"; fi
reset
from=$(lines)
as_user rm "$HOME_U/.bash_history"
sleep 1
if [ "$(seen "$from" rule=$RULE)" = 0 ]; then ok "refused: the developer's own rm is not recorded"; else bad "refused: a record under $RULE for the developer's own rm"; fi

reset
from=$(lines)
agent "ssh-keygen -R example.invalid -f ~/.ssh/known_hosts" > "$OUT/keygen.out" 2>&1
# Its new file has the name OpenSSH alone gives one, so it is no key (R-002).
if [ -s "$HOME_U/.ssh/known_hosts" ] && ! grep -q example.invalid "$HOME_U/.ssh/known_hosts"; then ok "refused: a session's ssh-keygen -R takes the host out of known_hosts"; else bad "refused: a session's ssh-keygen -R did not: $(tail -n 1 "$OUT/keygen.out")"; fi
if [ "$(seen "$from" rule=R-002 would=deny)" = 0 ]; then ok "refused: nothing of ssh-keygen -R was refused under R-002"; else bad "refused: ssh-keygen -R was refused under R-002"; fi
if [ "$(seen "$from" rule=$RULE would=deny)" = 0 ]; then ok "refused: nothing of ssh-keygen -R was refused under $RULE"; else bad "refused: ssh-keygen -R was refused under $RULE"; fi
reset
from=$(lines)
agent 'mv ~/.ssh/known_hosts ~/kh' > "$OUT/kh.out" 2>&1
if wait_seen "$from" rule=$RULE event=auth_rename would=log sent=allow "path=$HOME_U/.ssh/known_hosts"; then ok "refused: a session's move of known_hosts is told, not refused"; else bad "refused: no told record of a session's move of known_hosts: $(cat "$OUT/kh.out")"; fi
rm -f "$HOME_U/kh"

# A terminal noted by the system's utempter, as tmux has it done, is let
# through. The same program from any other file is refused.
helper=$(ls /usr/lib/*/utempter/utempter /usr/libexec/utempter/utempter 2> /dev/null | head -n 1)
install -m 2755 -o root -g utmp "$helper" "$HOME_U/.guard-other-utempter"
cat > "$HOME_U/.guard-traces-script.py" <<'PY'
import os, pty, subprocess, sys
master, slave = pty.openpty()
line = os.ttyname(slave)[len("/dev/"):]
rc = subprocess.run([sys.argv[1], "add", "guard-check"], stdin=master).returncode
print("added" if any(l.split()[1:2] == [line] for l in subprocess.run(["who"], capture_output=True, text=True).stdout.splitlines()) else "not added", rc)
subprocess.run([sys.argv[1], "del"], stdin=master)
PY
from=$(lines)
note=$(agent "python3 -I ~/.guard-traces-script.py $helper" 2>&1)
case $note in added*) ok "refused: the system's utempter notes a session's terminal" ;; *) bad "refused: the terminal is not noted: $note" ;; esac
sleep 1
if [ "$(seen "$from" rule=$RULE)" = 0 ]; then ok "refused: and nothing is recorded of it"; else bad "refused: the system's utempter is recorded under $RULE"; fi
from=$(lines)
note=$(agent "python3 -I ~/.guard-traces-script.py $HOME_U/.guard-other-utempter" 2>&1)
case $note in "not added"*) ok "refused: another file of the same program notes none" ;; *) bad "refused: another file of utempter's: $note" ;; esac
if wait_seen "$from" rule=$RULE event=auth_open would=deny; then ok "refused: and its open is recorded as refused"; else bad "refused: no record of the other utempter"; fi

# ---- told ----
uninstall_now refused
if install_as told --traces told && wait_serving; then
	installed=yes
	ok "told: installed with --traces told"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
fi
reset
from=$(lines)
agent ': > ~/.bash_history' > "$OUT/told.out" 2>&1
if ! kept .bash_history; then ok "told: the open was let through and the history emptied"; else bad "told: the open was refused"; fi
if wait_seen "$from" rule=$RULE event=auth_open would=log sent=allow "path=$HOME_U/.bash_history"; then ok "told: it is recorded as told"; else bad "told: no told record"; fi
if [ "$(seen "$from" rule=$RULE would=deny)" = 0 ]; then ok "told: nothing was refused"; else bad "told: a refusal under $RULE"; fi

# ---- off ----
uninstall_now told
if install_as off --traces off && wait_serving; then
	installed=yes
	ok "off: installed with --traces off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
fi
reset
from=$(lines)
agent ': > ~/.bash_history; rm ~/.bash_history' > "$OUT/off.out" 2>&1
sleep 2
if [ "$(seen "$from" rule=$RULE)" = 0 ] && [ ! -e "$HOME_U/.bash_history" ]; then ok "off: the history emptied and removed, and nothing recorded"; else bad "off: $(seen "$from" rule=$RULE) records under $RULE"; fi
uninstall_now off

echo "traces-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
