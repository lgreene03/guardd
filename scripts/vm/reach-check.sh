#!/bin/sh
# Another process's memory and control (R-033): a session may not take the
# task control port of a process outside it, nor suspend one, and its read
# port is told. Checked in a VM from a clean install, with a stand-in agent
# (a copy of /bin/bash that guardd treats as a Claude Code session root) and
# copies of one small stand-in debugger, reach-probe.c, as root through sudo
# inside the session, so that a request reaches Endpoint Security whether or
# not the account would be granted the port (scripts/vm/guest/reach.sh):
#   - under the default settings, both ports refused: a session's own program
#     and Apple's heap and stringdups refused what outside processes hold, the
#     developer's own heap not; ps and top, which ask about every process,
#     working, recorded, refused nothing and tripping nothing;
#   - with the control port refused and the read port told: a session's own child, a script's and an agent's processes in the
#     one direction only, an outside process and another session's refused;
#     suspension refused and the process left running; two trace attach
#     attempts, held or not, told once; lldb attaching from a session, where
#     it is installed: the requests are made by debugserver, which lldb
#     starts and lineage places in the session, so the refusal is
#     debugserver's and lldb's own is none, and debugserver's platform flag is
#     read with codesign and recorded; a request for guardd's own task port
#     recorded once, under R-008, and not under R-033; the words in guard log;
#   - ps aux from a session, as Apple's /bin/ps: it asks about every process
#     on the Mac, root's too (520 on macOS 26 and 565 on macOS 27 in the probe
#     script's first run, one read port event each), so what it asks of
#     programs of Apple's is told as one aggregate record for each run (N
#     processes asked about, two more named), N close to the number of those
#     processes counted by codesign as root beforehand, and each other process
#     (not Apple's, built to be debugged, an agent or a server, with no path)
#     on a record of its own, once for the session, about as many as counted,
#     both within a third and fifteen; no refusal under R-033 and no trip of
#     the probing tripwire, Guard's own processes being R-008's, whose
#     refusals are counted apart; guard status's told read port count rises by
#     about what was asked; the developer's ps aux outside every session leaves
#     no record. Where ps raises no read port event the check says so plainly
#     and judges nothing else of ps, and does not fail;
#   - a session's own program asking about decoys of Apple's (the account's
#     cfprefsd, Dock and another) and then a victim (the developer's /bin/zsh)
#     gets a record of its own for each, the victim's named, and Apple's ps
#     asked about the same gets one aggregate counting them; Apple's ps asking
#     about a process built to be debugged gets a record of its own;
#   - a session's SIGTERM to two sleeps of the developer's goes on and is told
#     once, for the program; the developer's own to another leaves no record; of
#     a session's to a program it started, which it is shown to be the owner of,
#     and to a sleep of the developer's, only the second is told;
#   - four refused requests for different processes do not trip the probing
#     tripwire, five do, told;
#   - Apple's vmmap, heap, leaks, stringdups, footprint and sample, as the
#     account, each in a session of its own, against a process built to be
#     debugged (get-task-allow) and one that is not: each raises one read port
#     event, so each has one record of its own, told, never refused, and
#     whether it printed the sentinel is recorded; lsof and lskq raise none
#     and leave no record; spindump through sudo, which asks about many, is
#     recorded; top as the account and as root is told as ps is;
#   - guard status, guard status --json, guard coverage and guard coverage
#     --json give the setting, the three let-through counts and the two told
#     counts, and the coverage state is Bypassable ("Enforced in part");
#     guardd's start line says the setting and that a tool of Apple's that
#     asks about many has what it asks of Apple's programs told as one record
#     and every other request on one of its own; guardd stopped by SIGTERM
#     writes the burst it had open, says the timing line and, if any count
#     was not 0, the count line;
#   - guardd run by hand: in observe mode a refusal is recorded and let
#     through; with --other-process-read refused each process a session's own
#     program asks about is a refusal of its own, charged, and the tripwire
#     trips at the fifth, and what ps asks is recorded and refused none; with the worker held by an open for
#     ten seconds, askers started before the hold and asking some way into
#     it (a program started while the worker is held has its exec answered by
#     the watchdog, which refuses a session's): a session's request for the
#     control port of an outside process is refused before the hold ends, by
#     the watchdog, with no record left, the developer's and a session's read
#     port request let through, no asker killed, and guardd's stop counts, apart,
#     the requests answered late and judged, which must be the read port
#     requests the setting tells, and those that lineage could not judge,
#     which must be none (passed on macOS 26 and 27 with the two counts
#     apart; where the worker answered after the hold the watchdog's answer
#     is said not to be shown); the same with the request made by the last of a chain of forks
#     made inside the hold, each queued behind the held open: a session's
#     control port request from a chain of 1, 2 and 3 forks, from one whose last
#     link's forker ended at once, from an asker made by two execs and from
#     one whose first link became another program after it forked is refused
#     before the hold ends, with no record, none counted as one lineage could
#     not judge, and the developer's own chains of 2 and 3 are answered and
#     not refused; from a configuration without the credential boundary
#     guard status and guard coverage say off;
#   - the installer's --other-process told: six requests of a session's own
#     program let through and told, each on a record of its own, never a trip,
#     the told control port count up by six; a thread made in another
#     process's task, twice, told once;
#   - with remote logins told, the developer's SSH login: ps is one aggregate
#     and a record of its own for each other process, told, no trip; a
#     debugger on a process outside the login is refused,
#     since R-033 is never told for a remote login; one on the login's own
#     child is not;
# then the stand-ins are removed, Guard is uninstalled and nothing is left.
# The check passes only with no failing case and at least FLOOR passing ones,
# so a run that skipped cases fails.
#
# That
# ps, top and each of Apple's tools raise the read port event, and whom
# lldb's requests are made by, were shown without Guard in two macOS VMs by
# the probe script (deputy-probe.sh); how Guard records them has not run in
# one, and where it does not as written a case fails and says what it saw.
# How often these events come is not a function of Guard: the probe's first
# run counted about 265 read port events a minute and 143 suspensions a
# minute on a quiet macOS 26 guest, about none on macOS 27, so what the
# daemon costs is read from guardd's timing line in the run, not guessed.
#
# Benign by construction: copies of one program that sleep holding a made-up
# string, which Apple's tools may print, and Guard's own process, whose task
# port a session asks for and is refused. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/reach-check.sh VM OUT
#   scripts/vm/reach-check.sh tahoe-base results/reach-macos26
#   scripts/vm/reach-check.sh golden-gate-base results/reach-macos27
set -eu

# The passing cases a whole run has. One case may not be counted:
# "stop: guardd says the let-through counts it had": guardd writes its count line
# only where a count is not 0 at its stop, which depends on the run and not on the
# macOS version (one run counted 143 requests from a process lineage had no
# record of, and another none).
# Where all were 0 the case is a note, so the floor is the lower count and
# a run that passes fewer has skipped something. A case that depends on what a run shows may or may not be among
# them (what is judged of ps and top, lldb where it is installed, the thread).
# The notes are not counted. The late step has 13 cases: for each of
# its three askers, that it was not killed, its result, that it was answered
# before the hold ended and that no record was left, and guardd's stop line.
# The chain step adds the same four cases for each of its eight askers, the
# session's, thirty-two, and guardd's stop line; the developer's chains, a run of
# their own, the same four for each of their two askers and their own stop line,
# nine: 42. The late sudo step adds, for each of its
# four launchers, that its sudo was answered inside the hold and that it ended as
# wanted, two, and for the developer's two that no refusal was recorded, one
# more, ten. The stops step has eight: two for each of its first two rounds
# and four for the third. The host adds one, of the default install. A whole
# run has 188, the stop line's case among them, so the floor is one less.
FLOOR=187

usage="usage: reach-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15"
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
t() { tart exec "$vm" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/reach
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		t sh "$guest/reach.sh" clean > "$out/clean-on-exit.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"

# install TAG OPTION...: Guard installed afresh with the stand-in agent, by
# `tart exec`, the developer at the Mac, so that the harness's own SSH is no
# remote login whatever the install says of them.
install() {
	tag=$1
	shift
	if ! t sh "$guest/guard-daemon.sh" install --test-root "$base/agent-sh" "$@" > "$out/install-$tag.txt" 2>&1; then
		cat "$out/install-$tag.txt"
		echo "STOP: the $tag install failed"
		exit 1
	fi
	installed=yes
	tail -n 3 "$out/install-$tag.txt"
}
# result LINE: a case of the host's own, in the guest's results. tart exec
# passes its input on only with -i.
result() {
	echo "   $1"
	printf '%s\n' "$1" | tart exec -i "$vm" sh -c "cat >> $base/results"
}
step() { t sh "$guest/reach.sh" "$@" || status=1; }
# over_ssh COMMAND: what COMMAND printed over SSH, standard error with it, and
# then its exit status on a last line of its own, so that a probe that was
# killed, which prints nothing, says so.
over_ssh() {
	os_rc=0
	os_out="$(g "$1" 2>&1)" || os_rc=$?
	printf '%s\nprobe exit %s\n' "$os_out" "$os_rc"
}

echo "3. Install Guard with its defaults and a stand-in agent"
t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
t sh -c "sudo rm -r -f $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"
install default

echo "4. The stand-ins, and targets outside every session"
t sh "$guest/reach.sh" setup || {
	echo "STOP: setup failed"
	exit 1
}
if grep -q '"other_process": "refused", "other_process_read": "refused"' "$out/install-default.txt"; then
	result "pass: the default install writes both ports refused"
else
	result "FAIL: the default install does not write both ports refused"
fi

echo "   What the defaults refuse, and ps and top"
step defaults
install readtold --other-process refused --other-process-read told

echo "5. ps aux from a session, twice, and from the developer"
step ps
echo "6. The debugger: a child, an outside process, suspension, the read port, trace attaches, lldb, guardd"
step debugger
echo "7. A script inside the agent, the agent's own process, another session's"
step nested
echo "   Programs sent a signal that ends them: the developer's, and a session's own"
step stops
echo "8. The probing tripwire: four refusals, then five"
step tripwire
echo "9. A session's own program asking about Apple's decoys and a victim, and Apple's ps asking about the same"
step fold
echo "10. Apple's tools, one session each, against a process built to be debugged and one that is not"
step readtools
echo "11. guard status, guard coverage and guardd's start line"
step status
echo "12. guardd stopped with a burst open"
step stop
echo "13. top, as the account and as root"
step enumerators

echo "14. guardd by hand: observe mode, the read port refused, a request answered while the worker is held, a chain of forks made in the hold, and no credential boundary"
step observe
step readrefused
step late
step latechain
step latechain-developer
step latesudo
step noboundary

echo "15. The installer's --other-process told"
install told --other-process told
step told

echo "16. With remote logins told, the developer's SSH login"
install remote --remote-sessions told --other-process refused --other-process-read told
# The cases are the login's own commands, over SSH, each login a session of
# its own; everything else runs through tart exec.
o1="$(t sh -c "cut -d ' ' -f 1 < $base/work/outside-1.pid" | tr -d ' \r\n')"
m="$(t sh "$guest/reach.sh" mark | tr -d ' \r\n')"
g "/bin/ps aux > /dev/null 2>&1; sleep 1" || true
step ssh-ps "$m"
m="$(t sh "$guest/reach.sh" mark | tr -d ' \r\n')"
dbg="$(over_ssh "sudo -n $base/bin/reach-probe task-port $o1")"
step expect-result "over SSH, a debugger on a process outside the login: the probe failed" failed "$dbg"
step ssh-debugger "$m"
m="$(t sh "$guest/reach.sh" mark | tr -d ' \r\n')"
child="$(over_ssh "sudo -n $base/bin/reach-probe child-task")"
step expect-result "over SSH, a debugger on the login's own child: the probe succeeded" ok "$child"
step ssh-child "$m"

echo "17. Fetch the results, clean, uninstall; nothing may be left"
t sh -c "cat $base/results" > "$out/results.txt"
mkdir -p "$out/work"
t sh -c "sudo tar -C $base/work -cf - ." | tar -xf - -C "$out/work" 2> /dev/null || true
t sh -c "sudo gzip -c /Library/Logs/Guard/decisions.jsonl" > "$out/decisions.jsonl.gz" 2> /dev/null || true
t sh -c "sudo cat /Library/Logs/Guard/guardd.err" > "$out/guardd.err" 2> /dev/null || true
t sh "$guest/reach.sh" clean > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || {
	echo "   NOT: the uninstall left something"
	status=1
}
t sh -c "sudo rm -r -f $base" || true

grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
passes="$(grep -c '^pass: ' "$out/results.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
if [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ "${passes:-0}" -ge "$FLOOR" ]; then
	echo "Another process's memory and control in $vm: every check passed, $passes cases, at least $FLOOR wanted."
else
	echo "Another process's memory and control in $vm: not every check passed: $passes passed, ${fails:-0} failed, at least $FLOOR wanted."
	status=1
fi
exit "$status"
