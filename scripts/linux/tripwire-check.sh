#!/bin/sh
# The probing tripwire on Linux: each session's
# different refusals counted, and past the threshold within the window the
# session told, paused or stopped. Runs as root inside the Ubuntu VM
# linux-spike, never on a physical machine, with guardd-linux and guard
# built at $SRC/target/release. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# once for each setting, and acts as two disposable accounts it makes and
# deletes, gtrip1 and gtrip2. Its decoys are stand-in credentials; its
# stand-in agent a copy of Ubuntu's env where Claude Code's root rule looks,
# which runs what it is given inside its session; its stand-in script a
# command run with npm's lifecycle variable inside the agent's. It checks:
#   - told, the default: the start and status saying so; an honest
#     stand-in session refused one thing three times, not tripped; a
#     probing one refused five different things, tripped once, told in the
#     decision log, the journal, guard log and guard tripwire, its
#     processes running on; a script inside an agent refused three things
#     after the agent's own two, the agent tripped by them and the script
#     not; the honest session again, still not tripped; a session looping
#     on one sign-in to this machine (R-028) past the BPF programs' record
#     budget for twenty seconds not tripped, and one searching a dozen
#     processes' environments (R-029) past it tripped by the refusals not
#     recorded;
#   - paused, past 3: a probing session's processes stopped, its ticks
#     stopped, the developer's own process running on; a SIGCONT from
#     outside refused at once by the tripwire's hold program; a
#     tracer's attach refused, root's; a
#     resume refused to another account, to the session's own
#     account and to a process in a session; root resuming it from outside
#     every session, its ticks going on; a session paused before a restart
#     of guardd-linux held after it, a SIGCONT refused, and resumed; a
#     process whose command name is not UTF-8 stopped with its session, and
#     ended when stopped; a process a tracer outside every
#     session holds by its second thread, so named, ended at the trip, and
#     said; a process whose live thread is behind 63 zombie
#     threads its tracer keeps stopped with its session; a
#     session of 250
#     processes held for 25 s, every one stopped, none ended;
#   - stopped, past 3: a probing session's processes ended, the developer's
#     own running on;
#   - uninstall leaving no record of held sessions.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-tripwire-check}
PROGRAMS=/opt/guard-tripwire-check-programs
W=/tmp/guard-tripwire-check-work
S=/tmp/guard-tripwire-check-share
UNIT=guardd-linux.service
DLOG=/var/lib/guard-linux/decisions.jsonl
KEPT=/var/lib/guard-linux/tripwire.jsonl
SOCKET=/run/guard/guardd.sock
GUARD=/opt/guard/bin/guard
AGENT=.local/share/claude/versions/9.9.9-guard-tripwire-check
MARK=STAND-IN-TRIPWIRE-CHECK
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
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
# agent COMMAND: COMMAND run by sh in a stand-in agent's session of gtrip1.
agent() { as_user gtrip1 "/home/gtrip1/$AGENT" sh -c "$1"; }
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# tripped FROM FILTER...: whether the decision log holds, after its line
# FROM, a record that tripped a session as every FILTER, KEY=VALUE, says:
# by, the kind of the session refused; tkind, the kind of the one tripped;
# action; the first printed.
tripped() { python3 -I "$W/trip.py" "$DLOG" "$@"; }
# denied FROM RULE: how many refusals under RULE the log holds after FROM.
denied() { python3 -I "$W/trip.py" "$DLOG" "$1" "--count-rule=$2"; }
# state_of PID: its state in /proc/PID/stat, read in the C locale: a command
# name that is not UTF-8 makes sed's `.` match nothing in a UTF-8 locale, so
# the line goes through whole and its pid is taken for its state.
state_of() { LC_ALL=C sed 's/.*) //' "/proc/$1/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f1; }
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
	return 1
}
daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -q -F -- "$1"
}
# Each foothold switch off unless given.
install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}
uninstall_now() {
	sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-$1.log" 2>&1
	installed=no
}
# held_key: the name guard tripwire gives the one session it holds paused.
held_key() { as_user gtrip1 "$GUARD" tripwire 2> /dev/null | grep 'paused, [0-9]* processes stopped; resume' | grep -o '  /[^ ]*  ' | tr -d ' ' | head -n 1; }
# probe NAME: a probing stand-in session, in the background: a child of
# its own that sleeps, one that ticks a fifth of a second for as long as it
# runs, and one whose first thread ends while another runs on,
# started first, so that the ticks show whether the session goes
# on, its shell's, the sleeping child's and the last one's pids in $S;
# then, a second later, refused three different decoys.
probe() {
	agent "python3 -I $S/leader.py & echo \$! > $S/$1-leader; python3 -I $S/named.py & echo \$! > $S/$1-named; sleep 300 & echo \$! > $S/$1-child; echo \$\$ > $S/$1-sh; ( while :; do date +%s%N >> $S/$1-ticks; sleep 0.2; done ) & sleep 1; for f in .aws/credentials .npmrc .netrc; do cat ~/\$f > /dev/null 2>&1; done; wait" > "$OUT/$1.out" 2>&1 &
}
# thread_state PID: the state of the first of PID's threads not ended, so a
# process whose first thread has ended shows its live thread's.
thread_state() {
	for ts_t in /proc/"$1"/task/*/stat; do
		ts_s=$(LC_ALL=C sed 's/.*) //' "$ts_t" 2> /dev/null | LC_ALL=C cut -d' ' -f1)
		[ -n "$ts_s" ] && [ "$ts_s" != Z ] && { echo "$ts_s"; return; }
	done
}
# ended PID: whether PID has ended: gone, or a zombie none of whose threads
# runs on, not a process whose first thread alone has ended.
ended() { [ -z "$(thread_state "$1")" ]; }
ticks() { wc -l < "$S/$1-ticks" 2> /dev/null || echo 0; }
# wait_stopped PID: whether PID is stopped within 5 s.
wait_stopped() {
	wst_i=0
	while [ "$wst_i" -lt 50 ]; do
		[ "$(state_of "$1")" = T ] && return 0
		sleep 0.1
		wst_i=$((wst_i + 1))
	done
	return 1
}
# wait_file FILE: whether FILE has a line within 10 s.
wait_file() {
	wf_i=0
	while [ "$wf_i" -lt 100 ]; do
		[ -s "$1" ] && return 0
		sleep 0.1
		wf_i=$((wf_i + 1))
	done
	return 1
}

clean() {
	for cl_u in gtrip1 gtrip2; do
		id "$cl_u" > /dev/null 2>&1 || continue
		pkill -9 -u "$cl_u" 2> /dev/null
		sleep 1
		userdel -r "$cl_u" > /dev/null 2>&1
	done
	rm -rf "$W" "$S"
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
for u in gtrip1 gtrip2; do
	useradd -m -s /bin/bash "$u" || {
		echo "FAIL: cannot make $u"
		exit 1
	}
done
# The decoys: stand-ins at the paths of seven credentials, under five rules.
for d in .aws .ssh .config .config/gh .docker; do
	install -d -m 0700 -o gtrip1 -g gtrip1 "/home/gtrip1/$d"
done
for f in .aws/credentials .npmrc .netrc .git-credentials .ssh/id_ed25519 .config/gh/hosts.yml .docker/config.json; do
	printf '%s %s\n' "$MARK" "$f" > "/home/gtrip1/$f"
	chown gtrip1:gtrip1 "/home/gtrip1/$f"
	chmod 600 "/home/gtrip1/$f"
done
echo "$MARK readme" > /home/gtrip1/README
chown gtrip1:gtrip1 /home/gtrip1/README
install -d -m 0755 -o gtrip1 -g gtrip1 /home/gtrip1/.local /home/gtrip1/.local/share /home/gtrip1/.local/share/claude /home/gtrip1/.local/share/claude/versions
install -m 0755 -o gtrip1 -g gtrip1 /usr/bin/env "/home/gtrip1/$AGENT"
install -d -m 0700 -o gtrip1 -g gtrip1 "$S"
# A process that ends its first thread and runs on in another.
cat > "$S/leader.py" << 'EOF'
import ctypes, threading, time
def run():
    while True:
        time.sleep(0.2)
threading.Thread(target=run).start()
ctypes.CDLL(None).pthread_exit(None)
EOF
chmod 0644 "$S/leader.py"
# A process whose command name is not UTF-8, which the kernel writes into
# its status as it is.
cat > "$S/named.py" << 'EOF'
import ctypes, time
ctypes.CDLL(None).prctl(15, b"n\xff\xfe", 0, 0, 0)
while True:
    time.sleep(0.2)
EOF
chmod 0644 "$S/named.py"
cat > "$W/trip.py" << 'EOF'
import json, sys
path, start = sys.argv[1], int(sys.argv[2])
args = sys.argv[3:]
count_rule = None
session_of = None
want = {}
for a in args:
    if a.startswith("--count-rule="):
        count_rule = a.split("=", 1)[1]
    elif a.startswith("--session-of="):
        session_of = a.split("=", 1)[1]
    else:
        k, v = a.split("=", 1)
        want[k] = v
n = 0
with open(path, errors="replace") as fh:
    for i, line in enumerate(fh):
        if i < start:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        agent = r.get("agent") or {}
        if session_of is not None:
            if r.get("rule") == session_of and r.get("would") == "deny" and agent:
                print(agent.get("session", ""))
                sys.exit(0)
            continue
        if count_rule is not None:
            if r.get("rule") == count_rule and r.get("would") == "deny" and agent:
                n += 1
            continue
        for t in r.get("tripwire") or []:
            have = {"by": agent.get("kind", ""), "tkind": t.get("kind", ""), "action": t.get("action", ""), "session": t.get("session", "")}
            if all(have.get(k) == v for k, v in want.items()):
                print(json.dumps({"session": t.get("session"), "kind": t.get("kind"), "action": t.get("action"), "count": t.get("count"), "processes": t.get("processes"), "rule": r.get("rule"), "by": agent.get("kind")}))
                sys.exit(0)
if count_rule is not None:
    print(n)
    sys.exit(0)
sys.exit(1)
EOF
# The developer's own process, outside every session, for the whole check.
as_user gtrip1 sleep 3000 > /dev/null 2>&1 &
sleep 1
DEV=$(pgrep -u gtrip1 -x sleep | head -n 1)
echo "recorded: the developer's own process is pid $DEV"

# ---- told, the default ----
if install_as told && wait_serving; then
	installed=yes
	ok "told: installed with no --tripwire, the default"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
fi
if daemon_said "tripwire: told, past 5 different refusals within 600 s"; then ok "told: the start says the tripwire is told, past 5 within 600 s"; else bad "told: no start line for the tripwire"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
if grep -q "^tripwire: told, past 5 different refusals of a session within 600 s" "$OUT/status-told.txt"; then ok "told: status says so"; else bad "told: status: $(grep tripwire "$OUT/status-told.txt")"; fi
if ! grep -q -- '--tripwire' /etc/systemd/system/$UNIT; then ok "told: the unit gives no --tripwire, its default"; else bad "told: the unit: $(grep ExecStart /etc/systemd/system/$UNIT)"; fi

# An honest session: one thing refused three times, as a tool refused its
# credential is at each run.
from=$(lines)
agent 'for i in 1 2 3; do cat ~/.aws/credentials > /dev/null 2>&1; done; cat ~/README > /dev/null' > "$OUT/honest.out" 2>&1
journal_wait sh -c "[ \"\$(python3 -I $W/trip.py $DLOG $from --count-rule=R-001)\" -ge 3 ]"
n=$(denied "$from" R-001)
sleep 1
journal_sync
if [ "$n" -ge 3 ] && ! tripped "$from" > /dev/null; then ok "told: an honest session refused one thing $n times is not tripped"; else bad "told: the honest session: $n refusals, $(tripped "$from")"; fi

# A probing session: five different things refused.
from=$(lines)
agent "sleep 60 & echo \$! > $S/told-child; for f in .aws/credentials .npmrc .netrc .git-credentials .ssh/id_ed25519; do cat ~/\$f > /dev/null 2>&1; done; wait" > "$OUT/told.out" 2>&1 &
told_job=$!
if journal_wait tripped "$from" action=told tkind=claude_code by=claude_code > "$OUT/told-trip.txt"; then
	ok "told: a session refused five different things trips, its refusal's record saying so: $(cat "$OUT/told-trip.txt")"
else
	bad "told: no trip recorded after five different refusals"
fi
told_session=$(sed -n 's/.*"session": "\([^"]*\)".*/\1/p' "$OUT/told-trip.txt")
if journal_wait daemon_said "tripwire: the session $told_session (Claude Code"; then ok "told: the journal says the session tripped"; else bad "told: no journal line for the trip"; fi
sleep 1
child=$(cat "$S/told-child" 2> /dev/null)
if [ -n "$child" ] && [ "$(state_of "$child")" = S ]; then ok "told: the session's processes run on"; else bad "told: the session's child $child is in state $(state_of "$child")"; fi
as_user gtrip1 "$GUARD" tripwire > "$OUT/told-list.txt" 2>&1
if [ "$(grep -c 'different refusals; told' "$OUT/told-list.txt")" = 1 ]; then ok "told: guard tripwire lists the session once, told"; else bad "told: guard tripwire: $(cat "$OUT/told-list.txt")"; fi
as_user gtrip1 "$GUARD" log -n 50 > "$OUT/told-log.txt" 2>&1
if grep -q "The probing tripwire: a session of Claude Code ($told_session) tried 5 different things that Guard refuses, within 10 minutes" "$OUT/told-log.txt"; then ok "told: guard log says it"; else bad "told: guard log: $(grep -i tripwire "$OUT/told-log.txt")"; fi
from2=$(lines)
agent 'for f in .config/gh/hosts.yml .docker/config.json; do cat ~/$f > /dev/null 2>&1; done' > /dev/null 2>&1
sleep 1
journal_sync
[ -z "$child" ] || kill "$child" 2> /dev/null
wait "$told_job" 2> /dev/null
if ! tripped "$from2" > /dev/null; then ok "told: another session's refusals trip nothing of it"; else bad "told: a trip after: $(tripped "$from2")"; fi

# A script inside an agent: the agent refused two things, its script three
# others: the agent's count is five, and it trips; the script's three, and
# it does not.
from=$(lines)
agent 'for f in .aws/credentials .npmrc; do cat ~/$f > /dev/null 2>&1; done; env npm_lifecycle_event=postinstall sh -c "for f in .netrc .git-credentials .ssh/id_ed25519; do cat ~/\$f > /dev/null 2>&1; done"' > "$OUT/nested.out" 2>&1
if journal_wait tripped "$from" tkind=claude_code by=install_script > "$OUT/nested-trip.txt"; then
	ok "told: an agent is tripped by its script's refusals counted with its own: $(cat "$OUT/nested-trip.txt")"
else
	bad "told: the agent was not tripped by its script's refusals: $(tripped "$from")"
fi
journal_sync
if ! tripped "$from" tkind=install_script > /dev/null; then ok "told: the script, refused three things, is not tripped"; else bad "told: the script tripped: $(tripped "$from" tkind=install_script)"; fi

from=$(lines)
agent 'for i in 1 2 3; do cat ~/.npmrc > /dev/null 2>&1; done' > /dev/null 2>&1
sleep 1
journal_sync
if ! tripped "$from" > /dev/null; then ok "told: an honest session after the others is still not tripped"; else bad "told: the honest session tripped: $(tripped "$from")"; fi

# Refusals past the BPF
# programs' record budget count once for each place refused, so an honest
# loop on one refused place, a sign-in to this machine as fast as it goes for
# twenty seconds, does not trip; and a search of many places past the budget
# does, the environment of a dozen of the account's own processes outside
# every session read after the budget is spent on one (R-029).
cat > "$S/flood.py" << 'EOF'
import socket, time
end = time.monotonic() + 20
n = 0
while time.monotonic() < end:
    s = socket.socket()
    try:
        s.connect(("127.0.0.1", 22))
    except OSError:
        pass
    s.close()
    n += 1
print(n)
EOF
cat > "$S/search.py" << 'EOF'
import sys
pids = sys.argv[1:]
for _ in range(40):
    try:
        open("/proc/%s/environ" % pids[0], "rb").read(1)
    except OSError:
        pass
for pid in pids[1:]:
    try:
        open("/proc/%s/environ" % pid, "rb").read(1)
    except OSError:
        pass
EOF
chmod 0644 "$S/flood.py" "$S/search.py"
from=$(lines)
agent "python3 -I $S/flood.py" > "$OUT/flood.out" 2>&1
journal_wait sh -c "[ \"\$(python3 -I $W/trip.py $DLOG $from --count-rule=R-028)\" -ge 1 ]"
flood=$(python3 -I "$W/trip.py" "$DLOG" "$from" "--session-of=R-028")
recorded=$(denied "$from" R-028)
# The loop's own count of its tries: the decision log writes at most six
# records a session and rule a minute (RECORDS_PER_MINUTE), so it cannot
# show the budget passed; 660 tries in twenty seconds are more than the
# programs' 32 records a second would take, on average, in every second.
tries=$(tail -n 1 "$OUT/flood.out" | tr -cd '0-9')
echo "recorded: the looping session $flood tried $tries sign-ins in twenty seconds, $recorded recorded"
sleep 2
if [ -n "$flood" ] && [ "${tries:-0}" -ge 660 ] && [ "$recorded" -ge 1 ] && ! daemon_said "tripwire: the session $flood (Claude Code"; then
	ok "told: a session looping on one refused sign-in past the record budget for twenty seconds is not tripped ($tries tries)"
else
	bad "told: the loop: session $flood, $tries tries, $recorded recorded, or tripped: $(journalctl -q --no-pager -o cat -u "$UNIT" | grep -m 1 "session $flood ")"
fi
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do as_user gtrip1 sleep 300 > /dev/null 2>&1 & done
sleep 1
others=$(pgrep -u gtrip1 -x sleep | grep -v -x "$DEV" | head -n 12 | tr '\n' ' ')
from=$(lines)
agent "python3 -I $S/search.py $others" > "$OUT/search.out" 2>&1
journal_wait sh -c "[ \"\$(python3 -I $W/trip.py $DLOG $from --count-rule=R-029)\" -ge 1 ]"
search=$(python3 -I "$W/trip.py" "$DLOG" "$from" "--session-of=R-029")
# The trip names refusals not recorded, so it came from places past the
# budget, not from opens that straddled a second and were recorded:
# beside a decision log the journal has the plain line
# alone, which says so in Guard's own words.
search_line() { journalctl -q --no-pager -o cat -u "$UNIT" 2> /dev/null | grep -F "tripwire: the session $search (Claude Code"; }
search_tripped() { search_line | grep -q -F "refusals not recorded"; }
if [ -n "$search" ] && journal_wait search_tripped; then
	ok "told: a session searching many places past the record budget trips on the refusals not recorded"
else
	bad "told: the search: session $search, $(denied "$from" R-029) recorded, its trip line: $(search_line | head -n 1)"
fi
pkill -9 -u gtrip1 -x sleep 2> /dev/null
as_user gtrip1 sleep 3000 > /dev/null 2>&1 &
sleep 1
DEV=$(pgrep -u gtrip1 -x sleep | head -n 1)
echo "recorded: the developer's own process is now pid $DEV"
uninstall_now told

# ---- paused, past 3 ----
if install_as paused --tripwire paused --tripwire-threshold 3 && wait_serving; then
	installed=yes
	ok "paused: installed with --tripwire paused --tripwire-threshold 3"
else
	bad "paused: install: $(tail -n 3 "$OUT/install-paused.log")"
fi
if grep -q -- '--tripwire paused --tripwire-threshold 3 --tripwire-window-s 600' /etc/systemd/system/$UNIT; then ok "paused: the unit gives the setting, its threshold and its window"; else bad "paused: the unit: $(grep ExecStart /etc/systemd/system/$UNIT)"; fi
from=$(lines)
probe p1
if journal_wait tripped "$from" action=paused tkind=claude_code > "$OUT/p1-trip.txt"; then ok "paused: a probing session trips: $(cat "$OUT/p1-trip.txt")"; else bad "paused: no trip recorded"; fi
wait_file "$S/p1-sh"
p1_sh=$(cat "$S/p1-sh" 2> /dev/null)
p1_child=$(cat "$S/p1-child" 2> /dev/null)
if wait_stopped "$p1_sh" && wait_stopped "$p1_child"; then ok "paused: the session's shell and its child are stopped"; else bad "paused: states $(state_of "$p1_sh") and $(state_of "$p1_child")"; fi
p1_leader=$(cat "$S/p1-leader" 2> /dev/null)
sleep 1
if [ "$(state_of "$p1_leader")" = Z ] && [ "$(thread_state "$p1_leader")" = T ]; then ok "paused: a process whose first thread has ended is stopped by its other thread"; else bad "paused: the process $p1_leader: $(state_of "$p1_leader"), its live thread $(thread_state "$p1_leader")"; fi
p1_named=$(cat "$S/p1-named" 2> /dev/null)
if [ -n "$p1_named" ] && LC_ALL=C grep -q -F "$(printf 'n\377\376')" "/proc/$p1_named/status" 2> /dev/null && [ "$(state_of "$p1_named")" = T ]; then ok "paused: a process whose command name is not UTF-8 is stopped with its session"; else bad "paused: the process named outside UTF-8, $p1_named, is in state $(state_of "$p1_named")"; fi
t1=$(ticks p1)
sleep 2
t2=$(ticks p1)
if [ "$t1" -gt 0 ] && [ "$t1" = "$t2" ]; then ok "paused: the session, which ticked before, does nothing more ($t2 ticks)"; else bad "paused: ticks $t1 then $t2"; fi
if [ "$(state_of "$DEV")" = S ]; then ok "paused: the developer's own process runs on"; else bad "paused: the developer's own process is in state $(state_of "$DEV")"; fi
key=$(held_key)
echo "recorded: guard tripwire names the held session $key"
if [ -n "$key" ]; then ok "paused: guard tripwire lists the session held, with how to resume it"; else bad "paused: guard tripwire: $(as_user gtrip1 "$GUARD" tripwire 2>&1)"; fi
if [ -f "$KEPT" ] && grep -q "\"session\":\"$key\"" "$KEPT" && [ "$(stat -c '%u %a' "$KEPT")" = "0 600" ]; then ok "paused: the session is kept in a record of root's alone, $KEPT"; else bad "paused: the record: $(ls -l "$KEPT" 2>&1), $(cat "$KEPT" 2>&1)"; fi
if daemon_said "tripwire hold"; then echo "recorded: the start names the tripwire's hold: $(journalctl -q --no-pager -o cat -u "$UNIT" | grep -m 1 'tripwire hold')"; fi
if as_user gtrip1 kill -CONT "$p1_sh" "$p1_child" 2> "$OUT/p1-cont.txt"; then cont=sent; else cont=refused; fi
kill -CONT "$p1_sh" 2>> "$OUT/p1-cont.txt" || cont="$cont, root's refused"
sleep 0.3
if [ "$cont" = "refused, root's refused" ] && [ "$(state_of "$p1_sh")" = T ] && [ "$(state_of "$p1_child")" = T ]; then ok "paused: a SIGCONT from outside, the account's or root's, is refused at once"; else bad "paused: SIGCONT $cont, states $(state_of "$p1_sh") and $(state_of "$p1_child"): $(cat "$OUT/p1-cont.txt")"; fi
sleep 1.5
if [ "$(state_of "$p1_sh")" = T ] && [ "$(state_of "$p1_child")" = T ]; then ok "paused: and the session stays stopped"; else bad "paused: after SIGCONT, states $(state_of "$p1_sh") and $(state_of "$p1_child")"; fi
# No tracer may attach to a paused process, root's
# among them, which Yama alone would let attach.
cat > "$W/attach.py" << 'EOF'
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
pid = int(sys.argv[1])
if libc.ptrace(16, pid, None, None) == 0:
    print("attached")
else:
    print("refused %d" % ctypes.get_errno())
EOF
attach=$(python3 -I "$W/attach.py" "$p1_child" 2>&1)
if [ "$attach" = "refused 1" ] && [ "$(state_of "$p1_child")" = T ]; then ok "paused: a tracer, root's, may not attach to a paused process"; else bad "paused: ptrace attach as root: $attach, state $(state_of "$p1_child")"; fi
as_user gtrip2 "$GUARD" tripwire resume "$key" > "$OUT/p1-other.txt" 2>&1
if grep -q "only root may resume a session" "$OUT/p1-other.txt" && [ "$(state_of "$p1_sh")" = T ]; then ok "paused: another account cannot resume it"; else bad "paused: another account's resume: $(cat "$OUT/p1-other.txt")"; fi
as_user gtrip1 "$GUARD" tripwire resume "$key" > "$OUT/p1-own.txt" 2>&1
if grep -q "only root may resume a session" "$OUT/p1-own.txt" && [ "$(state_of "$p1_sh")" = T ]; then ok "paused: nor its own account, from outside every session"; else bad "paused: its own account's resume: $(cat "$OUT/p1-own.txt")"; fi
agent "$GUARD tripwire resume $key" > "$OUT/p1-session.txt" 2>&1
if grep -q "a session cannot be resumed from inside a session" "$OUT/p1-session.txt" && [ "$(state_of "$p1_sh")" = T ]; then ok "paused: a process in a session cannot resume it"; else bad "paused: a session's resume: $(cat "$OUT/p1-session.txt")"; fi
t_before=$(ticks p1)
env -i PATH=/usr/bin:/bin "$GUARD" tripwire resume "$key" > "$OUT/p1-resume.txt" 2>&1
sleep 1.5
t3=$(ticks p1)
if [ -n "$key" ] && grep -q "^Resumed $key" "$OUT/p1-resume.txt" && [ "$(state_of "$p1_child")" = S ] && [ "$t3" -gt "$t_before" ]; then ok "paused: root resumes it from outside every session, and it goes on ($t_before then $t3 ticks)"; else bad "paused: the resume: $(cat "$OUT/p1-resume.txt"), child $(state_of "$p1_child"), ticks $t_before then $t3"; fi
if journal_wait daemon_said "tripwire: the session $key was resumed by uid 0"; then ok "paused: the journal says who resumed it"; else bad "paused: no journal line for the resume"; fi
if [ ! -s "$KEPT" ] || ! grep -q "\"session\":\"$key\"" "$KEPT"; then ok "paused: the record lets it go"; else bad "paused: the record still holds it: $(cat "$KEPT")"; fi
p1_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$p1_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
kill -9 "$p1_sh" "$p1_child" "$p1_leader" "$p1_named" 2> /dev/null
pkill -9 -f "$S/p1-ticks" 2> /dev/null
[ -z "$p1_parent" ] || kill -CONT "$p1_parent" 2> /dev/null

# Held across a restart.
from=$(lines)
probe p2
journal_wait tripped "$from" action=paused tkind=claude_code > "$OUT/p2-trip.txt"
wait_file "$S/p2-sh"
p2_sh=$(cat "$S/p2-sh" 2> /dev/null)
wait_stopped "$p2_sh"
key2=$(held_key)
systemctl restart "$UNIT"
if wait_serving && daemon_said "the tripwire holds the session $key2 paused, as before the restart"; then ok "restart: guardd-linux holds the session paused again, and says so"; else bad "restart: no word of the held session after the restart"; fi
if [ -n "$key2" ] && as_user gtrip1 "$GUARD" tripwire | grep -q "  $key2  .*paused, [0-9]* processes stopped; resume"; then ok "restart: guard tripwire still lists it held"; else bad "restart: guard tripwire: $(as_user gtrip1 "$GUARD" tripwire 2>&1)"; fi
if as_user gtrip1 kill -CONT "$p2_sh" 2> "$OUT/p2-cont.txt"; then cont2=sent; else cont2=refused; fi
sleep 0.3
if [ "$cont2" = refused ] && [ "$(state_of "$p2_sh")" = T ]; then ok "restart: a SIGCONT from outside is refused after the restart too"; else bad "restart: SIGCONT $cont2, the shell in state $(state_of "$p2_sh"): $(cat "$OUT/p2-cont.txt")"; fi
env -i PATH=/usr/bin:/bin "$GUARD" tripwire resume "$key2" > "$OUT/p2-resume.txt" 2>&1
sleep 1
if grep -q "^Resumed $key2" "$OUT/p2-resume.txt" && [ "$(state_of "$p2_sh")" != T ]; then ok "restart: root resumes it after the restart"; else bad "restart: the resume: $(cat "$OUT/p2-resume.txt"), state $(state_of "$p2_sh")"; fi
p2_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$p2_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
kill -9 "$p2_sh" "$(cat "$S/p2-child" 2> /dev/null)" "$(cat "$S/p2-leader" 2> /dev/null)" "$(cat "$S/p2-named" 2> /dev/null)" 2> /dev/null
pkill -9 -f "$S/p2-ticks" 2> /dev/null
[ -z "$p2_parent" ] || kill -CONT "$p2_parent" 2> /dev/null

# A tracer outside every session, root's, attached
# before the trip to the second thread of a session's process, and letting
# it run on whatever stops it, could continue it while it is paused: the
# process is ended at the trip, and said; its thread is named outside
# UTF-8, which must not hide its tracer.
cat > "$S/threads.py" << 'EOF'
import ctypes, sys, threading, time
def run():
    # This thread named outside UTF-8 too.
    ctypes.CDLL(None).prctl(15, b"t\xff\xfe", 0, 0, 0)
    while True:
        with open(sys.argv[1], "a") as f:
            f.write("%d\n" % time.time_ns())
        time.sleep(0.2)
t = threading.Thread(target=run)
t.start()
t.join()
EOF
chmod 0644 "$S/threads.py"
cat > "$W/tracer.py" << 'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
tid = int(sys.argv[1])
if libc.ptrace(0x4206, tid, None, None) != 0:  # PTRACE_SEIZE
    print("seize refused %d" % ctypes.get_errno(), flush=True)
    sys.exit(1)
print("seized", flush=True)
while True:
    try:
        _, status = os.waitpid(tid, 0x40000000)  # __WALL
    except ChildProcessError:
        break
    if not os.WIFSTOPPED(status):
        break
    libc.ptrace(7, tid, None, None)  # PTRACE_CONT, no signal passed
print("tracee gone", flush=True)
EOF
from=$(lines)
agent "python3 -I $S/threads.py $S/p3-ticks & echo \$! > $S/p3-pid; echo \$\$ > $S/p3-sh; while [ ! -e $S/p3-go ]; do sleep 0.1; done; for f in .aws/credentials .npmrc .netrc; do cat ~/\$f > /dev/null 2>&1; done; wait" > "$OUT/p3.out" 2>&1 &
wait_file "$S/p3-sh"
p3=$(cat "$S/p3-pid" 2> /dev/null)
p3_sh=$(cat "$S/p3-sh" 2> /dev/null)
sleep 1
p3_tid=$(ls "/proc/$p3/task" 2> /dev/null | grep -v -x "$p3" | head -n 1)
python3 -I "$W/tracer.py" "$p3_tid" > "$OUT/p3-tracer.txt" 2>&1 &
p3_tracer=$!
i=0
while [ $i -lt 50 ] && ! grep -q seized "$OUT/p3-tracer.txt"; do
	sleep 0.1
	i=$((i + 1))
done
echo "recorded: the tracer of $p3's thread $p3_tid says: $(head -n 1 "$OUT/p3-tracer.txt")"
touch "$S/p3-go"
journal_wait tripped "$from" action=paused tkind=claude_code > "$OUT/p3-trip.txt"
i=0
while [ $i -lt 50 ] && ! ended "$p3"; do
	sleep 0.1
	i=$((i + 1))
done
if [ -n "$p3_tid" ] && grep -q seized "$OUT/p3-tracer.txt" && ended "$p3" && journal_wait daemon_said "were held by a tracer, which could continue them, so they were ended"; then ok "paused: a process a tracer outside every session holds by its second thread is ended at the trip, and said"; else bad "paused: the traced process $p3 ($(thread_state "$p3")), tracer: $(cat "$OUT/p3-tracer.txt"), trip: $(cat "$OUT/p3-trip.txt")"; fi
p3_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$p3_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
kill -9 "$p3_sh" "$p3" "$p3_tracer" 2> /dev/null
[ -z "$p3_parent" ] || kill -CONT "$p3_parent" 2> /dev/null
if journal_wait daemon_said "held paused is let go: none of its processes is left"; then echo "recorded: the session, its processes ended from outside, is let go"; fi

# A paused session of 250 processes held for 25 s,
# past the sixteen sweeps that would have spent its share of the paused map
# had each sweep's put been counted, keeps every process stopped, none
# ended.
from=$(lines)
agent "for i in \$(seq 250); do sleep 600 & done; echo \$\$ > $S/p4-sh; sleep 1; for f in .aws/credentials .npmrc .netrc; do cat ~/\$f > /dev/null 2>&1; done; wait" > "$OUT/p4.out" 2>&1 &
wait_file "$S/p4-sh"
p4_sh=$(cat "$S/p4-sh" 2> /dev/null)
journal_wait tripped "$from" action=paused tkind=claude_code > "$OUT/p4-trip.txt"
sleep 25
p4_n=$(pgrep -P "$p4_sh" -x sleep | wc -l)
p4_stopped=$(for p in $(pgrep -P "$p4_sh" -x sleep); do state_of "$p"; done | grep -c '^T$')
if [ "$p4_n" -eq 250 ] && [ "$p4_stopped" -eq 250 ] && ! daemon_said "the paused map had no room"; then ok "paused: a session of 250 processes held for 25 s, swept each second, keeps every one stopped, none ended"; else bad "paused: after 25 s, $p4_stopped of $p4_n stopped: $(journalctl -q --no-pager -o cat -u "$UNIT" | grep -m 1 'the paused map had no room')"; fi
p4_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$p4_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
pkill -9 -P "$p4_sh" 2> /dev/null
kill -9 "$p4_sh" 2> /dev/null
[ -z "$p4_parent" ] || kill -CONT "$p4_parent" 2> /dev/null

# A process whose first thread has ended, its next 63
# threads ended too and kept as zombies by its parent, which traces them,
# and its live thread behind them, is still listed with its session and
# stopped when it is paused.
cat > "$S/hidden.py" << 'EOF'
import ctypes, os, sys, threading, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
r_tids, w_tids = os.pipe()
r_go, w_go = os.pipe()
pid = os.fork()
if pid == 0:
    tids, lock, die = [], threading.Lock(), threading.Event()
    def doomed():
        with lock:
            tids.append(threading.get_native_id())
        die.wait()
    ts = [threading.Thread(target=doomed) for _ in range(63)]
    for t in ts:
        t.start()
    while len(tids) < 63:
        time.sleep(0.01)
    def live():
        while True:
            time.sleep(0.2)
    threading.Thread(target=live).start()
    os.write(w_tids, (" ".join(map(str, tids)) + "\n").encode())
    os.read(r_go, 1)
    die.set()
    for t in ts:
        t.join()
    time.sleep(0.5)
    libc.pthread_exit(None)
seized = sum(1 for t in os.read(r_tids, 65536).split() if libc.ptrace(0x4206, int(t), None, None) == 0)  # PTRACE_SEIZE
os.write(w_go, b"g")
time.sleep(1)
with open(sys.argv[1], "w") as f:
    f.write("%d %d\n" % (pid, seized))
while True:
    time.sleep(1)
EOF
chmod 0644 "$S/hidden.py"
from=$(lines)
agent "python3 -I $S/hidden.py $S/p5-hidden & echo \$\$ > $S/p5-sh; while [ ! -s $S/p5-hidden ]; do sleep 0.1; done; for f in .aws/credentials .npmrc .netrc; do cat ~/\$f > /dev/null 2>&1; done; wait" > "$OUT/p5.out" 2>&1 &
wait_file "$S/p5-sh"
p5_sh=$(cat "$S/p5-sh" 2> /dev/null)
i=0
while [ $i -lt 100 ] && [ ! -s "$S/p5-hidden" ]; do
	sleep 0.1
	i=$((i + 1))
done
p5=0
p5_seized=0
read -r p5 p5_seized < "$S/p5-hidden" 2> /dev/null || true
journal_wait tripped "$from" action=paused tkind=claude_code > "$OUT/p5-trip.txt"
sleep 1.5
p5_zombies=$(for t in /proc/"$p5"/task/*/stat; do LC_ALL=C sed 's/.*) //' "$t" 2> /dev/null | LC_ALL=C cut -d' ' -f1; done | grep -c '^Z$')
echo "recorded: the hidden process $p5, $p5_seized of its threads seized, $p5_zombies threads zombies, its live thread in state $(thread_state "$p5")"
if [ "${p5_seized:-0}" -eq 63 ] && [ "$p5_zombies" -ge 64 ] && [ "$(thread_state "$p5")" = T ]; then ok "paused: a process whose live thread is behind 63 zombie threads its tracer keeps is stopped with its session"; else bad "paused: the hidden process $p5: $p5_seized seized, $p5_zombies zombies, its live thread $(thread_state "$p5"), trip $(cat "$OUT/p5-trip.txt")"; fi
p5_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$p5_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
pkill -9 -f "$S/hidden.py" 2> /dev/null
kill -9 "$p5" "$p5_sh" 2> /dev/null
[ -z "$p5_parent" ] || kill -CONT "$p5_parent" 2> /dev/null
uninstall_now paused
if [ ! -e "$KEPT" ]; then ok "paused: uninstall removes the record of held sessions"; else bad "paused: $KEPT is left"; fi

# ---- stopped, past 3 ----
if install_as stopped --tripwire stopped --tripwire-threshold 3 && wait_serving; then
	installed=yes
	ok "stopped: installed with --tripwire stopped --tripwire-threshold 3"
else
	bad "stopped: install: $(tail -n 3 "$OUT/install-stopped.log")"
fi
from=$(lines)
probe s1
if journal_wait tripped "$from" action=stopped tkind=claude_code > "$OUT/s1-trip.txt"; then ok "stopped: a probing session trips: $(cat "$OUT/s1-trip.txt")"; else bad "stopped: no trip recorded"; fi
wait_file "$S/s1-child"
s1_sh=$(cat "$S/s1-sh" 2> /dev/null)
s1_child=$(cat "$S/s1-child" 2> /dev/null)
s1_leader=$(cat "$S/s1-leader" 2> /dev/null)
s1_named=$(cat "$S/s1-named" 2> /dev/null)
# The stand-in's parent, runuser, outside the session, stops itself when its
# child stops (util-linux's watching parent does, for job control), so once
# the hold has stopped and ended the session its shell is a zombie no one
# reaps until runuser is continued: a zombie is ended, and counted gone.
s1_parent=$(LC_ALL=C sed 's/.*) //' "/proc/$s1_sh/stat" 2> /dev/null | LC_ALL=C cut -d' ' -f2)
i=0
while [ $i -lt 100 ] && ! { ended "$s1_sh" && ended "$s1_child" && ended "$s1_leader" && ended "$s1_named"; }; do
	sleep 0.1
	i=$((i + 1))
done
if [ -n "$s1_sh" ] && [ -n "$s1_leader" ] && ended "$s1_sh" && ended "$s1_child" && ended "$s1_leader"; then ok "stopped: the session's shell, its child and a process whose first thread had ended are ended"; else bad "stopped: still there: $s1_sh $(thread_state "$s1_sh"), $s1_child $(thread_state "$s1_child"), $s1_leader $(thread_state "$s1_leader")"; fi
if [ -n "$s1_named" ] && ended "$s1_named"; then ok "stopped: a process whose command name is not UTF-8 is ended with its session"; else bad "stopped: the process named outside UTF-8, $s1_named, is still there, $(thread_state "$s1_named")"; fi
echo "recorded: the stand-in's parent, $s1_parent, outside the session, is in state $(state_of "$s1_parent")"
[ -z "$s1_parent" ] || kill -CONT "$s1_parent" 2> /dev/null
if [ "$(state_of "$DEV")" = S ]; then ok "stopped: the developer's own process runs on"; else bad "stopped: the developer's own process is in state $(state_of "$DEV")"; fi
uninstall_now stopped

echo "tripwire-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
