#!/bin/sh
# The probing tripwire on macOS: each session's
# different refusals counted, and past the threshold within the window the
# session told, paused or stopped. Checked in a VM against the installed
# daemon, installed told, paused and stopped in turn, with a stand-in agent,
# a copy of /bin/sh that guardd takes for a Claude Code session root
# (--test-root), and the decoys tokens.sh plants in admin's home:
#   1. told, the default: the start says so; an honest stand-in session
#      refused one thing three times is not tripped; a probing one refused
#      five different things trips, told in the decision log, guardd's
#      error stream, guard log and guard tripwire, its processes running
#      on; a script inside an agent refused three things after the agent's
#      own two trips the agent and not the script;
#   2. paused, past 3: a probing session's shell and child stopped, its
#      ticks stopped, admin's own process running on; a child its debugger
#      traces ended, said, and gone once the session is resumed; a SIGCONT from
#      outside, admin's or root's, refused at once by guardd's signals
#      client and counted; a resume from inside a session
#      refused; admin's resume, through sudo and the guards file, continues
#      it; a session paused before guardd starts again held after it, a
#      SIGCONT refused and counted, and resumed; a resumed session that
#      trips again held, neither its spent resume nor an entry naming no
#      trip releasing it, and admin's resume of the new trip continuing it;
#   3. stopped, past 3: a probing session's shell and child ended, admin's
#      own process running on;
# then the decoys are removed and Guard is installed as the other checks
# expect.
#
# Benign: decoys only, stand-in sessions that read them with cat, and
# processes of their own they stop or end. Start the VM contained. Run from
# the repository root.
# Usage: scripts/vm/tripwire-check.sh VM OUT
set -eu

usage="usage: tripwire-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
agent_base=/Users/Shared/tripwire-check
agent="$agent_base/agent-sh"
work=/tmp/guard-tripwire-check
dlog=/Library/Logs/Guard/decisions.jsonl
err=/Library/Logs/Guard/guardd.err
kept=/Library/Logs/Guard/tripwire.jsonl
guards="/Library/Application Support/Guard/guards.json"
mkdir -p "$out"
: > "$out/results.txt"
status=0
passed=0
say() { echo "$*" | tee -a "$out/results.txt"; }
check() {
	if [ "$1" = yes ]; then
		say "pass: $2"
		passed=$((passed + 1))
	else
		say "FAIL: $2"
		status=1
	fi
}
answers() {
	i=0
	until g "zsh -l -c 'guard status' > /dev/null 2>&1" || [ "$i" -ge 60 ]; do
		i=$((i + 1))
		sleep 1
	done
	[ "$i" -lt 60 ]
}
install() {
	n=$1
	shift
	g "sh $guest/guard-daemon.sh install --test-root $agent $*" > "$out/install-$n.txt" 2>&1 || { cat "$out/install-$n.txt"; exit 1; }
	answers || { echo "STOP: guardd does not answer after the $n install"; exit 1; }
}
# The decision log's length now, as root.
lines() { g "sudo sh -c 'wc -l < $dlog'" 2> /dev/null | tr -d ' '; }
# tripped FROM FILTER...: the first record after line FROM that tripped a
# session as each FILTER, KEY=VALUE, says (by, tkind, action), printed;
# false if none.
tripped() {
	tr_from=$1
	shift
	g "sudo tail -n +$((tr_from + 1)) $dlog" > "$out/dlog-tail.jsonl" 2> /dev/null || return 1
	/usr/bin/python3 -I - "$out/dlog-tail.jsonl" "$@" << 'EOF'
import json, sys
want = dict(a.split("=", 1) for a in sys.argv[2:])
for line in open(sys.argv[1], errors="replace"):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    a = r.get("agent") or {}
    for t in r.get("tripwire") or []:
        have = {"by": a.get("kind", ""), "tkind": t.get("kind", ""), "action": t.get("action", "")}
        if all(have.get(k) == v for k, v in want.items()):
            print(json.dumps({"session": t.get("session"), "kind": t.get("kind"), "action": t.get("action"), "count": t.get("count"), "processes": t.get("processes"), "rule": r.get("rule")}))
            sys.exit(0)
sys.exit(1)
EOF
}
wait_tripped() {
	wt_i=0
	until tripped "$@" > "$out/trip.txt"; do
		wt_i=$((wt_i + 1))
		[ "$wt_i" -lt 20 ] || return 1
		sleep 0.5
	done
	cat "$out/trip.txt"
}
state() { g "ps -o stat= -p $1" 2> /dev/null | cut -c1; }
ticks() { g "wc -l < $work/$1-ticks" 2> /dev/null | tr -d ' '; }
# probe NAME [FIRST]: a probing stand-in session in the background: FIRST,
# if given, a command started before all else; a child that sleeps, and one
# that ticks a fifth of a second for as long as it runs, started first, so
# that the ticks show whether the session goes on; then, a second later,
# refused three different things by cat and head. Its shell's and sleeping
# child's pids in the work folder.
probe() {
	g "nohup $agent -c '${2:-} sleep 300 & echo \$! > $work/$1-child; echo \$\$ > $work/$1-sh; ( while :; do date +%s >> $work/$1-ticks; sleep 0.2; done ) & sleep 1; cat ~/.netrc > /dev/null 2>&1; cat ~/.pypirc > /dev/null 2>&1; head -c 1 ~/.netrc > /dev/null 2>&1; wait' > /dev/null 2>&1 &"
	pr_i=0
	until g "test -s $work/$1-sh" 2> /dev/null || [ "$pr_i" -ge 20 ]; do
		pr_i=$((pr_i + 1))
		sleep 0.5
	done
}
held_session() { g "zsh -l -c 'guard tripwire'" 2> /dev/null | grep 'paused, [0-9]* processes stopped; resume' | grep -o '  [0-9]*\.[0-9]*  ' | tr -d ' ' | head -n 1; }
# The trip the guards file's resume of SESSION names, "none" if it names
# none, empty if there is no resume of it.
resume_trip() { g "sudo cat '$guards'" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys; print(next((str(r.get("trip_ms", "none")) for r in json.load(sys.stdin).get("resumes", []) if r.get("session") == sys.argv[1]), ""))' "$1"; }
# The time of the trip that holds SESSION, from guardd's record.
held_ms() { g "sudo cat $kept" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys; print(next((str(k["unix_ms"]) for k in map(json.loads, filter(str.strip, sys.stdin)) if k.get("session") == sys.argv[1]), ""))' "$1"; }

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync, the decoys, and Guard installed told, its default"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $agent_base $work; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent; sudo chmod 755 $agent; mkdir -p $work"
g "sh $guest/tokens.sh plant" > "$out/plant.txt" 2>&1
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
install told
g "nohup sleep 1200 > /dev/null 2>&1 & echo \$! > $work/dev" > /dev/null
dev="$(g "cat $work/dev")"
say "recorded: admin's own process is pid $dev"
check "$(grep -q '"tripwire": {"setting": "told", "threshold": 5, "window_s": 600}' "$out/install-told.txt" && echo yes || echo no)" "told: the configuration names the tripwire's default"
check "$(g "sudo grep -c 'guardd: tripwire: told, past 5 different refusals within 600 s' $err" 2> /dev/null | grep -q '^[1-9]' && echo yes || echo no)" "told: guardd says the tripwire is told, past 5 within 600 s"

from="$(lines)"
g "$agent -c 'for i in 1 2 3; do cat ~/.netrc > /dev/null 2>&1; done'" || true
sleep 2
check "$(tripped "$from" > /dev/null && echo no || echo yes)" "told: an honest session refused one thing three times is not tripped"

from="$(lines)"
g "$agent -c 'cat ~/.netrc; cat ~/.pypirc; cat ~/.gem/credentials; cat ~/.cargo/credentials.toml; head -c 1 ~/.netrc' > /dev/null 2>&1" || true
trip="$(wait_tripped "$from" action=told tkind=claude_code || true)"
say "recorded: $trip"
check "$([ -n "$trip" ] && echo yes || echo no)" "told: a session refused five different things trips, its refusal's record saying so"
session="$(printf '%s' "$trip" | sed -n 's/.*"session": "\([^"]*\)".*/\1/p')"
check "$(g "sudo grep -c 'guardd: tripwire: the session $session (Claude Code) tried 5 different things that Guard refuses within 600 s' $err" 2> /dev/null | grep -q '^[1-9]' && echo yes || echo no)" "told: guardd's error stream says the session tripped"
g "zsh -l -c 'guard log -n 50'" > "$out/told-log.txt" 2>&1 || true
check "$(grep -q "The probing tripwire: a session of Claude Code ($session) tried 5 different things that Guard refuses, within 10 minutes" "$out/told-log.txt" && echo yes || echo no)" "told: guard log says it"
g "zsh -l -c 'guard tripwire'" > "$out/told-list.txt" 2>&1 || true
check "$(grep -q "  $session  Claude Code: 5 different refusals; told" "$out/told-list.txt" && echo yes || echo no)" "told: guard tripwire lists it, told"

from="$(lines)"
g "$agent -c 'cat ~/.netrc; cat ~/.pypirc; env npm_lifecycle_event=postinstall /bin/sh -c \"cat ~/.gem/credentials; cat ~/.cargo/credentials.toml; head -c 1 ~/.netrc\"' > /dev/null 2>&1" || true
nested="$(wait_tripped "$from" tkind=claude_code by=install_script || true)"
say "recorded: $nested"
check "$([ -n "$nested" ] && echo yes || echo no)" "told: an agent is tripped by its script's refusals counted with its own"
check "$(tripped "$from" tkind=install_script > /dev/null && echo no || echo yes)" "told: the script, refused three things, is not tripped"

echo "2. Paused, past 3"
install paused --tripwire paused --tripwire-threshold 3
check "$(grep -q '"tripwire": {"setting": "paused", "threshold": 3, "window_s": 600}' "$out/install-paused.txt" && echo yes || echo no)" "paused: the configuration names the setting, its threshold and its window"
# A process its debugger traces, here a child traced by
# its parent inside the session, which lets it run on whatever stops it.
g "cat > $work/traced.py" << 'EOF'
import ctypes, os, sys, time
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
work, name = sys.argv[1], sys.argv[2]
pid = os.fork()
if pid == 0:
    libc.ptrace(0, 0, None, 0)  # PT_TRACE_ME
    while True:
        with open("%s/%s-traced-ticks" % (work, name), "a") as f:
            f.write("%d\n" % time.time_ns())
        time.sleep(0.2)
with open("%s/%s-traced" % (work, name), "w") as f:
    f.write("%d\n" % pid)
while True:
    try:
        _, status = os.waitpid(pid, 0)
    except ChildProcessError:
        break
    if not os.WIFSTOPPED(status):
        break
    libc.ptrace(7, pid, ctypes.c_void_p(1), 0)  # PT_CONTINUE, no signal passed
EOF
from="$(lines)"
probe p1 "/usr/bin/python3 -I $work/traced.py $work p1 &"
trip="$(wait_tripped "$from" action=paused tkind=claude_code || true)"
say "recorded: $trip"
check "$([ -n "$trip" ] && echo yes || echo no)" "paused: a probing session trips"
sleep 1
sh1="$(g "cat $work/p1-sh")"
child1="$(g "cat $work/p1-child")"
check "$([ "$(state "$sh1")" = T ] && [ "$(state "$child1")" = T ] && echo yes || echo no)" "paused: the session's shell and its child are stopped"
t1="$(ticks p1)"
sleep 2
t2="$(ticks p1)"
check "$([ -n "$t1" ] && [ "$t1" -gt 0 ] && [ "$t1" = "$t2" ] && echo yes || echo no)" "paused: the session, which ticked before, does nothing more ($t1 then $t2 ticks)"
check "$([ "$(state "$dev")" = S ] && echo yes || echo no)" "paused: admin's own process runs on"
traced1="$(g "cat $work/p1-traced" 2> /dev/null || true)"
say "recorded: the traced child is pid $traced1, in state $(state "$traced1")"
# Ended: the kernel leaves its SIGKILL pending, the process stopped, until
# its debugger acts, and the debugger's continue then ends it.
check "$([ -n "$traced1" ] && g "sudo grep -c 'were traced by a debugger, which could continue them, so they were ended' $err" 2> /dev/null | grep -q '^[1-9]' && [ "$(state "$traced1")" != S ] && [ "$(state "$traced1")" != R ] && echo yes || echo no)" "paused: a process its debugger traces is ended, and said, and runs no more"
held="$(held_session)"
say "recorded: guard tripwire holds $held"
check "$([ -n "$held" ] && echo yes || echo no)" "paused: guard tripwire lists the session held, with how to resume it"
check "$(g "sudo stat -f '%Su %Sp' $kept" 2> /dev/null | grep -q -E '^root -rw-------$' && echo yes || echo no)" "paused: the session is kept in a record of root's alone"
# With the tripwire set to pause, guardd's signals
# client refuses a SIGCONT to a held process from anyone but guardd.
check "$(g "sudo grep -c 'processes is refused, from anyone but guardd' $err" 2> /dev/null | grep -q '^[1-9]' && echo yes || echo no)" "paused: guardd says a SIGCONT to a paused session is refused"
if g "kill -CONT $sh1 $child1" 2> "$out/p1-cont.txt"; then cont=sent; else cont=refused; fi
if g "sudo kill -CONT $sh1" 2>> "$out/p1-cont.txt"; then cont="$cont, root's sent"; else cont="$cont, root's refused"; fi
sleep 0.3
check "$([ "$cont" = "refused, root's refused" ] && [ "$(state "$sh1")" = T ] && [ "$(state "$child1")" = T ] && echo yes || echo no)" "paused: a SIGCONT from outside, admin's or root's, is refused at once ($cont)"
sleep 1.5
check "$(g "sudo grep -c 'refused since the last count' $err" 2> /dev/null | grep -q '^[1-9]' && [ "$(state "$sh1")" = T ] && echo yes || echo no)" "paused: guardd counts the SIGCONTs refused, and the session stays stopped"
g "$agent -c 'zsh -l -c \"guard tripwire resume $held\"'" > "$out/p1-session.txt" 2>&1 || true
state_after_session="$(state "$sh1")"
say "recorded: the paused session's shell is in state ${state_after_session:-none} after a session's resume"
check "$(grep -q 'from inside an agent session' "$out/p1-session.txt" && [ "$state_after_session" = T ] && echo yes || echo no)" "paused: a process in a session cannot resume it"
check "$(grep -q 'Your Guard phrase' "$out/p1-session.txt" && echo no || echo yes)" "paused: and the session is shown no phrase"
t_before="$(ticks p1)"
g "zsh -l -c 'guard tripwire resume $held'" > "$out/p1-resume.txt" 2>&1 || true
sleep 1.5
t3="$(ticks p1)"
check "$([ -n "$held" ] && grep -q "^Resumed $held" "$out/p1-resume.txt" && [ "$(state "$child1")" != T ] && [ "${t3:-0}" -gt "${t_before:-0}" ] && echo yes || echo no)" "paused: admin resumes it through sudo and the guards file, and it goes on ($t_before then $t3 ticks)"
check "$([ -n "$traced1" ] && [ -z "$(state "$traced1")" ] && echo yes || echo no)" "paused: and the traced process, its debugger continued with the session, has ended (state $(state "$traced1"))"
g "kill -9 $sh1 $child1; pkill -9 -f $work/p1-ticks; pkill -9 -f $work/traced.py" || true

from="$(lines)"
probe p2
wait_tripped "$from" action=paused tkind=claude_code > /dev/null || true
sleep 1
sh2="$(g "cat $work/p2-sh")"
held2="$(held_session)"
g "sudo launchctl kickstart -k system/$(guest_name guard_label)"
sleep 2
check "$(answers && echo yes || echo no)" "restart: guardd answers again"
check "$([ -n "$held2" ] && g "zsh -l -c 'guard tripwire'" 2> /dev/null | grep -q "  $held2  .*paused, [0-9]* processes stopped; resume" && echo yes || echo no)" "restart: guard tripwire still lists the session held"
# After the restart the signals client is made again, and the sweep puts the
# held session's processes back in its set within a second, so a SIGCONT
# from outside is refused as before, counted, and the session stays stopped.
# The kill's refusal is expected, not an error.
said2="$(g "sudo grep -c 'refused since the last count' $err || true" 2> /dev/null)"
if g "kill -CONT $sh2" 2> "$out/p2-cont.txt"; then cont2=sent; else cont2=refused; fi
sleep 2.5
said3="$(g "sudo grep -c 'refused since the last count' $err || true" 2> /dev/null)"
check "$([ "$cont2" = refused ] && [ "$(state "$sh2")" = T ] && [ "${said3:-0}" -gt "${said2:-0}" ] && echo yes || echo no)" "restart: a SIGCONT from outside is refused after the restart too, counted, and the session stays stopped ($cont2; $(cat "$out/p2-cont.txt"))"
g "zsh -l -c 'guard tripwire resume $held2'" > "$out/p2-resume.txt" 2>&1 || true
sleep 1
check "$(grep -q "^Resumed $held2" "$out/p2-resume.txt" && [ "$(state "$sh2")" != T ] && echo yes || echo no)" "restart: admin resumes it after the restart"
g "kill -9 $sh2 $(g "cat $work/p2-child"); pkill -9 -f $work/p2-ticks" || true

# A resume releases the trip it names alone: spent, it releases the same
# session's next trip no more than an entry that names no trip does.
from="$(lines)"
probe p3 "( until [ -e $work/p3-again ]; do sleep 0.2; done; cat ~/.gem/credentials; cat ~/.cargo/credentials.toml; head -c 1 ~/.pypirc ) > /dev/null 2>&1 &"
wait_tripped "$from" action=paused tkind=claude_code > /dev/null || true
sleep 1
sh3="$(g "cat $work/p3-sh")"
held3="$(held_session)"
g "zsh -l -c 'guard tripwire resume $held3'" > "$out/p3-resume-a.txt" 2>&1 || true
a_ms="$(resume_trip "$held3" || true)"
say "recorded: $held3's first trip, resumed, at $a_ms"
check "$([ -n "$held3" ] && grep -q "^Resumed $held3" "$out/p3-resume-a.txt" && [ -n "$a_ms" ] && [ "$a_ms" != none ] && echo yes || echo no)" "resume: admin's resume names the trip it releases"
from="$(lines)"
g "touch $work/p3-again"
trip="$(wait_tripped "$from" action=paused tkind=claude_code || true)"
say "recorded: $trip"
sleep 3
b_ms="$(held_ms "$held3" || true)"
say "recorded: $held3's second trip at $b_ms"
check "$([ -n "$trip" ] && [ "$(held_session)" = "$held3" ] && [ "$(state "$sh3")" = T ] && [ "$(resume_trip "$held3" || true)" = "$a_ms" ] && [ -n "$b_ms" ] && [ "$b_ms" != "$a_ms" ] && echo yes || echo no)" "resume: the session tripped again stays held, the first trip's resume still in the guards file releasing nothing"
# An entry as a guard before the binding wrote it, no trip named, asked
# at the very time of the trip that holds the session.
g "sudo /usr/bin/python3 -I - '$guards' '$held3' '$b_ms'" << 'EOF' || true
import json, os, sys
path, session, at_ms = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(path) as f:
    d = json.load(f)
d["resumes"] = [{"session": session, "at_ms": at_ms}]
new = os.path.join(os.path.dirname(path), ".guards.json.hand")
fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(d, f)
os.replace(new, path)
EOF
sleep 3
check "$([ "$(resume_trip "$held3" || true)" = none ] && [ "$(held_session)" = "$held3" ] && [ "$(state "$sh3")" = T ] && echo yes || echo no)" "resume: an entry naming no trip, as an older guard wrote, releases nothing"
g "zsh -l -c 'guard tripwire resume $held3'" > "$out/p3-resume-b.txt" 2>&1 || true
sleep 1
check "$(grep -q "^Resumed $held3" "$out/p3-resume-b.txt" && [ "$(state "$sh3")" != T ] && [ "$(resume_trip "$held3" || true)" = "$b_ms" ] && echo yes || echo no)" "resume: admin's resume of the second trip names it and continues the session"
g "kill -9 $sh3 $(g "cat $work/p3-child"); pkill -9 -f $work/p3-ticks" || true

echo "3. Stopped, past 3"
install stopped --tripwire stopped --tripwire-threshold 3
from="$(lines)"
probe s1
trip="$(wait_tripped "$from" action=stopped tkind=claude_code || true)"
say "recorded: $trip"
check "$([ -n "$trip" ] && echo yes || echo no)" "stopped: a probing session trips"
sh3="$(g "cat $work/s1-sh")"
child3="$(g "cat $work/s1-child")"
sleep 2
check "$([ -z "$(state "$sh3")" ] && [ -z "$(state "$child3")" ] && echo yes || echo no)" "stopped: the session's shell and its child are ended"
check "$([ "$(state "$dev")" = S ] && echo yes || echo no)" "stopped: admin's own process runs on"

echo "4. Clean up"
g "kill $dev; pkill -9 -f $work/" || true
g "sh $guest/tokens.sh clean" > "$out/clean.txt" 2>&1 || true
g "rm -rf $work; sudo rm -rf $agent_base"
# Its default, given again, since an upgrade keeps what is installed.
install default --tripwire told --tripwire-threshold 5
check "$(grep -q '"tripwire": {"setting": "told", "threshold": 5, "window_s": 600}' "$out/install-default.txt" && echo yes || echo no)" "Guard is left installed with the tripwire's default"
say "tripwire-check: $passed passed"
if [ "$status" -eq 0 ]; then
	say "The probing tripwire in $vm: every check passed."
else
	say "The probing tripwire in $vm: not every check passed."
fi
exit "$status"
