#!/bin/sh
# Host test of the analyser's check (scripts/vm/analyse-check.sh and
# guest/analyse.sh), for its cases outside every session: the syntax of each
# script; those guest steps, run in a folder of this test's own with stand-ins
# for sudo, the account, the log guardd writes and the guard command, and the
# real analyser over records made here in the form guardd writes them; that each
# case fails where the log, the alert or guard's words are not what it wants;
# and the driver, with a stand-in tart and ssh: the order of its steps, Guard
# installed again at the level decisions, and a failing step or result failing
# the run. Nothing here starts a VM, runs guardd or opens a credential.
#
# The analyser is GUARD_ANALYSE, or the build in CARGO_TARGET_DIR; without one
# the test fails. GUARD_ANALYSE=none leaves the guest's cases out, and says so.
#
# Usage: sh scripts/vm/test-analyse-check.sh
set -u
name=test-analyse-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/analyse-check.sh
guest=$here/guest/analyse.sh
repo=$(cd "$here/../.." && pwd -P)

syntax "$driver" "$guest"

for words in "found this outside every agent session" "programs outside every agent session that opened" "or set a program to start by itself"; do
	grep -q -F "says \"$words\"" "$guest" && grep -v assert "$repo/crates/guard/src/words.rs" | grep -q -F "$words" && pass "the guest looks for words guard says: $words" || fail "guard does not say, or the guest does not look for: $words"
done
grep -q -F 'guard-analyse: alert {} by {} ({}) outside every session' "$repo/crates/analyse/src/run.rs" && grep -q -F -- 'by credential_sweep (shadow) outside every session$' "$guest" && grep -q -F -- 'by startup_entry (shadow) outside every session$' "$guest" && pass "watch's line of such an alert is one the guest allows it" || fail "watch's line of such an alert is not the one the guest allows"

analyse=${GUARD_ANALYSE:-}
if [ -z "$analyse" ]; then
	for c in "${CARGO_TARGET_DIR:-$repo/target}/debug/guard-analyse" "${CARGO_TARGET_DIR:-$repo/target}/release/guard-analyse"; do
		[ -x "$c" ] && analyse=$c && break
	done
fi
# "none" leaves those cases out by choice; a build that is only missing fails,
# so a run without them is not taken for a whole one.
if [ "$analyse" = none ]; then
	analyse=
	echo "note: GUARD_ANALYSE=none, so the guest's cases are not run"
elif [ ! -x "$analyse" ]; then
	fail "no built guard-analyse at '${analyse:-${CARGO_TARGET_DIR:-$repo/target}}': build it with cargo build -p analyse, name one in GUARD_ANALYSE, or leave its cases out with GUARD_ANALYSE=none"
	analyse=
fi

# ---- the guest's steps ----
# world NAME: a stand-in guest in $T/NAME, the guest script a copy that names it.
world() {
	w=$T/$1
	mkdir -p "$w/base" "$w/logs" "$w/support" "$w/home" "$w/bin" "$w/canned" "$w/guest"
	cp "$here/guest/tally-parse.sh" "$repo/scripts/linux/behave-judge.py" "$w/guest/"
	sed -e "s|^base=.*|base=$w/base|" -e "s|^home=.*|home=$w/home|" -e "s|^bin=.*|bin=$w/bin/guard-analyse|" -e "s|^support=.*|support=$w/support|" \
		-e "s|^logs=.*|logs=$w/logs|" -e "s|^guard=.*|guard=$w/bin/guard|" -e "s|^judge=.*|judge=$w/guest/behave-judge.py|" -e "s|^planter=.*|planter=$w/analyse-plant|" "$guest" > "$w/guest/analyse.sh"
	: > "$w/base/results"
	: > "$w/logs/findings.jsonl"
	echo '{}' > "$w/support/analyse.json"
	"$PY" -I - "$w/canned" "$w/logs/decisions.jsonl" << 'EOF'
import json, sys
KEY, AWS, KUBE, NPM = [("R-002", ".ssh/id_ed25519"), ("R-001", ".aws/credentials"), ("R-015", ".kube/config"), ("R-003", ".npmrc")]
token = lambda pid: "501:501:20:501:20:%d:100000:%d" % (pid, pid)
agent = {"kind": "claude_code", "session": "1.1", "root_token": token(400)}
def record(event, pid, program, parent, target, rule=None, who=None):
    refused = who is not None and rule is not None
    said = "deny" if refused else "allow"
    code = {"signing_id": None, "team_id": None}
    return {"schema": 1, "ts": "", "run": "run1", "seq": 0, "mode": "enforce", "event": event, "msg_version": 8, "actor": {"pid": pid, "token": token(pid), "path": program, **code}, "target": target, "parent_token": token(parent), "responsible_token": None, "agent": who, "marker": None, "would": said, "sent": said, "cache": False, "rule": rule, "latency_us": 3, "case": None}
def started(pid, program, parent):
    return record("auth_exec", pid, "/bin/zsh", parent, {"type": "process", "pid": pid, "token": token(pid), "path": program, "signing_id": None, "team_id": None})
def opened(pid, program, parent, what, who=None):
    return record("auth_open", pid, program, parent, {"type": "file", "path": "/Users/anlyck/" + what[1]}, what[0], who)
def write(name, records):
    open("%s/%s.jsonl" % (sys.argv[1], name), "w").write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records))
four = [KEY, AWS, KUBE, NPM]
python = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
sweep = [opened(600, python, 500, f) for f in four]
shell = started(500, "/bin/bash", 450)
write("outside-python-all", [shell] + sweep)
write("outside-python-decisions", sweep)
write("outside-live", [shell] + sweep)
write("outside-cat-all", [shell] + [opened(610 + i, "/bin/cat", 500, f) for i, f in enumerate(four)])
write("outside-tools-all", [shell] + [opened(620 + i, "/Users/anlyck/work/outside/stand-in-" + t, 500, f) for i, (t, f) in enumerate(zip(["ssh", "aws", "kubectl", "npm"], four))])
write("outside-others-all", [shell] + [opened(620 + i, "/Users/anlyck/bin/other%d" % i, 500, f) for i, f in enumerate(four)])
write("outside-same-all", [shell] + [opened(620 + i, "/Users/anlyck/work/outside/stand-in-ssh", 500, four[0]) for i in range(4)])
write("outside-session-all", [opened(630, python, 400, f, agent) for f in four])
write("outside-guard-all", [started(640, "/Library/Application Support/Guard/bin/guard", 450)])
def put(pid, program, name, who=None, event="auth_create", at="/Users/anlyck/Library/LaunchAgents/com.example.guard-analyse-check.%s.plist"):
    r = record(event, pid, program, 500, {"type": "file", "path": at % name}, "R-013", who)
    r["actor"]["code"] = {"cdhash": "00", "platform": program.startswith(("/bin/", "/Library/Developer/")), "cs_flags": 0}
    return r
plant = "/private/tmp/analyse-plant"
write("startup-python", [put(700, python, "python")])
write("startup-cp", [put(701, "/bin/cp", "cp")])
write("startup-program", [put(702, plant, "program")])
write("startup-tool", [put(703, python, "tool-a"), put(703, python, "tool-b")])
write("startup-again", [put(704, python, n, event="auth_open") for n in ("tool-a", "tool-b")])
write("startup-session", [put(705, python, "session", agent)])
write("startup-twice", [put(702, plant, "program"), put(702, plant, "program", event="auth_open")])
write("startup-other", [put(704, python, "tool-c")])
let = put(705, python, "session", agent)
let["would"] = let["sent"] = "allow"
write("startup-let", [let])
write("startup-guard", [put(706, "/bin/cp", "local.guard.guardd", at="/Library/LaunchDaemons/%s.plist")])
r = started(90, "/bin/ls", 1)
r["ts"] = "2026-11-21T09:59:00.000000Z"
open(sys.argv[2], "w").write(json.dumps(r, separators=(",", ":")) + "\n")
EOF
	# log NAME: the records of the case, numbered on from the log's last and in
	# its run. Of them, only as many as the file most says. Those of a start-up
	# case come a minute after what is there, as a case waits for its note.
	cat > "$w/bin/log" << 'EOF'
#!/bin/sh
exec python3 -I -c '
import datetime, json, os, sys
src, dst, stand = sys.argv[1:]
last = json.loads(open(dst).readlines()[-1]) if os.path.getsize(dst) else {"run": "run1", "seq": -1}
form = "%Y-%m-%dT%H:%M:%S.%fZ"
later = datetime.datetime.strptime(last["ts"], form) + datetime.timedelta(seconds=60) if "/startup-" in src else None
run, last = last["run"], last["seq"]
most = int(open(stand + "/most").read()) if os.path.exists(stand + "/most") else 99
with open(dst, "a") as out:
    for i, line in enumerate(open(src)):
        if i >= most:
            break
        r = json.loads(line)
        r["run"] = run
        r["seq"] = last + 1 + i
        r["ts"] = "2026-11-21T10:%02d:%02d.000000Z" % divmod((last + 1 + i) % 3600, 60)
        if later:
            r["ts"] = (later + datetime.timedelta(seconds=i)).strftime(form)
        out.write(json.dumps(r, separators=(",", ":")) + "\n")
' "$STAND/canned/$1.jsonl" "$STAND/logs/decisions.jsonl" "$STAND"
EOF
	# sudo for the account runs nothing: the log gets what guardd would have
	# written of the case its command names. For root it runs the command, but
	# where that starts watch.
	cat > "$w/bin/sudo" << 'EOF'
#!/bin/sh
if [ "$1" = -u ]; then
	case=$(printf '%s' "$*" | sed -n 's/.*# case=\([a-z0-9-]*\).*/\1/p')
	case $case in
	outside-setup) cat > "$STAND/script.py"; echo made; exit 0 ;;
	startup-setup) shift 3; HOME="$STAND/home" exec "$@" ;;
	startup-*)
		"$STAND/bin/log" "$(cat "$STAND/swap-$case" 2> /dev/null || echo "$case")"
		: > "$STAND/fresh"
		[ "$case" != startup-session ] || echo "refused session"
		;;
	outside-*)
		wrote=$(cat "$STAND/swap-$case" 2> /dev/null || echo "${case%-[0-9]}")
		if [ -e "$STAND/late" ]; then echo "$wrote" > "$STAND/owed"; else "$STAND/bin/log" "$wrote"; fi
		;;
	esac
	[ "$case" != outside-live ] || : > "$STAND/live"
	echo "exit $(cat "$STAND/exit" 2> /dev/null || echo 0)"
	exit 0
fi
for last; do :; done
case "$*" in *"watch-run"*) (exec /bin/sh "$STAND/guest/analyse.sh" watch-run "$last" < /dev/null > /dev/null 2>&1) & exit 0 ;; esac
exec "$@"
EOF
	# The analyser: once is the real one; watch says what the real one does and
	# writes what the real one finds in the log.
	cat > "$w/bin/guard-analyse" << 'EOF'
#!/bin/sh
[ "$1" = watch ] || exec "$REAL" "$@"
echo "guard-analyse: watching a stand-in log" >&2
stop() {
	echo "guard-analyse: SIGTERM received, stopping; final counts: windows 0" >&2
	exit 0
}
trap stop TERM
n=0
while [ "$n" -lt 600 ]; do
	if [ -e "$STAND/live" ] && [ ! -e "$STAND/told" ]; then
		: > "$STAND/told"
		if [ ! -e "$STAND/deaf" ]; then
			"$REAL" once --log "$STAND/logs/decisions.jsonl" --findings "$STAND/logs/findings.jsonl" > /dev/null 2>&1
			echo "guard-analyse: alert 1 by credential_sweep (shadow) outside every session" >&2
		fi
		: > "$STAND/written"
	fi
	# A start-up case has written: the notes of the whole log past those told.
	if [ -e "$STAND/fresh" ]; then
		if [ ! -e "$STAND/deaf" ]; then
			: > "$STAND/whole"
			"$REAL" once --log "$STAND/logs/decisions.jsonl" --findings "$STAND/whole" > /dev/null 2>&1
			had=$(grep -c '"detector":"startup_entry"' "$STAND/logs/findings.jsonl")
			grep '"detector":"startup_entry"' "$STAND/whole" | tail -n +$((had + 1)) >> "$STAND/logs/findings.jsonl"
			echo "guard-analyse: alert 2 by startup_entry (shadow) outside every session" >&2
		fi
		rm -f "$STAND/fresh"
	fi
	/bin/sleep 0.1
	n=$((n + 1))
done
EOF
	cat > "$w/bin/guard" << 'EOF'
#!/bin/sh
[ ! -e "$STAND/mute" ] || exit 0
[ "$*" != "$(cat "$STAND/broken" 2> /dev/null)" ] || exit 3
[ "$*" != status ] || [ ! -s "$STAND/clock" ] || printf 'Your Guard phrase: amber ladder quiet river\nGuard is on\n'
grep -q '"kind":"outside_alert"' "$STAND/logs/findings.jsonl" || exit 0
case $* in
"log --findings") sed -n 's/^{"schema":4,.*"detector":"\([a-z_]*\)".*/found this outside every agent session (\1, written down only): &/p' "$STAND/logs/findings.jsonl" ;;
status)
	n=$(grep -c '"kind":"outside_alert"' "$STAND/logs/findings.jsonl")
	[ "$n" = 1 ] && s="" || s=s
	echo "$n note$s in the findings log of programs outside every agent session that opened several kinds of saved login within a minute or set a program to start by itself."
	;;
esac
EOF
	# guardd told to stop says its counts; nothing real is signalled.
	cat > "$w/bin/pkill" << 'EOF'
#!/bin/sh
echo "pkill $*" >> "$STAND/killed"
echo "guardd: decision log: 63 written, 4 dropped, 0 lost to write errors, 900 not kept at log level decisions." >> "$STAND/logs/guardd.err"
EOF
	# The time, in seconds: the file clock where it holds one, which sleep moves.
	cat > "$w/bin/date" << 'EOF'
#!/bin/sh
[ "$*" = +%s ] && [ -s "$STAND/clock" ] && exec cat "$STAND/clock"
exec /bin/date "$@"
EOF
	# Short, but no shorter than watch takes to write what it found. On a clock
	# of the world's own no time passes, and records that are late are written
	# once the seconds the file late holds have been slept.
	cat > "$w/bin/sleep" << 'EOF'
#!/bin/sh
if [ -s "$STAND/clock" ]; then
	now=$(($(cat "$STAND/clock") + $1))
	echo "$now" > "$STAND/clock"
	if [ -s "$STAND/owed" ]; then
		left=$(($(cat "$STAND/late") - $1))
		echo "$left" > "$STAND/late"
		if [ "$left" -le 0 ]; then
			"$STAND/bin/log" "$(cat "$STAND/owed")"
			: > "$STAND/owed"
		fi
	fi
	exit 0
fi
n=0
while { { [ -e "$STAND/live" ] && [ ! -e "$STAND/written" ]; } || [ -e "$STAND/fresh" ]; } && [ "$n" -lt 600 ]; do
	/bin/sleep 0.1
	n=$((n + 1))
done
exec /bin/sleep 0.05
EOF
	chmod 755 "$w/bin/log" "$w/bin/sudo" "$w/bin/guard-analyse" "$w/bin/guard" "$w/bin/sleep" "$w/bin/pkill" "$w/bin/date"
}
# step NAME ARG...: one step of the guest script in the world NAME, its output in
# $T/out and its status in $rc.
step() {
	st_w=$T/$1
	shift
	STAND="$st_w" REAL="$analyse" PATH="$st_w/bin:$PATH" sh "$st_w/guest/analyse.sh" "$@" > "$T/out" 2>&1
	rc=$?
}
# good WHAT WORDS and bad WHAT WORDS: the last step passed, or failed, saying WORDS.
good() { [ "$rc" = 0 ] && grep -q -e "$2" "$T/out" && ! grep -q FAILED "$T/out" && pass "$1" || fail "$1: exit $rc: $(tail -n 2 "$T/out" | cut -c 1-300 | tr '\n' ' ')"; }
bad() { [ "$rc" != 0 ] && grep -q -e "FAILED: .*$2" "$T/out" && pass "$1" || fail "$1: exit $rc: $(tail -n 2 "$T/out" | cut -c 1-300 | tr '\n' ' ')"; }

if [ -x /usr/bin/python3 ] && [ -n "$analyse" ]; then
	world a
	step a outside-setup
	good "setup makes the logins, the script and the tools" "four tools that each open one"
	"$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/a/script.py" && [ "$(grep -c -F 'print("refused", name)' "$T/a/script.py")" = 1 ] && pass "the script that opens them parses, and says what it was refused" || fail "the script does not parse"
	step a outside-live
	good "live: watch's own alert is found, guard's two commands show it and watch ends well" "guard status tells of it"
	[ ! -e "$T/a/support/analyse.json" ] && [ -e "$T/a/base/outside-analyse.json" ] && pass "and the configuration is moved aside" || fail "the configuration is still in place"
	step a outside python all
	good "python: one alert, with what started it" "started_by=/bin/bash parents=1"
	step a outside cat all
	good "cat: one alert of four programs below one shell" "started_by=/bin/bash parents=1"
	for c in tools session; do
		step a outside "$c" all
		good "$c: each of the four logins and no alert" "4 of the four logins seen opened, 4 wanted, .*no alert outside every session"
	done
	step a outside guard all
	good "guard: Guard's own command ends well, no alert" "ended well, .*no alert outside every session"
	for c in status self-test; do
		echo "$c" > "$T/a/broken"
		step a outside guard all
		bad "guard: a guard $c that does not end well fails" "guard $c ended with 3"
	done
	echo none > "$T/a/broken"
	step a outside python decisions
	good "python at decisions: one alert, with nothing of what started it" "started_by=none"

	# Guard just installed again: the daemon before left higher numbers in the
	# same file, and the new one has written a few records of its own.
	# renew WORLD: such a log, on a clock of the world's own.
	renew() {
		"$PY" -I - "$T/$1/logs/decisions.jsonl" << 'EOF'
import json, sys
one = json.loads(open(sys.argv[1]).readline())
rows = [("20261230T035356Z", 5567), ("20261230T035356Z", 5568), ("20261230T035830Z", 58), ("20261230T035830Z", 59)]
open(sys.argv[1], "w").write("".join(json.dumps({**one, "run": run, "seq": seq}, separators=(",", ":")) + "\n" for run, seq in rows))
EOF
		echo 1000 > "$T/$1/clock"
		echo "guardd: run 20261230T035830Z, enforce" > "$T/$1/logs/guardd.err"
	}
	world e
	renew e
	for n in 1 2 3 4 5; do
		step e outside python decisions "$n"
		good "python at decisions, run $n: one alert, though the daemon before left higher numbers" "outside-python-decisions-$n: one alert .*started_by=none"
	done
	grep -q "outside-python-decisions-1: the four opens were in the log within 0 s of the case's end, above seq 59 of run 20261230T035830Z" "$T/e/base/results" && pass "it says how long they took, and in which run" || fail "how long the opens took is not said: $(grep decisions-1 "$T/e/base/results" | head -n 1)"
	ls "$T/e/base/" | grep -q -e "-why.txt" && fail "a case that passes was diagnosed" || pass "a case that passes is not diagnosed"
	[ ! -e "$T/e/killed" ] && pass "and guardd is left running" || fail "guardd was stopped after a case that passed"
	echo 0 > "$T/e/most"
	step e outside python decisions 6
	bad "the opens of the runs before are not taken for this one's" "log holds 0 of the four opens"
	world f
	renew f
	echo 17 > "$T/f/late"
	step f outside python decisions 1
	good "records that come late are waited for" "one alert"
	grep -q "in the log within [1-9][0-9]* s of" "$T/f/base/results" && pass "and the time is said" || fail "the wait is not said: $(head -n 1 "$T/f/base/results")"
	# records that never come, or not all of them.
	for most in 0 3; do
		world "g$most"
		renew "g$most"
		echo "$most" > "$T/g$most/most"
		step "g$most" outside python decisions 1
		bad "$most of the four opens in the log fails" "20 s after the case's end the log holds $most of the four opens, NOT all, above seq 59 of run 20261230T035830Z"
		missing=""
		for words in "decisions.jsonl: run 20261230T035356Z: 2 record(s), seq 5567 to 5568, 0 missing between" "decisions.jsonl: run 20261230T035830Z: $((most + 2)) record(s), seq 58 to $((most + 59)), 0 missing between, .* $most open(s) in no session" "guardd: run 20261230T035830Z, enforce" "Guard is on" "guardd: decision log: 63 written, 4 dropped" "guardd answers again: yes"; do
			grep -q -e "$words" "$T/out" && grep -q -e "$words" "$T/g$most/base/outside-python-decisions-1-why.txt" || missing="$missing [$words]"
		done
		[ -z "$missing" ] && pass "and shows the runs in the log, guardd's words, its status and its counts" || fail "not shown:$missing"
		grep -q "Your Guard phrase" "$T/out" && fail "the phrase is shown" || pass "but not the phrase"
		[ "$(cat "$T/g$most/killed")" = "pkill -TERM -x guardd" ] && pass "guardd alone is told to stop, once" || fail "what was stopped: $(cat "$T/g$most/killed")"
	done
	world h
	renew h
	echo 40 > "$T/h/late"
	step h outside python decisions 1
	bad "records that come after 20 s fail" "log holds 0 of the four opens"
	# a pending file of a handover, and numbers missing in it, are shown
	world i
	renew i
	echo 0 > "$T/i/most"
	sed -n '3p;4p' "$T/i/logs/decisions.jsonl" | sed 's/"seq":59/"seq":70/' > "$T/i/logs/decisions.jsonl.pending-20261230T035830Z-b"
	step i outside cat all
	bad "cat fails so too" "log holds 0 of the four opens"
	grep -q "decisions.jsonl.pending-20261230T035830Z-b: run 20261230T035830Z: 2 record(s), seq 58 to 70, 11 missing between" "$T/out" && pass "a handover's pending file and the numbers missing are shown" || fail "the pending file is not shown"
	world j
	renew j
	echo outside-session-all > "$T/j/swap-outside-cat-all"
	step j outside cat all
	bad "a session's opens are not taken for the four" "log holds 0 of the four opens"

	# each case on a log, an alert or a command that is not what it wants
	world b
	echo 2000 > "$T/b/clock"
	for swap in "python all outside-tools-all" "cat all outside-session-all" "tools all outside-cat-all" "tools all outside-session-all" "tools all outside-others-all" "tools all outside-same-all" "session all outside-python-all" "python all outside-python-decisions" "python decisions outside-python-all"; do
		# shellcheck disable=SC2086 # three words.
		set -- $swap
		echo "$3" > "$T/b/swap-outside-$1-$2"
		step b outside "$1" "$2"
		bad "$1 at $2 fails where the log holds $3" NOT
	done
	echo 1 > "$T/b/exit"
	step b outside python all
	bad "a case whose commands failed fails" "it did not end well"
	world c
	: > "$T/c/deaf"
	step c outside-live
	bad "live fails where watch writes nothing" "NOT one more"
	world d
	: > "$T/d/mute"
	step d outside-live
	bad "live fails where guard shows nothing" "guard log --findings does NOT show it"
	grep -q "guard status does NOT tell of it" "$T/out" && pass "and says so of guard status too" || fail "guard status that tells of nothing was not said"

	# ---- the start-up entries ----
	world s
	step s startup-setup
	good "startup-setup: the script, the job and the program are made" "a job for cp to copy"
	HOME="$T/s/home" /usr/bin/python3 -I "$T/s/home/work/outside/job.py" com.example.guard-analyse-check python && "$T/s/analyse-plant" "$T/s/home/Library/LaunchAgents/com.example.guard-analyse-check.program.plist"
	"$PY" -I - "$T/s/home/Library/LaunchAgents/com.example.guard-analyse-check." << 'EOF' && pass "they write jobs that read, run /usr/bin/true and are marked disabled" || fail "the jobs are not what is wanted"
import plistlib, sys
job = plistlib.load(open(sys.argv[1] + "python.plist", "rb"))
assert job == {"Label": "com.example.guard-analyse-check", "Disabled": True, "ProgramArguments": ["/usr/bin/true"]}, job
assert plistlib.load(open(sys.argv[1] + "program.plist", "rb")) == {}
EOF
	step s startup
	good "startup: every case as wanted, with the notes shown and none with the detector off" "startup-off: the same records give 4 notes, and none"
	missing=""
	for words in "startup-python: 1 record(s) of each of 1 job(s), let through" "startup-cp: 1 record(s) .* names cp" "startup-program: 1 record(s) .* names analyse-plant" "startup-tool: 2 record(s) of each of 2 job(s)" "startup-session: refused in the session" "startup-quiet: no more notes" "guard log --findings shows root the notes, and names the job" "guard status tells of the 4 notes" "watch-startup: ran .* with exit 0"; do
		grep -q -e "$words" "$T/s/base/results" || missing="$missing [$words]"
	done
	[ -z "$missing" ] && pass "and each is said" || fail "not said:$missing"
	# amiss WORLD CASE RECORDS WHAT WORDS: with the log holding RECORDS for CASE, the step fails.
	amiss() {
		world "$1"
		echo "$3" > "$T/$1/swap-$2"
		step "$1" startup
		bad "$4 fails" "$5"
	}
	amiss t startup-cp startup-session "a job of cp's with no record and no note" "record(s) of the jobs under R-013, NOT 1 of each"
	amiss u startup-program startup-twice "two records of one job" "NOT 1 of each"
	amiss v startup-again startup-other "a note at the tool's second run" "NOT none, of jobs written again"
	amiss x startup-session startup-let "a session's write let through" "NOT all refused in a session"
	world y
	: > "$T/y/deaf"
	step y startup
	bad "a watch that writes no note fails" "NOT one more"
	world z
	: > "$T/z/mute"
	step z startup
	bad "guard showing nothing fails" "does NOT show the notes"
	grep -q "guard status does NOT tell of the 4 notes" "$T/out" && pass "and says so of guard status too" || fail "guard status that tells of nothing was not said"
	step z startup-install
	bad "an install with one run in the log fails" "1 run(s) in the log"
	world k
	renew k
	step k startup-install
	good "startup-install: Guard's own install leaves no job in the log and no note" "2 run(s) in the log, 0 job(s)"
	STAND="$T/k" "$T/k/bin/log" startup-guard
	step k startup-install
	bad "and one that leaves its own job there fails" "1 job(s) under R-013 /Library/LaunchDaemons/local.guard.guardd.plist"
elif [ -n "$analyse" ]; then
	fail "no /usr/bin/python3, so the guest's cases are not run"
fi

# ---- the driver ----
mkfake
mv "$T/bin/ssh" "$T/bin/ssh-lib"
mkdir -p "$T/fetch"
echo "setup: made" > "$T/fetch/results"
cat > "$T/bin/ssh" << EOF
#!/bin/sh
for last; do :; done
case \$last in
"tar -C "*) echo "ssh \$last" >> "\$FAKE_CALLS"; exec tar -C "$T/fetch" -cf - . ;;
*"outside python decisions 1") [ -z "\${FAKE_NO_DECISIONS:-}" ] || { echo "ssh \$last" >> "\$FAKE_CALLS"; exit 1; } ;;
*"--log-level decisions"*) [ -z "\${FAKE_NO_INSTALL:-}" ] || { echo "ssh \$last" >> "\$FAKE_CALLS"; exit 1; } ;;
*"--log-level all"*) printf '"log_level": "all"\n"log_max_bytes": 65536\n"log_keep": 60\n' ;;
esac
exec "$T/bin/ssh-lib" "\$@"
EOF
chmod 755 "$T/bin/ssh"
drive "" "$driver" tahoe-base "$T/run1"
[ "$rc" = 0 ] && grep -q "every check passed" "$T/out" && pass "a run whose steps all pass passes" || fail "the good run: exit $rc: $(tail -n 3 "$T/out" | tr '\n' ' ')"
steps=$(sed -n -e 's/.*analyse\.sh \(outside[a-z0-9 -]*\)$/\1;/p' -e 's/.*analyse\.sh \(startup[a-z-]*\)$/\1;/p' -e 's/.*guard-daemon\.sh install .*--log-level \([a-z]*\).*/install \1;/p' -e 's/.*analyse\.sh \(config\)$/\1;/p' -e 's/.*analyse\.sh \(gather\)$/\1;/p' -e 's/.*analyse\.sh \(clean\)$/\1;/p' "$T/calls" | tr '\n' ' ')
want="install all; config; outside-setup; config; outside-live; outside python all; outside cat all; outside tools all; outside session all; outside guard all; install decisions; outside python decisions 1; outside python decisions 2; outside python decisions 3; outside python decisions 4; outside python decisions 5; startup-install; startup-setup; config; startup; gather; clean; "
[ "$steps" = "$want" ] && pass "the steps outside every session run in order, the script five times and the start-up entries after an install at decisions, and before what is fetched" || fail "the steps ran as: $steps"
drive "FAKE_FAIL_STEP=outside-setup" "$driver" tahoe-base "$T/run2"
[ "$rc" = 1 ] && pass "a failing setup outside every session fails the run" || fail "a failing outside-setup: exit $rc"
for s in startup-install startup-setup startup; do
	drive "FAKE_FAIL_STEP=$s" "$driver" tahoe-base "$T/run-$s"
	[ "$rc" = 1 ] && pass "a failing $s fails the run" || fail "a failing $s: exit $rc"
done
drive "FAKE_NO_DECISIONS=1" "$driver" tahoe-base "$T/run3"
[ "$rc" = 1 ] && pass "one failing run of the five at decisions fails the run" || fail "a failing case at decisions: exit $rc"
drive "FAKE_NO_INSTALL=1" "$driver" tahoe-base "$T/run4"
[ "$rc" = 1 ] && grep -q "the install at level decisions failed" "$T/out" && pass "an install at decisions that fails fails the run, and is said" || fail "the failing install: exit $rc"
echo "outside-cat-all: FAILED: NOT one good alert" >> "$T/fetch/results"
drive "" "$driver" tahoe-base "$T/run5"
[ "$rc" = 1 ] && pass "a result that says FAILED fails the run" || fail "a failed result: exit $rc"

done_with
