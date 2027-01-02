#!/bin/sh
# Host test of the reach check (scripts/vm/reach-check.sh and its guest
# scripts): the stand-in debugger builds and refuses what it should, the
# decision log's questions (guest/reach-query.py) answer right over a
# synthetic log and fail when each of nine mutants of them is put in, the
# helpers of guest/reach.sh read what the product says, the words the check
# looks for are in the product's own source, and the driver runs its steps in
# order, installs as it should and judges by its floor, with a stand-in tart
# and ssh. Nothing here starts a VM, runs guardd, asks for a task port or
# makes an Endpoint Security client.
#
# Usage: sh scripts/vm/test-reach-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
driver=$here/reach-check.sh
guestdir=$here/guest
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-reach-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-reach-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	pkill -f "$T/" 2> /dev/null
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guestdir/reach.sh" "$guestdir/reach-query.py" "$guestdir/reach-probe.c"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-reach-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}

# 1. The syntax of each script, under sh and under dash where it is there.
for f in "$driver" "$guestdir/reach.sh"; do
	sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
	fi
done

# 2. The stand-in debugger: it builds with warnings as errors, a wrong usage
# is exit 2 and asks nothing of the system, and a target holds its sentinel
# and says where. No task port is asked for here.
if command -v cc > /dev/null; then
	if cc -Wall -Wextra -Werror -o "$T/reach-probe" "$guestdir/reach-probe.c" 2> "$T/cc.txt"; then
		pass "reach-probe.c builds with -Wall -Wextra -Werror"
	else
		fail "reach-probe.c does not build: $(head -n 3 "$T/cc.txt" | tr '\n' ' ')"
	fi
	if [ -x "$T/reach-probe" ]; then
		ok=yes
		for args in "" "nonsense" "task-port" "task-port abc" "task-port 1" "attach 4242 1" "hold" "child-task now"; do
			# shellcheck disable=SC2086 # each is a few words.
			"$T/reach-probe" $args > /dev/null 2>&1
			[ "$?" = 2 ] || {
				ok=no
				echo "   usage: \"$args\" did not exit 2"
			}
		done
		[ "$ok" = yes ] && pass "reach-probe: a wrong or unsafe usage is exit 2" || fail "reach-probe: a usage was not refused"
		"$T/reach-probe" hold "$T/held.pid" reach-sentinel-test > /dev/null 2>&1 &
		held=$!
		n=0
		while [ ! -s "$T/held.pid" ] && [ "$n" -lt 40 ]; do
			sleep 0.25
			n=$((n + 1))
		done
		kill "$held" 2> /dev/null
		if [ "$(cut -d ' ' -f 1 < "$T/held.pid" 2> /dev/null)" = "$held" ] && [ -n "$(cut -d ' ' -f 2 < "$T/held.pid" 2> /dev/null)" ]; then
			pass "reach-probe hold: writes its pid and an address, and waits"
		else
			fail "reach-probe hold: pid file says \"$(cat "$T/held.pid" 2> /dev/null)\", not $held and an address"
		fi
		# A suspend that does not hold is one request: no resume follows it,
		# since a resume is a request of its own. No process has the pid asked
		# about (macOS makes none above 99999), so the suspend fails at once and
		# asks the system for nothing that could reach a real process.
		sus=$("$T/reach-probe" suspend 999999 2>&1)
		case $sus in
		*"result=failed"*"resume=not tried") pass "reach-probe suspend: a suspend that did not hold is not followed by a resume" ;;
		*) fail "reach-probe suspend: said \"$sus\"" ;;
		esac
		sed 's/if (s != 0) {/if (s != 0 \&\& s == 0) {/' "$guestdir/reach-probe.c" > "$T/reach-probe-mutant.c"
		if ! cmp -s "$guestdir/reach-probe.c" "$T/reach-probe-mutant.c" && cc -w -o "$T/reach-probe-mutant" "$T/reach-probe-mutant.c" 2> /dev/null; then
			mus=$("$T/reach-probe-mutant" suspend 999999 2>&1)
			case $mus in
			*"resume=not tried") fail "reach-probe suspend mutant (a resume after every suspend) is not caught: $mus" ;;
			*) pass "reach-probe suspend mutant (a resume after every suspend) is caught" ;;
			esac
		else
			fail "reach-probe suspend mutant did not build"
		fi
		# after: waits, then asks as its mode does, and says when it asked and was
		# answered. Of a pid no process has, so that it is refused at once.
		ok=yes
		for args in "after" "after 1 task-port" "after x task-port 999999" "after -1 task-port 999999" "after 601 task-port 999999" "after 1 hold 999999" "after 1 task-port 1" "after 1 attach 999999" "after 1 task-port abc"; do
			# shellcheck disable=SC2086 # each is a few words.
			"$T/reach-probe" $args > /dev/null 2>&1
			[ "$?" = 2 ] || {
				ok=no
				echo "   usage: \"$args\" did not exit 2"
			}
		done
		[ "$ok" = yes ] && pass "reach-probe after: a wrong mode, delay or pid is exit 2" || fail "reach-probe after: a usage was not refused"
		ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
		t0=$(ms)
		aft=$("$T/reach-probe" after 2 task-port 999999 2>&1)
		t1=$(ms)
		asked=$(printf '%s\n' "$aft" | sed -n 's/.*asking at=\([0-9]*\).*/\1/p')
		answered=$(printf '%s\n' "$aft" | sed -n 's/.*answered at=\([0-9]*\).*/\1/p')
		if [ -n "$asked" ] && [ -n "$answered" ] && [ "$asked" -ge $((t0 + 1900)) ] && [ "$answered" -ge "$asked" ] && [ "$answered" -le "$t1" ] && printf '%s' "$aft" | grep -q "result=failed"; then
			pass "reach-probe after: waits its seconds, then asks, and says the time it asked at and was answered at"
		else
			fail "reach-probe after: said \"$aft\" between $t0 and $t1"
		fi
		sed 's/while (nanosleep(&left, &left) != 0 \&\& errno == EINTR) {/while (0) {/' "$guestdir/reach-probe.c" > "$T/reach-probe-mutant2.c"
		if ! cmp -s "$guestdir/reach-probe.c" "$T/reach-probe-mutant2.c" && cc -w -o "$T/reach-probe-mutant2" "$T/reach-probe-mutant2.c" 2> /dev/null; then
			t0=$(ms)
			mus=$("$T/reach-probe-mutant2" after 2 task-port 999999 2>&1)
			asked=$(printf '%s\n' "$mus" | sed -n 's/.*asking at=\([0-9]*\).*/\1/p')
			if [ -n "$asked" ] && [ "$asked" -lt $((t0 + 1900)) ]; then
				pass "reach-probe after mutant (no wait) is caught"
			else
				fail "reach-probe after mutant (no wait) is not caught: $mus"
			fi
		else
			fail "reach-probe after mutant did not build"
		fi
		# chain: a wrong shape, depth, variant, mode or target is exit 2, and nothing
		# is asked of the system.
		ok=yes
		for args in "chain" "chain 0 1 plain task-port" "chain x 1 plain task-port 999999" "chain 601 1 plain task-port 999999" "chain 0 0 plain task-port 999999" "chain 0 4 plain task-port 999999" "chain 0 1 nonsense task-port 999999" "chain 0 1 middle-ends task-port 999999" "chain 0 1 fork-then-exec task-port 999999" "chain 0 2 plain hold 999999" "chain 0 2 plain task-port 1" "chain 0 2 plain task-port 0"; do
			# shellcheck disable=SC2086 # each is a few words.
			"$T/reach-probe" $args > /dev/null 2>&1
			[ "$?" = 2 ] || {
				ok=no
				echo "   usage: \"$args\" did not exit 2"
			}
		done
		[ "$ok" = yes ] && pass "reach-probe chain: a wrong depth, variant, mode, pid or time, and a variant that needs two links given one, is exit 2" || fail "reach-probe chain: a usage was not refused"
		# Each shape asks once, as the last link, of a pid no process has, so that it
		# fails at once and asks the system for nothing that could reach a real
		# process: its asking and its answer are said once each, the result is
		# said once and the exit is 1, whatever links the chain has and whichever
		# of them ended first.
		ok=yes
		for args in "chain 0 1 plain task-port 999999" "chain 0 2 plain read-port 999999" "chain 0 3 plain task-port 999999" "chain 0 2 middle-ends task-port 999999" "chain 0 3 middle-ends suspend 999999" "chain 0 1 first-execs task-port 999999" "chain 0 3 first-execs task-port 999999" "chain 0 2 fork-then-exec task-port 999999" "chain 1 3 fork-then-exec task-port 999999"; do
			# shellcheck disable=SC2086 # each is a few words.
			out=$("$T/reach-probe" $args 2>&1)
			rc=$?
			[ "$rc" = 1 ] && [ "$(printf '%s\n' "$out" | grep -c 'asking at=')" = 1 ] && [ "$(printf '%s\n' "$out" | grep -c 'answered at=')" = 1 ] && [ "$(printf '%s\n' "$out" | grep -c 'result=failed')" = 1 ] || {
				ok=no
				echo "   chain: \"$args\" gave exit $rc and: $(printf '%s' "$out" | tr '\n' '|' | cut -c 1-200)"
			}
		done
		[ "$ok" = yes ] && pass "reach-probe chain: each shape asks once, as its last link, and its failure is the exit of the first" || fail "reach-probe chain: a shape did not ask once or did not give its result"
		# The links make the forks after the wait, not before: the time asked at is
		# at least the wait after the start, and the asker's own pid is not the first
		# process's.
		ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
		t0=$(ms)
		cha=$("$T/reach-probe" chain 2 2 plain task-port 999999 2>&1)
		asked=$(printf '%s\n' "$cha" | sed -n 's/.*asking at=\([0-9]*\).*/\1/p')
		if [ -n "$asked" ] && [ "$asked" -ge $((t0 + 1900)) ]; then
			pass "reach-probe chain: the links are made after the wait"
		else
			fail "reach-probe chain: asked at ${asked:-never} after a start at $t0, a wait of 2 s"
		fi
		# The last link asks at once, not after a wait of its own: a wait there
		# would put the request past the hold the case is made inside of, and
		# no bound on a loaded host's clock says so reliably.
		[ "$(grep -c 'int rc = after(0, mode, pid);' "$guestdir/reach-probe.c")" = 1 ] && pass "reach-probe chain: the last link asks with no wait of its own" || fail "reach-probe chain: the last link's ask is not made at once"
		# Mutants: the first process does not read the last link's result, or gives
		# its exit whatever it was.
		sed 's/while (have < sizeof buf - 1 \&\& (got = read(fds\[0\], buf + have, sizeof buf - 1 - have)) != 0) {/while (0) {/' "$guestdir/reach-probe.c" > "$T/reach-probe-mutant3.c"
		if ! cmp -s "$guestdir/reach-probe.c" "$T/reach-probe-mutant3.c" && cc -w -o "$T/reach-probe-mutant3" "$T/reach-probe-mutant3.c" 2> /dev/null; then
			mus=$("$T/reach-probe-mutant3" chain 0 2 plain task-port 999999 2>&1)
			case $mus in
			*"the last link said nothing"*) pass "reach-probe chain mutant (the first process does not wait for the last link) is caught" ;;
			*) fail "reach-probe chain mutant (no wait for the last link) is not caught: $mus" ;;
			esac
		else
			fail "reach-probe chain mutant (no wait for the last link) did not build"
		fi
		sed 's/return atoi(buf) == 0 ? 0 : 1;/return 0;/' "$guestdir/reach-probe.c" > "$T/reach-probe-mutant4.c"
		if ! cmp -s "$guestdir/reach-probe.c" "$T/reach-probe-mutant4.c" && cc -w -o "$T/reach-probe-mutant4" "$T/reach-probe-mutant4.c" 2> /dev/null; then
			"$T/reach-probe-mutant4" chain 0 2 plain task-port 999999 > /dev/null 2>&1
			[ "$?" = 0 ] && pass "reach-probe chain mutant (the result is not the last link's) is caught: it exits 0 where the last link failed" || fail "reach-probe chain mutant (the result is not the last link's) did not change the exit"
		else
			fail "reach-probe chain mutant (the result is not the last link's) did not build"
		fi
	fi
else
	echo "note: no cc on this host, so the stand-in is not built"
fi

# 3. The decision log's questions, over a synthetic log of records in the
# written form, then with nine mutants of the tool.
mklog() {
	"$PY" -I - "$1" << 'EOF'
import json, sys

def proc(pid, path):
    return {"pid": pid, "token": f"501:501:20:501:20:{pid}:100652:{pid}", "path": path, "signing_id": None, "team_id": None}

def rec(seq, event, route, would, sent, kind, actor, target, asked=None, rule="R-033", tripwire=None, mode="enforce", session="900.1", agent=True, examples=()):
    args = [route] + ([str(asked)] if asked else []) + list(examples)
    r = {"schema": 1, "ts": "2026-12-18T09:00:00.000000Z", "run": "20261218T090000Z", "seq": seq, "mode": mode, "event": event, "msg_version": 11,
         "actor": proc(actor[0], actor[1]), "target": {"type": "signal", "process": proc(target[0], target[1]), "signal": 0},
         "parent_token": None, "responsible_token": None,
         "agent": {"kind": kind, "session": session, "root_token": "501:501:20:501:20:900:100652:1"} if agent else None,
         "marker": None, "would": would, "sent": sent, "cache": False, "rule": rule, "latency_us": 40, "case": None, "args": args}
    if tripwire:
        r["tripwire"] = tripwire
    return r

rows = [
    # Before the mark: two lines that must never be counted.
    rec(0, "auth_get_task", "task_port", "deny", "deny", "claude_code", (500, "/x/reach-probe"), (501, "/x/outside-9")),
    rec(1, "auth_get_task", "task_port", "deny", "deny", "claude_code", (500, "/x/reach-probe"), (501, "/x/outside-9")),
    # After it: ps told as one burst of 480, twice; ps by a login.
    rec(2, "auth_get_task", "read_port", "log", "allow", "claude_code", (600, "/bin/ps"), (601, "/Users/a/x"), asked=480, examples=("/usr/bin/a", "/usr/bin/b")),
    rec(3, "auth_get_task", "read_port", "log", "allow", "claude_code", (610, "/bin/ps"), (601, "/Users/a/x"), asked=475),
    rec(4, "auth_get_task", "read_port", "log", "allow", "remote", (620, "/bin/ps"), (601, "/Users/a/x"), asked=470, session="910.1"),
    # A single told read, no count.
    rec(5, "auth_get_task", "read_port", "log", "allow", "claude_code", (630, "/usr/bin/vmmap"), (700, "/x/debuggable-holder")),
    # Five refusals of different processes, the fifth tripping the tripwire.
    rec(6, "auth_get_task", "task_port", "deny", "deny", "claude_code", (640, "/x/reach-probe"), (701, "/x/outside-2"), session="920.1"),
    rec(7, "auth_get_task", "task_port", "deny", "deny", "claude_code", (641, "/x/reach-probe"), (702, "/x/outside-3"), session="920.1"),
    rec(8, "auth_get_task", "task_port", "deny", "deny", "claude_code", (642, "/x/reach-probe"), (703, "/x/outside-4"), session="920.1"),
    rec(9, "auth_get_task", "task_port", "deny", "deny", "claude_code", (643, "/x/reach-probe"), (704, "/x/outside-5"), session="920.1"),
    rec(10, "auth_get_task", "task_port", "deny", "deny", "claude_code", (644, "/x/reach-probe"), (705, "/x/outside-6"), session="920.1",
        tripwire=[{"session": "920.1", "kind": "claude_code", "action": "told", "count": 5, "threshold": 5, "window_s": 600, "processes": 3}]),
    # A suspend, a notice, an observe-mode would-deny, Guard's own under R-008, a refusal by another rule.
    rec(11, "auth_proc_suspend_resume", "suspend", "deny", "deny", "claude_code", (650, "/x/reach-probe"), (706, "/x/outside-1")),
    rec(12, "notify_trace", "attach", "log", "allow", "claude_code", (651, "/x/reach-probe"), (706, "/x/outside-1")),
    rec(13, "auth_get_task", "task_port", "deny", "allow", "claude_code", (652, "/x/reach-probe"), (706, "/x/outside-1"), mode="observe"),
    rec(14, "auth_get_task", "task_port", "deny", "deny", "claude_code", (653, "/x/reach-probe"), (800, "/Library/Application Support/Guard/bin/guardd"), rule="R-008"),
    rec(15, "auth_open", "x", "deny", "deny", "claude_code", (654, "/usr/bin/cat"), (0, "/Users/a/.netrc"), rule="R-009",
        tripwire=[{"session": "930.1", "kind": "claude_code", "action": "told", "count": 5, "threshold": 5, "window_s": 600, "processes": 1}]),
]
with open(sys.argv[1], "w") as f:
    for r in rows:
        f.write(json.dumps(r, separators=(",", ":")) + "\n")
    f.write('{"schema":1,"ts":"torn')
EOF
}
mklog "$T/log.jsonl"
# mark 2: the first two lines are before it.
# cases: DESCRIPTION WANT(pass|FAIL) STEP NAME ARGS...
run_cases() {
	rc_tool=$1
	rc_bad=0
	rc_i=0
	while IFS='|' read -r want step count rest; do
		[ -n "$want" ] || continue
		rc_i=$((rc_i + 1))
		# shellcheck disable=SC2086 # rest is a few KEY=VALUE words.
		if [ "$step" = tally ]; then
			got=$("$PY" -I "$rc_tool" tally "$T/log.jsonl" 2 "case$rc_i" $rest 2>&1 | sed -n 's/^\([a-z]*\):.*/\1/p')
		else
			got=$("$PY" -I "$rc_tool" expect "$T/log.jsonl" 2 "case$rc_i" "$count" $rest 2>&1 | sed -n 's/^\([A-Za-z]*\):.*/\1/p')
		fi
		if [ "$got" != "$want" ]; then
			rc_bad=$((rc_bad + 1))
			[ -z "${REACH_TEST_SHOW:-}" ] || echo "   case $rc_i ($step $count $rest): wanted $want, got \"$got\""
		fi
	done << 'EOF'
pass|expect|4|route=read_port would=log sent=allow
FAIL|expect|3|route=read_port would=log sent=allow
pass|expect|2|route=read_port kind=claude_code actor=/ps asked=470..480
FAIL|expect|1|route=read_port kind=claude_code actor=/ps asked=470..480
pass|expect|0|route=read_port kind=claude_code actor=/ps asked=481..9999
pass|expect|1|route=read_port kind=remote actor=/ps asked=400..500
pass|expect|1|route=read_port actor=/vmmap asked=none
pass|expect|1|route=read_port kind=claude_code actor=/ps nargs=4
pass|expect|2|route=read_port actor=/ps nargs=2
FAIL|expect|2|route=read_port actor=/ps nargs=4
pass|expect|1|route=read_port actor=/vmmap nargs=1
FAIL|expect|1|route=read_port actor=/vmmap asked=2..9
pass|expect|>=5|route=task_port sent=deny session=920.1
FAIL|expect|>=6|route=task_port sent=deny session=920.1
pass|expect|<=4|route=task_port sent=deny session=920.1 tripped=no
pass|expect|1|route=task_port tripped=yes action=told
FAIL|expect|1|route=task_port tripped=yes action=stopped
pass|expect|0|route=task_port tripped=yes action=stopped
pass|expect|1|event=auth_proc_suspend_resume target=/outside-1
pass|expect|1|event=notify_trace would=log
pass|expect|1|mode=observe would=deny sent=allow
pass|expect|1|rule=R-008 target=/guardd
pass|expect|0|rule=R-008 target=/outside-1
pass|expect|2|rule=any tripped=yes
pass|expect|1|rule=any tripped=yes kind=claude_code action=told actor=/cat
pass|expect|0|agent=none
pass|expect|14|agent=some rule=any
pass|expect|1|targetpid=700
pass|expect|1|actorpid=630
pass|expect|1|session=910.1
note|tally|-|route=read_port
EOF
	echo "$rc_bad"
}
# run_numbers TOOL: the steps that print a number alone, and how many answers
# are wrong.
run_numbers() {
	rn_bad=0
	[ "$("$PY" -I "$1" number "$T/log.jsonl" 2 n route=read_port 2>&1)" = 4 ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" number "$T/log.jsonl" 2 n route=read_port asked=none 2>&1)" = 1 ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" maxasked "$T/log.jsonl" 2 n route=read_port 2>&1)" = 480 ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" maxasked "$T/log.jsonl" 2 n route=task_port 2>&1)" = 0 ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" actors "$T/log.jsonl" 2 n route=read_port 2>&1 | tr '\n' ' ')" = "/bin/ps /usr/bin/vmmap " ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" actors "$T/log.jsonl" 2 n route=task_port sent=deny session=920.1 2>&1 | tr '\n' ' ')" = "/x/reach-probe " ] || rn_bad=$((rn_bad + 1))
	[ "$("$PY" -I "$1" actors "$T/log.jsonl" 2 n route=read_port actor=/ps kind=remote 2>&1 | tr '\n' ' ')" = "/bin/ps " ] || rn_bad=$((rn_bad + 1))
	echo "$rn_bad"
}
run_all() { echo $(($(run_cases "$1") + $(run_numbers "$1"))); }
bad=$(REACH_TEST_SHOW=yes run_all "$guestdir/reach-query.py")
if [ "$bad" = 0 ]; then
	pass "reach-query.py: every question over the synthetic log is answered as written"
else
	fail "reach-query.py: $bad question(s) of the synthetic log answered wrongly"
fi
"$PY" -I "$guestdir/reach-query.py" expect "$T/log.jsonl" 2 torn 14 rule=any > "$T/torn.txt" 2>&1
grep -q "^pass: torn: 14 record" "$T/torn.txt" && pass "reach-query.py: a torn last line is skipped" || fail "reach-query.py: torn line: $(cat "$T/torn.txt")"
"$PY" -I "$guestdir/reach-query.py" expect "$T/log.jsonl" 2 nokey 1 nonsense=1 > "$T/nokey.txt" 2>&1
[ "$?" != 0 ] && grep -q "no key" "$T/nokey.txt" && pass "reach-query.py: a key it does not know is refused by name" || fail "reach-query.py: unknown key: $(cat "$T/nokey.txt")"
"$PY" -I "$guestdir/reach-query.py" expect "$T/log.jsonl" 2 failing 9 route=task_port > "$T/failing.txt" 2>&1
rc=$?
[ "$rc" = 1 ] && grep -q "^FAIL: failing: .* record(s) matching route=task_port, 9 wanted; the .* R-033 record(s) since the mark:" "$T/failing.txt" && pass "reach-query.py: a failing question exits 1 and says what the log held" || fail "reach-query.py: failing: exit $rc, $(cat "$T/failing.txt")"

# The mutants: each puts one fault in a copy of the tool, and the cases above
# must then fail.
mutate() {
	"$PY" - "$guestdir/reach-query.py" "$1" "$2" "$3" << 'EOF'
import sys
src, out, old, new = sys.argv[1:5]
text = open(src).read()
if old not in text:
    sys.exit("the mutant's text is not in the tool: " + old)
open(out, "w").write(text.replace(old, new, 1))
EOF
}
n=0
for m in \
	"return value >= lo and (hi is None or value <= hi)|return value >= lo" \
	"if n <= mark or not line.strip():|if n < mark or not line.strip():" \
	'if rule != "any" and r.get("rule") != rule:|if False:' \
	'"tripped": lambda v: bool(trips(r)) == (v == "yes"),|"tripped": lambda v: True,' \
	'"agent": lambda v: (agent is None) == (v == "none"),|"agent": lambda v: True,' \
	'"nargs": lambda v: len(args) == int(v),|"nargs": lambda v: True,' \
	'print(max(asked) if asked else 0)|print(0)' \
	'if matches(r, filters(rest)) and path and path not in seen:|if matches(r, filters(rest)) and path:' \
	'if matches(r, filters(rest)) and path and path not in seen:|if path and path not in seen:'; do
	n=$((n + 1))
	old=${m%%|*}
	new=${m#*|}
	if mutate "$T/mutant-$n.py" "$old" "$new" 2> "$T/mutant-$n.err"; then
		killed=$(run_all "$T/mutant-$n.py")
		if [ "$killed" != 0 ]; then
			pass "reach-query.py mutant $n is caught by $killed question(s): $new"
		else
			fail "reach-query.py mutant $n survives: $new"
		fi
	else
		fail "reach-query.py mutant $n could not be made: $(cat "$T/mutant-$n.err")"
	fi
done

# 4. guest/reach.sh's helpers, read in without running a step, against the
# words the product gives.
cat > "$T/helpers.sh" << EOF
REACH_FUNCTIONS_ONLY=yes
. "$guestdir/reach.sh"
EOF
if [ "$(grep -c 'REACH_FUNCTIONS_ONLY' "$guestdir/reach.sh")" -ge 1 ]; then
	helper() {
		sh -c '. "$1"; shift; "$@"' sh "$T/helpers.sh" "$@" 2> /dev/null
	}
	sentence="Let through unjudged since guardd started: 3 answered late that lineage could not judge, 2 from a process lineage had no record of, 7 from a process in no session since Endpoint Security lost a message (mostly the developer's own tools). Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): 4. Told since guardd started: 5 control port or suspend requests and 9 read port requests, counted apart and never towards the probing tripwire."
	[ "$(helper told_of "Other processes: a thing. $sentence")" = "5 9" ] && [ "$(helper told_of "other processes       Told, not refused (R-033): x. $sentence-")" = "5 9" ] && [ -z "$(helper told_of "Told since guardd started: x control port")" ] && pass "told_of reads the two told counts, in a status line and a row, and nothing from other words" || fail "told_of: $(helper told_of "$sentence")"
	[ "$(helper apple_of "reach-procs: total=410 apple=291 own=119 (not Apple's 116, debuggable 0, agents and servers 1, no path 2) guard=0")" = 291 ] && [ "$(helper own_of "reach-procs: total=410 apple=291 own=119 (x) guard=0")" = 119 ] && pass "apple_of and own_of read reach-procs.py's line" || fail "apple_of and own_of"
	[ "$(helper range 100)" = "52..148" ] && [ "$(helper range 4)" = "0..20" ] && [ "$(helper range 300)" = "185..415" ] && pass "range gives a third and fifteen each way, never under 0" || fail "range: $(helper range 100) $(helper range 4) $(helper range 300)"
	[ "$(helper counts_of "Other processes: a thing. $sentence")" = "3 2 7 4" ] && pass "counts_of reads the four counts from guard status's words" || fail "counts_of: $(helper counts_of "$sentence")"
	[ "$(helper counts_of "other processes       Enforced in part (R-033): a session's request. $sentence-")" = "3 2 7 4" ] && pass "counts_of reads them from a coverage row" || fail "counts_of on a row"
	[ -z "$(helper counts_of "Let through unjudged since guardd started: x answered late")" ] && [ -z "$(helper counts_of "Let through unjudged since guardd started: 3 answered late that lineage could not judge or record, 2 from a process lineage had no record of, 7 from a process in no session since Endpoint Security lost a message (mostly the developer's own tools). Told since guardd started: 5 control port or suspend requests and 9 read port requests.")" ] && pass "counts_of gives nothing for words that are not the sentence" || fail "counts_of on nonsense"
	[ "$(helper result_of "reach-probe: task-port pid=123 result=failed kr=5 (os/kern) failure
exit 1")" = failed ] && pass "result_of reads the probe's verdict" || fail "result_of failed"
	[ "$(helper result_of "reach-probe: child-task pid=9 result=ok kr=0 (successful)")" = ok ] && pass "result_of reads ok" || fail "result_of ok"
	[ -z "$(helper result_of "sudo: a password is required")" ] && pass "result_of gives nothing when the probe did not run" || fail "result_of on sudo's complaint"
else
	fail "reach.sh has no REACH_FUNCTIONS_ONLY, so its helpers are not tested"
fi

# 4b. The late step's round, run in a stand-in guest. A program whose exec falls
# in the hold is answered by the watchdog and, a session's, killed ("Killed:
# 9"), so its request is never made: the stand-in kills a session's exec while
# its hold is on, and a round that starts its asker after the hold must fail,
# saying so, where one that starts it first passes. The asker's time of asking
# against the hold's start is judged too, and a mutant of each is run.
mkdir -p "$T/late/bin" "$T/late/work"
cat > "$T/late/bin/reach-probe" << 'EOF'
#!/bin/sh
# after SECONDS MODE PID or chain SECONDS DEPTH VARIANT MODE PID, as the probe says
# it: a session's control port refused.
case "$1" in
after)
	secs=$2
	mode=$3
	target=$4
	;;
chain)
	echo "$*" >> "$STAND/chains"
	secs=$2
	mode=$5
	target=$6
	;;
*) exit 2 ;;
esac
sleep "$secs"
ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
echo "reach-probe: after: asking at=$(ms)"
[ -z "${FAKE_WAIT_HOLD:-}" ] || while [ -e "$STAND/held" ]; do sleep 0.2; done
if [ -n "${FAKE_SESSION:-}" ] && [ "$mode" = task-port ]; then r=failed; c=1; else r=ok; c=0; fi
echo "reach-probe: $mode pid=$target result=$r kr=0 (stand-in)"
echo "reach-probe: after: answered at=$(ms)"
exit $c
EOF
chmod 755 "$T/late/bin/reach-probe"
cat > "$T/late/guest.sh" << 'EOF'
# The guest's own functions, over stand-ins for what needs a Mac.
REACH_FUNCTIONS_ONLY=yes
. "$LATE_REACH"
STAND=$LATE_STAND
export STAND
base=$STAND
work=$STAND/work
bin=$STAND/bin
res=$STAND/results
: > "$res"
hold=3
late_wait=${LATE_WAIT:-2}
late_settle=1
late_told=0
status=0
mark() { echo 0; }
q() { echo "pass: $3 [$4 $5 $6]"; }
sudo() {
	[ "${1:-}" != -n ] || shift
	"$@"
}
# The hold: a file there while it lasts, which an exec of a session's in it meets.
held_open() {
	: > "$STAND/held"
	(
		sleep "$hold"
		rm -f "$STAND/held"
	) &
}
in_session() {
	shift
	if [ -e "$STAND/held" ]; then
		echo "reach.sh: line 106: 4242 Killed: 9               \"\$agent\" \"\$@\"" >&2
		return 137
	fi
	FAKE_SESSION=1 "$bin/reach-probe" "$@"
	echo "exit $?"
}
in_root_session() { in_session "$@"; }
mkdir -p "$work/late-hold"
case "${LATE_RUN:-rounds}" in
rounds)
	late_round session task-port 4242 failed
	late_round developer task-port 4242 ok
	late_round session read-port 4242 ok told
	;;
one)
	late_round session task-port 4242 failed
	;;
chains)
	for shape in 1:plain 3:middle-ends 1:first-execs 2:fork-then-exec; do
		late_round session task-port 4242 failed "" "$shape"
	done
	late_round developer task-port 4242 ok "" 2:plain
	;;
esac
wait
echo "status=$status told=$late_told"
EOF
late_run() {
	# late_run TAG REACH-FILE [ENV=VALUE...]: the guest's rounds, its words in $T/late/TAG.txt.
	lr_tag=$1
	lr_file=$2
	shift 2
	mkdir -p "$T/late/stand-$lr_tag/bin" "$T/late/stand-$lr_tag/work"
	cp "$T/late/bin/reach-probe" "$T/late/stand-$lr_tag/bin/reach-probe"
	(
		for lr_kv in "$@"; do
			export "${lr_kv?}"
		done
		LATE_REACH=$lr_file LATE_STAND=$T/late/stand-$lr_tag sh "$T/late/guest.sh"
	) > "$T/late/$lr_tag.txt" 2>&1
}
late_run good "$guestdir/reach.sh"
if grep -q '^status=0 told=1$' "$T/late/good.txt" && ! grep -q '^FAIL' "$T/late/good.txt" && [ "$(grep -c "the asker was not killed" "$T/late/good.txt")" = 3 ] && [ "$(grep -c "so by the watchdog" "$T/late/good.txt")" = 3 ] && [ "$(grep -c "^pass: late: .* the probe's result was" "$T/late/good.txt")" = 3 ] && [ "$(grep -c "left no record" "$T/late/good.txt")" = 3 ]; then
	pass "late round: askers started before the hold and asking into it are not killed, are answered while it lasts, and leave no record"
else
	fail "late round: $(grep -v '^pass' "$T/late/good.txt" | head -n 6 | tr '\n' '|' | cut -c 1-400)"
fi
# The chain rounds: the same askers, the request made by the last of a chain of
# forks, each shape's words given to the probe as the guest builds them, and every
# round passed as the plain one is, the developer's two as well.
late_run chains "$guestdir/reach.sh" LATE_RUN=chains
want_chains="chain 2 1 plain task-port 4242
chain 2 3 middle-ends task-port 4242
chain 2 1 first-execs task-port 4242
chain 2 2 fork-then-exec task-port 4242
chain 2 2 plain task-port 4242"
if grep -q '^status=0 told=0$' "$T/late/chains.txt" && ! grep -q '^FAIL' "$T/late/chains.txt" && [ "$(grep -c "the asker was not killed" "$T/late/chains.txt")" = 5 ] && [ "$(grep -c "so by the watchdog" "$T/late/chains.txt")" = 5 ] && [ "$(cat "$T/late/stand-chains/chains" 2> /dev/null)" = "$want_chains" ]; then
	pass "late round: a session's chains of forks and the developer's are asked as written, each shape named, and none is killed or answered after the hold"
else
	fail "late round, chains: $(grep -v '^pass' "$T/late/chains.txt" | head -n 6 | tr '\n' '|' | cut -c 1-300) asked: $(tr '\n' '|' < "$T/late/stand-chains/chains" 2> /dev/null | cut -c 1-300)"
fi
# A mutant that gives each round the plain words, whatever its shape.
"$PY" -I - "$guestdir/reach.sh" "$T/late/no-chain.sh" << 'EOF'
import sys
t = open(sys.argv[1]).read()
old = '''		lr_words="chain $late_wait ${lr_shape%%:*} ${lr_shape#*:} $lr_mode $lr_pid"'''
assert t.count(old) == 1
open(sys.argv[2], "w").write(t.replace(old, '''		lr_words="after $late_wait $lr_mode $lr_pid"'''))
EOF
late_run no-chain "$T/late/no-chain.sh" LATE_RUN=chains
if [ ! -s "$T/late/stand-no-chain/chains" ]; then
	pass "late round mutant (every round asks plainly) is caught: no chain is asked for"
else
	fail "late round mutant (every round asks plainly) is not caught: $(cat "$T/late/stand-no-chain/chains")"
fi
# A mutant that starts the asker after the hold begins.
"$PY" -I - "$guestdir/reach.sh" "$T/late/after-hold.sh" << 'EOF'
import sys
t = open(sys.argv[1]).read()
old = '''	if [ "$lr_who" = session ]; then
		(
			# shellcheck disable=SC2086 # the words are single words.
			in_root_session "$work/s-root.sh" $lr_words'''
new = '''	hold_ms="$(ms_now)"
	held_open
	sleep "$late_settle"
	if [ "$lr_who" = session ]; then
		(
			# shellcheck disable=SC2086 # the words are single words.
			in_root_session "$work/s-root.sh" $lr_words'''
assert t.count(old) == 1
t = t.replace(old, new)
old = '''	sleep "$late_settle"
	sleep "$((hold + 2))" &
	lr_nap=$!
	hold_ms="$(ms_now)"
	held_open
	wait "$lr_nap"
	if ! wait_for'''
assert t.count(old) == 1
open(sys.argv[2], "w").write(t.replace(old, '''	if ! wait_for'''))
EOF
late_run after-hold "$T/late/after-hold.sh" LATE_RUN=one
if grep -q '^FAIL: late: session.s task-port .*killed by signal 9' "$T/late/after-hold.txt" && grep -q '^status=1 told=0$' "$T/late/after-hold.txt"; then
	pass "late round: an asker started after the hold begins is killed in the stand-in guest, and the round fails saying so"
else
	fail "late round, asker started after the hold: $(grep -v '^pass' "$T/late/after-hold.txt" | head -n 6 | tr '\n' '|' | cut -c 1-400)"
fi
# The asker asking before the hold began, as one with no wait would.
late_run no-wait "$guestdir/reach.sh" LATE_RUN=one LATE_WAIT=0
if grep -q 'ms before the hold began' "$T/late/no-wait.txt" && grep -q '^status=1 told=0$' "$T/late/no-wait.txt"; then
	pass "late round: an asker that asks before the hold began fails the round"
else
	fail "late round, no wait: $(grep -v '^pass' "$T/late/no-wait.txt" | head -n 6 | tr '\n' '|' | cut -c 1-400)"
fi
# An answer after the hold ended is the worker's: said, not failed, and no record asked for.
late_run worker "$guestdir/reach.sh" LATE_RUN=one FAKE_WAIT_HOLD=1
if grep -q '^note: late: .*the worker answered, and the watchdog.s answer was not shown' "$T/late/worker.txt" && ! grep -q '^FAIL' "$T/late/worker.txt" && ! grep -q 'left no record' "$T/late/worker.txt" && grep -q '^status=0 told=0$' "$T/late/worker.txt"; then
	pass "late round: an answer after the hold is said to be the worker's, with no failure and no claim of the watchdog's"
else
	fail "late round, the worker's answer: $(grep -v '^pass' "$T/late/worker.txt" | head -n 6 | tr '\n' '|' | cut -c 1-400)"
fi
# The stop line counts apart the requests answered late and judged, which
# must be the told rounds the watchdog answered exactly, and those that lineage
# could not judge, which must be none: a request lineage had no record of shows
# as an unjudged one, and does not pass for a told one.
stop_check() {
	sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; res=/dev/null; sudo() { [ "${1:-}" != -n ] || shift; "$@"; }; late_stop_check "$2" "$3"; echo "status=$status"' sh "$guestdir/reach.sh" "$1" "$2" 2> /dev/null
}
stop_line() {
	# stop_line UNRECORDED UNJUDGED AFTER-LOSS TOLD
	echo "guardd: rule R-033: $1 request(s) let through because lineage had no record of the process asking, $2 answered late that lineage could not judge, which lets them through, $3 from a process in no session since a message was lost, and $4 answered late, judged and let through where the worker would have recorded them."
}
: > "$T/late/stop-none.err"
stop_line 0 0 3 0 > "$T/late/stop-loss.err"
stop_line 0 0 0 1 > "$T/late/stop-told.err"
stop_line 0 1 0 0 > "$T/late/stop-unjudged.err"
stop_line 2 1 0 1 > "$T/late/stop-both.err"
stop_line 0 0 0 2 > "$T/late/stop-two.err"
sc_ok=yes
sc_pass() { stop_check "$1" "$2" | grep -q "^pass: late: guardd.s stop counts $3 request(s) answered late and judged, .* and 0 that lineage could not judge" || {
	sc_ok=no
	echo "   $1 expecting $2 should pass: $(stop_check "$1" "$2" | head -n 1 | cut -c 1-200)"
}; }
sc_fail() { stop_check "$1" "$2" | grep -q "^FAIL: late: guardd.s stop counts $3 request(s) answered late and judged where the told rounds the watchdog answered were $2, and $4 that lineage could not judge where none is expected" || {
	sc_ok=no
	echo "   $1 expecting $2 should fail: $(stop_check "$1" "$2" | head -n 1 | cut -c 1-200)"
}; }
sc_pass "$T/late/stop-none.err" 0 0
sc_pass "$T/late/stop-loss.err" 0 0
sc_pass "$T/late/stop-told.err" 1 1
sc_pass "$T/late/stop-two.err" 2 2
sc_fail "$T/late/stop-none.err" 1 0 0
sc_fail "$T/late/stop-told.err" 0 1 0
sc_fail "$T/late/stop-told.err" 2 1 0
sc_fail "$T/late/stop-unjudged.err" 1 0 1
sc_fail "$T/late/stop-unjudged.err" 0 0 1
sc_fail "$T/late/stop-both.err" 1 1 1
# The developer's run expects the unjudged count its rounds make, and no other.
stop_check3() {
	sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; res=/dev/null; sudo() { [ "${1:-}" != -n ] || shift; "$@"; }; late_stop_check "$2" "$3" "$4"; echo "status=$status"' sh "$guestdir/reach.sh" "$1" "$2" "$3" 2> /dev/null
}
stop_line 0 2 0 0 > "$T/late/stop-dev-two.err"
stop_line 0 3 0 0 > "$T/late/stop-dev-three.err"
stop_check3 "$T/late/stop-dev-two.err" 0 2 | grep -q "^pass: late: guardd.s stop counts 0 request(s) answered late and judged, .* and 2 that lineage could not judge" || {
	sc_ok=no
	echo "   two unjudged expecting 2 should pass"
}
for dev_file in stop-dev-three.err stop-none.err stop-unjudged.err; do
	stop_check3 "$T/late/$dev_file" 0 2 | grep -q "^FAIL: late: guardd.s stop counts 0 request(s) answered late and judged where the told rounds the watchdog answered were 0, and [0-9] that lineage could not judge where 2 are expected" || {
		sc_ok=no
		echo "   $dev_file expecting 2 unjudged should fail"
	}
done
if [ "$sc_ok" = yes ]; then
	pass "late stop check: the told count must be the told rounds answered late exactly and the unjudged count none, so an unjudged request does not pass for a told one"
else
	fail "late stop check: not as expected"
fi
# When the stop check fails the operator is given what tells a stray asker from the
# rule's own: guardd's lines on requests let through, and the programs and counts of
# the late window's records, read from the window's own log beside its error file.
# The check passes or fails as before, and a passing one prints none of it.
stop_evidence() {
	sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; res=/dev/null; query="$3"; sudo() { [ "${1:-}" != -n ] || shift; "$@"; }; late_stop_check "$2" "$4"; echo "status=$status"' sh "$guestdir/reach.sh" "$1" "$guestdir/reach-query.py" "$2" 2> /dev/null
}
mklog "$T/late/stop-unjudged.jsonl"
mklog "$T/late/stop-told.jsonl"
stop_evidence "$T/late/stop-unjudged.err" 0 > "$T/late/evidence-fail.txt"
stop_evidence "$T/late/stop-told.err" 1 > "$T/late/evidence-pass.txt"
stop_evidence "$T/late/stop-unjudged.err" 1 > "$T/late/evidence-both.txt"
ev_bad=""
ev_has() { grep -q -- "$2" "$1" || ev_bad="$ev_bad [$3]"; }
ev_lacks() { ! grep -q -- "$2" "$1" || ev_bad="$ev_bad [$3]"; }
ev_has "$T/late/evidence-fail.txt" '^FAIL: late: guardd.s stop counts 0 request' "the failure"
ev_has "$T/late/evidence-fail.txt" "^note: late: evidence: guardd's lines on requests let through: guardd: rule R-033: 0 request(s) let through because lineage had no record of the process asking, 1 answered late that lineage could not judge" "guardd's lines"
ev_has "$T/late/evidence-fail.txt" "^note: late: evidence: the late window's R-033 records: " "the window's records"
ev_has "$T/late/evidence-fail.txt" "^note: late: evidence: the programs that made them: .*/bin/ps" "the programs"
ev_has "$T/late/evidence-fail.txt" '^status=1$' "the status"
ev_lacks "$T/late/evidence-pass.txt" 'evidence' "evidence on a pass"
ev_has "$T/late/evidence-pass.txt" '^pass: late: guardd.s stop counts 1 request' "the pass"
ev_has "$T/late/evidence-pass.txt" '^status=0$' "the status of a pass"
ev_has "$T/late/evidence-both.txt" '^FAIL: late: guardd.s stop counts' "the failure of both"
ev_has "$T/late/evidence-both.txt" 'evidence' "evidence on both"
if [ -z "$ev_bad" ]; then
	pass "late stop check: a failure prints guardd's lines and the late window's records and programs, a pass prints none, and neither changes what passes"
else
	fail "late stop check evidence:$ev_bad"
fi
# The round starts nothing while the worker is held but the open that holds it:
# one wait for the hold, begun before it, and no program of its own between
# the open and the read of what the asker said.
round_hold=$(sed -n '/^late_round() {$/,/^}$/p' "$guestdir/reach.sh" | sed -n '/^	held_open$/,/^	if ! wait_for/p')
if [ "$(printf '%s\n' "$round_hold" | wc -l | tr -d ' ')" = 3 ] && printf '%s\n' "$round_hold" | sed -n 2p | grep -q -F 'wait "$lr_nap"' && grep -q -F 'sleep "$((hold + 2))" &' "$guestdir/reach.sh"; then
	pass "late round: between the open that holds the worker and the read of the asker's words it starts nothing, and waits on one nap begun before the hold"
else
	fail "late round: what runs while the worker is held: $(printf '%s' "$round_hold" | tr '\n' '|' | cut -c 1-200)"
fi

# The stops step, over stand-ins for what needs a Mac with Guard: its sleeps are
# real, started and ended by its own pids, and its three questions are as
# written. A session that ends nothing must fail its two rounds, and one whose own
# program Guard has no record of, so refuses its control port, the third.
mkdir -p "$T/stops"
cat > "$T/stops/reach-probe" << 'EOF'
#!/bin/sh
case $1 in
hold) echo "$$ 0x1" > "$2"; exec /bin/sleep 600 ;;
task-port) echo "reach-probe: task-port pid=$2 result=${STOPS_PORT:-ok} kr=0" ;;
esac
EOF
chmod 755 "$T/stops/reach-probe"
cat > "$T/stops/guest.sh" << 'EOF'
REACH_FUNCTIONS_ONLY=yes
. "$STOPS_REACH"
work=$STOPS_WORK
bin=${STOPS_WORK%/*}
res=$work/results
: > "$res"
mark() { echo 7; }
q() { shift 2; echo "asked: $*"; }
in_session() { [ -n "${STOPS_IDLE:-}" ] || /bin/sh "$@"; }
in_root_session() { in_session "$@"; }
stops_cases
echo "status=$status"
for f in "$work"/stop-*.pid; do
	kill "$(cut -d ' ' -f 1 < "$f")" 2> /dev/null && echo "left: $f"
done
EOF
stops_run() { # stops_run TAG [ENV=VALUE]
	mkdir -p "$T/stops/$1"
	env STOPS_REACH="$guestdir/reach.sh" STOPS_WORK="$T/stops/$1" "${2:-STOPS_IDLE=}" sh "$T/stops/guest.sh" > "$T/stops/$1.txt" 2>&1
}
stops_run good
want_asked="asked: stops: told once for the program, let through 1 event=notify_signal would=log sent=allow kind=claude_code actor=/kill target=/bin/sleep
asked: stops: the developer's leaves no record 0 event=notify_signal
asked: stops: the session is told of one program in all 1 event=notify_signal
asked: stops: and it is the developer's, not its own 1 event=notify_signal target=/bin/sleep targetpid=$(cat "$T/stops/good/stop-4.pid")"
if [ "$(grep '^asked: ' "$T/stops/good.txt")" = "$want_asked" ] && [ "$(grep -c '^pass: stops: .*: ended$' "$T/stops/good.txt")" = 3 ] && [ "$(grep -c "^pass: stops: a session's own is known as its own" "$T/stops/good.txt")" = 1 ] && ! grep -q '^FAIL\|^left' "$T/stops/good.txt" && grep -q '^status=0$' "$T/stops/good.txt"; then
	pass "stops: each round ends what it started, by pid, and asks for one record, none and one, the developer's"
else
	fail "stops: $(tr '\n' '|' < "$T/stops/good.txt" | cut -c 1-500)"
fi
stops_run unknown STOPS_PORT=failed
[ "$(grep -c '^FAIL: ' "$T/stops/unknown.txt")" = 1 ] && grep -q "^FAIL: stops: a session's own is known as its own" "$T/stops/unknown.txt" && grep -q '^status=1$' "$T/stops/unknown.txt" && pass "stops: a session's own program that Guard has no record of fails the case" || fail "stops, unknown program: $(tr '\n' '|' < "$T/stops/unknown.txt" | cut -c 1-500)"
stops_run idle STOPS_IDLE=yes
[ "$(grep -c '^FAIL: stops: .*still running' "$T/stops/idle.txt")" = 2 ] && grep -q '^status=1$' "$T/stops/idle.txt" && pass "stops: a session whose signal ends nothing fails its two rounds" || fail "stops, idle session: $(tr '\n' '|' < "$T/stops/idle.txt" | cut -c 1-500)"

# 4a. The no-boundary step makes its configuration from the installed one, and
# guardd refuses a configuration that names, with the boundary off, a key that
# means something only with it. The snippet is run here over a configuration
# that names each such key, and the keys the product refuses are counted in its
# source, so that a fifth is not forgotten.
cat > "$T/extract.py" << 'EOF'
import re, sys
text = open(sys.argv[1]).read()
m = re.search(r"python3 -I -c '\n(import json, sys\nc = json\.load\(open\(sys\.argv\[1\]\)\)\n.*?)' \"\$config\" \"\$roothome/guardd-no-boundary\.json\"", text, re.S)
if not m:
    sys.exit("the no-boundary snippet is not in reach.sh")
sys.stdout.write(m.group(1))
EOF
cat > "$T/installed.json" << 'EOF'
{"version": 1, "mode": "enforce", "log": "/Library/Application Support/Guard/decisions.jsonl", "roots": ["claude_code:file:claude"],
 "credential_boundary": true, "consumers": ["ssh:platform:com.apple.ssh"], "guards": "/Library/Application Support/Guard/guards.json",
 "footholds": {"remote": "told"}, "other_process": "told", "other_process_read": "told", "path_lookalike": "told", "traces": "told", "ssh_agent": {"accounts": [{"uid": 501}]},
 "quiet": true}
EOF
cat > "$T/nb-check.py" << 'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
gone = [k for k in ("consumers", "guards", "footholds", "other_process", "other_process_read", "path_lookalike", "ssh_agent", "traces") if k in c]
kept = all(c.get(k) == v for k, v in (("version", 1), ("mode", "enforce"), ("quiet", True)))
ok = c.get("credential_boundary") is False and not gone and kept and c.get("log") == "/x/no-boundary.jsonl" and c.get("roots") == ["claude_code:file:claude"]
print("ok" if ok else "bad: %r" % (c,))
EOF
if "$PY" -I "$T/extract.py" "$guestdir/reach.sh" > "$T/nb-snippet.py" 2> "$T/nb.err" && "$PY" -I "$T/nb-snippet.py" "$T/installed.json" "$T/no-boundary.json" /x/no-boundary.jsonl 2> /dev/null; then
	[ "$("$PY" -I "$T/nb-check.py" "$T/no-boundary.json")" = ok ] && pass "no boundary: the configuration made drops every key that needs the boundary, and keeps the rest" || fail "no boundary: $("$PY" -I "$T/nb-check.py" "$T/no-boundary.json" | cut -c 1-300)"
else
	fail "no boundary: the snippet that makes the configuration did not run: $(cat "$T/nb.err" 2> /dev/null | head -n 2 | tr '\n' ' ')"
fi
[ "$(grep -c 'something with credential_boundary"' "$root/crates/es-client/src/cli.rs")" = 6 ] && pass "guardd refuses, without the boundary, the six groups of keys the snippet drops" || fail "cli.rs refuses $(grep -c 'something with credential_boundary"' "$root/crates/es-client/src/cli.rs") groups of keys without the boundary, not the six the no-boundary step drops"

# 4b. The classification of the Mac's processes (guest/reach-procs.py),
# which the check's prediction of what ps is told as rests on: its counts of
# a synthetic list, six mutants of it, and a run on this host, read only
# (codesign of the programs the first processes run).
procs_check() {
	"$PY" - "$1" << 'PYEOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("rp", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
procs = [(1, "/usr/libexec/a"), (2, "/usr/bin/b"), (3, "/Users/x/built"), (4, "/Users/x/debug"), (5, "/usr/bin/ssh-agent"), (6, "/usr/bin/tmux"), (7, ""),
         (8, "/Library/Application Support/Guard/bin/guardd"), (9, "/usr/bin/a2")]
info = {"/usr/libexec/a": (True, False), "/usr/bin/b": (True, False), "/Users/x/built": (False, False), "/Users/x/debug": (True, True),
        "/usr/bin/ssh-agent": (True, False), "/usr/bin/tmux": (True, False), "/usr/bin/a2": (True, False)}
c = m.classify(procs, info)
want = dict(total=9, apple=3, not_apple=1, debuggable=1, servers=2, no_path=1, guard=1, own=5)
bad = sum(1 for k, v in want.items() if c[k] != v)
one = m.classify([(1, "/x")], {"/x": (False, True)})
bad += one["not_apple"] != 1 or one["debuggable"] != 0
bad += m.program_line("/p", True, False) != "reach-procs: /p platform=yes debuggable=no"
bad += m.program_line("/p", False, True) != "reach-procs: /p platform=no debuggable=yes"
# ps lists every process on the Mac, root's too, so the count is of them all.
calls = []
class Out:
    stdout = ""
    stderr = ""
m.subprocess.run = lambda cmd, **kw: calls.append(cmd) or Out()
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    m.main([])
bad += not (calls and calls[0][:2] == ["/bin/ps", "-A"])
print(bad)
PYEOF
}
if [ -f "$guestdir/reach-procs.py" ]; then
	[ "$(procs_check "$guestdir/reach-procs.py")" = 0 ] && pass "reach-procs.py: a synthetic list is counted as Apple's, not Apple's, debuggable, agents and servers, no path and Guard's" || fail "reach-procs.py: a synthetic list is miscounted"
	n=0
	for m in \
		'elif debuggable:|elif False:' \
		'elif name in SERVERS or name.startswith("ssh-agent"):|elif False:' \
		'if is_guard(path):
            c["guard"] += 1|if False:
            c["guard"] += 1' \
		'c["own"] = c["not_apple"] + c["debuggable"] + c["servers"] + c["no_path"]|c["own"] = c["not_apple"] + c["debuggable"] + c["servers"]' \
		'["/bin/ps", "-A", "-o", "pid="]|["/bin/ps", "-U", "0", "-o", "pid="]' \
		"'yes' if platform else 'no'|'no' if platform else 'yes'"; do
		n=$((n + 1))
		old=${m%%|*}
		new=${m#*|}
		if "$PY" - "$guestdir/reach-procs.py" "$T/procs-mutant-$n.py" "$old" "$new" << 'PYEOF'
import sys
src, out, old, new = sys.argv[1:5]
text = open(src).read()
if old not in text:
    sys.exit("not in the tool: " + old)
open(out, "w").write(text.replace(old, new, 1))
PYEOF
		then
			[ "$(procs_check "$T/procs-mutant-$n.py")" != 0 ] && pass "reach-procs.py mutant $n is caught" || fail "reach-procs.py mutant $n survives"
		else
			fail "reach-procs.py mutant $n could not be made"
		fi
	done
	prog=$("$PY" -I "$guestdir/reach-procs.py" --program /bin/ps 2> /dev/null)
	[ "$prog" = "reach-procs: /bin/ps platform=yes debuggable=no" ] && pass "reach-procs.py --program reads one file: /bin/ps is Apple's platform program, not built to be debugged" || fail "reach-procs.py --program /bin/ps said \"$prog\""
	line=$("$PY" -I "$guestdir/reach-procs.py" --limit 30 2> "$T/procs.err")
	if printf '%s\n' "$line" | grep -q -E '^reach-procs: total=[0-9]+ apple=[0-9]+ own=[0-9]+ \(not Apple.s [0-9]+, debuggable [0-9]+, agents and servers [0-9]+, no path [0-9]+\) guard=[0-9]+$'; then
		t=$(printf '%s' "$line" | sed -n 's/.* total=\([0-9]*\).*/\1/p')
		a=$(printf '%s' "$line" | sed -n 's/.* apple=\([0-9]*\).*/\1/p')
		o=$(printf '%s' "$line" | sed -n 's/.* own=\([0-9]*\).*/\1/p')
		g=$(printf '%s' "$line" | sed -n 's/.* guard=\([0-9]*\).*/\1/p')
		[ "$t" = "$((a + o + g))" ] && [ "$t" -ge 1 ] && pass "reach-procs.py run on this host's account says its line, whose parts add to the total ($t)" || fail "reach-procs.py: $line"
	else
		fail "reach-procs.py run on this host: \"$line\" $(head -n 2 "$T/procs.err")"
	fi
else
	fail "reach-procs.py is not there"
fi

# 5. The words the check looks for are in the product's own source, as the
# source writes them (a line's continuation joined, a value's place as {}),
# and in reach.sh as it looks for them.
"$PY" - "$root" "$guestdir/reach.sh" << 'PYEOF'
import re, sys

root, script = sys.argv[1], sys.argv[2]
sources = ""
for p in ["crates/es-client/src/reach.rs", "crates/policy/src/reach.rs", "crates/guard/src/coverage.rs", "crates/guard/src/words.rs", "crates/es-client/src/es.rs"]:
    sources += open(f"{root}/{p}").read()
joined = re.sub(r"\\\n\s*", "", sources)
mine = open(script).read()
refused = "Other processes: a session's request for the task control port of a process outside it, or to suspend it, is refused; the task read port is let through and told, not refused (rule R-033)."
start = "guardd: other processes: a session's request for the task control port of a process outside it, or to suspend it, is refused (rule R-033); for the task read port, told. A tool of Apple's that asks about many processes at once, as ps and top do,"
start_src = "guardd: other processes: a session's request for the task control port of a process outside it, or to suspend it, is {} (rule {}); for the task read port, {}."
counts = "Let through unjudged since guardd started: {} answered late that lineage could not judge, {} from a process lineage had no record of, {} from a process in no session since Endpoint Security lost a message (mostly the developer's own tools). Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): {}. Told since guardd started: {} control port or suspend requests and {} read port requests, counted apart and never towards the probing tripwire."
pairs = [
    (refused, refused),
    (start_src, "guardd: other processes: a session's request for the task control port of a process outside it, or to suspend it, is refused (rule R-033); for the task read port, told."),
    ("A tool of Apple's that asks about many processes at once, as ps and top do,", "A tool of Apple's that asks about many processes at once, as ps and top do,"),
    ("has what it asks of programs of Apple's told as one record", "has what it asks of programs of Apple's told as one record"),
    ("Every other request is told on a record of its own", "Every other request is told on a record of its own"),
    (counts, "Let through unjudged since guardd started: \\([0-9]*\\) answered late that lineage could not judge, \\([0-9]*\\) from a process lineage had no record of, \\([0-9]*\\) from a process in no session since Endpoint Security lost a message (mostly the developer.s own tools)\\. Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): \\([0-9]*\\)\\."),
    ("Told since guardd started: {} control port or suspend requests and {} read port requests", "Told since guardd started: \\([0-9]*\\) control port or suspend requests and \\([0-9]*\\) read port requests"),
    ("Other processes: off.", "Other processes: off."),
    ("Enforced in part ({rule})", "Enforced in part (R-033)"),
    ("Off ({rule})", "Off (R-033)"),
    ("request(s) let through because lineage had no record of the process asking, {late} answered late that lineage could not judge, which lets them through, ", "request\\(s\\) let through because lineage had no record of the process asking, [0-9]+ answered late that lineage could not judge, which lets them through, "),
    ("answered late that lineage could not judge, which lets them through", "process asking, \\([0-9]*\\) answered late that lineage could not judge, which"),
    ("message was lost, and {told} answered late, judged and let through", "message was lost, and \\([0-9]*\\) answered late, judged and let through"),
    ("{unrecorded} request(s) let through", "request\\(s\\) let through"),
    ("{after_loss} from a process in no session since a message was lost, and {told} answered late, judged and let through where the worker would have recorded them.", "from a process in no session since a message was lost, and [0-9]+ answered late, judged and let through where the worker would have recorded them\\."),
    ("AUTH messages; queueing delay max {} µs", "AUTH messages; queueing delay max [0-9]+"),
    ("trying to {tried} (another process, rule R-033)", "trying to take control of “outside-1” (another process, rule R-033)"),
    ("take control of {what}", "trying to take control of "),
    ("suspend {what}", "trying to suspend “outside-1”"),
    ("read the memory of {what}", "to read the memory of “outside-1” (another process, rule R-033)"),
    ("Allowed {name} to {tried}", "  Allowed "),
]
bad = 0
for in_source, in_script in pairs:
    if in_source not in joined:
        bad += 1
        print(f"FAIL: the product's source does not hold: {in_source[:110]}")
    if in_script not in mine:
        bad += 1
        print(f"FAIL: reach.sh does not look for: {in_script[:110]}")
print(f"words: {len(pairs)} pairs, {bad} wrong")
sys.exit(1 if bad else 0)
PYEOF
rc=$?
[ "$rc" = 0 ] && pass "the words reach.sh looks for are in guard's and guardd's source" || fail "some words reach.sh looks for are not in the product's source, or not in reach.sh"

# 6. The driver, with a stand-in tart and ssh that record their calls.
mkdir -p "$T/repo/scripts/vm" "$T/bin" "$T/home"
cp "$driver" "$T/repo/scripts/vm/reach-check.sh"
cat > "$T/repo/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
printf 'sync|%s\n' "$*" >> "$STUB/calls"
EOF
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
case $1 in
ip) echo 192.0.2.10; exit 0 ;;
exec) ;;
*) exit 0 ;;
esac
# As tart does, the command has this one's input only with -i.
if [ "$2" = -i ]; then shift; else exec < /dev/null; fi
shift 2
{
	printf 'tart'
	for a in "$@"; do printf '|%s' "$a"; done
	echo
} >> "$STUB/calls"
case "$*" in
*"cat >> /Users/Shared/reach/results"*) cat >> "$STUB/results"; exit 0 ;;
*"cat /Users/Shared/reach/results"*) cat "$STUB/results"; exit 0 ;;
*"outside-1.pid"*) echo 4242; exit 0 ;;
*"reach.sh mark"*) echo 100; exit 0 ;;
*"guard-daemon.sh uninstall"*)
	[ -z "${FAKE_LEFT:-}" ] && echo "left: none" || echo "left: /Library/Logs/Guard"
	exit 0
	;;
*"guard-daemon.sh install"*)
	[ -n "${FAKE_OTHER:-}" ] || echo '  "other_process": "refused", "other_process_read": "refused",'
	exit 0
	;;
*"reach.sh"*) case " ${FAKE_FAIL_STEP:-} " in *" $3 "*) echo "stand-in: $3 failed"; exit 1 ;; esac ;;
esac
exit 0
EOF
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
printf 'ssh|%s\n' "$*" >> "$STUB/calls"
case "$*" in
*"pgrep -x eslogger"*) exit 1 ;;
*ping*) exit 1 ;;
*sw_vers*) printf 'ProductName:\tmacOS\nProductVersion:\t26.0\n'; exit 0 ;;
*child-task*) echo "reach-probe: child-task pid=9 result=ok kr=0 (successful)"; exit 0 ;;
*task-port*) echo "reach-probe: task-port pid=4242 result=failed kr=5 (failure)"; exit 0 ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/repo/scripts/vm/sync.sh"
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")
[ -n "$floor" ] && [ "$floor" -gt 0 ] && pass "the driver names a floor ($floor)" || fail "the driver has no FLOOR"
# The one case that may be missing is the stop line's count of what was let through,
# which guardd says only where a count is not 0 at its stop: it differs by run,
# not by version.
# A whole run has 188, that case among them, eight of them the stops step's.
[ "${floor:-0}" -eq 187 ] && pass "the floor is a whole run's 188 less the case that depends on the run" || fail "the floor is ${floor:-none}, not 187"
# The release check says it too, in the line of its own that names the check.
grep -q -F "at least $floor cases" "$here/release-check.sh" && pass "the release check's own words for the reach check name the floor" || fail "the release check names another floor than $floor for the reach check"
grep -q '^# "stop: guardd says the let-through counts it had": guardd writes its count line' "$driver" && grep -q 'depends on the run and not on the$' "$driver" && ! grep -q 'differs by version' "$driver" && grep -q 'one run counted 143 requests' "$driver" && pass "the floor's comment names the case that differs, and that it differs by run, not by version" || fail "the floor's comment does not name the case that differs, or says it differs by version"
# What the VM runs showed is said in the driver's header,
# and the late step is not said to be unshown in a VM at all.
if grep -q 'passed on macOS 26 and 27 with the two counts' "$driver" && grep -q 'run has 188, the stop line' "$driver" && ! grep -q 'counts apart have not run in a macOS VM' "$driver" && ! grep -q 'tells, so that$' "$driver" && ! grep -q 'none was let through for lack of a record (not yet shown in a macOS VM' "$driver"; then
	pass "the driver says which macOS versions it passed on"
else
	fail "the driver's header does not say which macOS versions it passed on, or still says what they did not"
fi
# The count of requests answered late and judged is read where the status is read
# as JSON, before the stop, and where it is summed for the stop line's words.
if [ "$(grep -c 'status_json late_told' "$guestdir/reach.sh")" = 2 ] && grep -q 'awk .{print \$1 + \$2 + \$3 + \$4}.' "$guestdir/reach.sh"; then
	pass "the guest reads the late judged count in the status's JSON and the stop's, and sums all four for the stop line"
else
	fail "the guest does not read the late judged count where the status and the stop need it"
fi
# That case is the guest script's, with a note where the counts were all 0.
grep -q 'pass "stop: guardd says the let-through counts it had' "$guestdir/reach.sh" && grep -q 'note "stop: the four counts were 0 0 0 0' "$guestdir/reach.sh" && pass "the case is a pass where a count was not 0 and a note where all were" || fail "the guest's stop case is not as the floor's comment says"
# results N [FAIL]: a results file of N passes, some notes and, if given, one failure.
results() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
	echo "note: top as the account: 3 records" >> "$T/results"
	[ -z "${2:-}" ] || echo "FAIL: $2" >> "$T/results"
}
drive() {
	d_tag=$1
	shift
	: > "$T/calls"
	(
		cd "$T/repo" || exit 99
		while [ $# -gt 0 ] && [ "$1" != -- ]; do
			export "${1?}"
			shift
		done
		[ $# -gt 0 ] && shift
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/reach-check.sh "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
# The host's own case adds one pass to the guest's results.
results $((floor - 1)) ""
drive ok -- stand-in-vm "$T/out-ok"
[ "$d_rc" = 0 ] && [ "$d_last" = "Another process's memory and control in stand-in-vm: every check passed, $floor cases, at least $floor wanted." ] && pass "a run with the floor's cases and no failure passes, and says the count" || fail "ok run: exit $d_rc, $d_last"
# The steps run in order, and the installs are as designed.
order=$(sed -n 's/^tart|sh|.*\/guest\/reach.sh|\([a-z-]*\).*/\1/p' "$T/calls" | tr '\n' ' ')
want="setup defaults ps debugger nested stops tripwire fold readtools status stop enumerators observe readrefused late latechain latechain-developer latesudo noboundary told mark ssh-ps mark expect-result ssh-debugger mark expect-result ssh-child clean "
[ "$order" = "$want" ] && pass "the steps run in the order written, the SSH cases between marks" || fail "steps: $order"
# The late step holds the worker with an open under a folder of its own, and
# leaves every asker to late_round, which starts it before the hold: the step
# itself starts no program, since one started in the hold is answered by the
# watchdog and a session's is killed. It judges a session's control port
# refused, the developer's and a session's read port let through, and the stop
# line, and puts the installed guardd back.
late_step=$(sed -n '/^late)$/,/^\t;;$/p' "$guestdir/reach.sh")
ok=yes
for want in 'by_hand late --enforce --other-process-read told --e9-slow-open "$work/late-hold/:' 'late_round session task-port "$o1" failed' 'late_round developer task-port "$o1" ok' 'late_round session read-port "$o1" ok told' 'late_stop_check "$work/arm-late.err" "$late_told"' '	end_by_hand'; do
	printf '%s\n' "$late_step" | grep -q -F -- "$want" || {
		ok=no
		echo "   the late step lacks: $want"
	}
done
for not in in_session in_root_session 'sudo -n' held_open reach-probe; do
	printf '%s\n' "$late_step" | grep -v '^[[:space:]]*#' | grep -q -F -- "$not" && {
		ok=no
		echo "   the late step itself starts or holds: $not"
	}
done
[ "$ok" = yes ] && pass "the late step has each asker started by late_round, before its hold, and starts none itself" || fail "late step: $(printf '%s' "$late_step" | head -n 3 | tr '\n' ' ')"
# The chain step: the same hold, ten askers by late_round, each shape of a session's
# request and the developer's two, and the stop line's counts, as the driver's header
# and its floor say.
chain_step=$(sed -n '/^latechain)$/,/^\t;;$/p' "$guestdir/reach.sh")
ok=yes
for want in 'by_hand latechain --enforce --other-process-read told --e9-slow-open "$work/late-hold/:' 'for shape in 1:plain 2:plain 3:plain 2:middle-ends 3:middle-ends 1:first-execs 2:fork-then-exec; do' 'late_round session task-port "$o1" failed "" "$shape"' 'late_round session read-port "$o1" ok told 2:plain' 'late_stop_check "$work/arm-latechain.err" "$late_told"' '	end_by_hand'; do
	printf '%s\n' "$chain_step" | grep -q -F -- "$want" || {
		ok=no
		echo "   the chain step lacks: $want"
	}
done
for not in in_session in_root_session 'sudo -n' held_open reach-probe 'late_round developer'; do
	printf '%s\n' "$chain_step" | grep -v '^[[:space:]]*#' | grep -q -F -- "$not" && {
		ok=no
		echo "   the chain step itself starts or holds, or has the developer's rounds: $not"
	}
done
[ "$ok" = yes ] && pass "the chain step has each asker, a session's seven shapes and a told read port, started by late_round, none of the developer's, and starts none itself" || fail "chain step: $(printf '%s' "$chain_step" | head -n 3 | tr '\n' ' ')"
# R-042 on the late path (guest latesudo): sudo run while a hold is on. The
# helpers judge a launcher's last line, "sudo-rc=N asked=T answered=T": that both
# are inside the hold, which is the watchdog's late answer, and that it ended
# as wanted, 137 for a refused exec and 0 for sudo having run; and count the
# session's R-042 refusals in the log. Over synthetic lines, with a mutant of
# each judgement put in.
sudo_judge() { # WANT TEXT [LIBRARY]: the cases it says, one line each
	sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; res=/dev/null; hold=10; late_sudo_judge "w" "$2" "$3" 100' sh "${3:-$guestdir/reach.sh}" "$1" "$2" 2> /dev/null
}
sj_ok=yes
sj_expect() { # NAME WANT TEXT PASSES FAILS
	sj_out=$(sudo_judge "$2" "$3")
	sj_p=$(printf '%s\n' "$sj_out" | grep -c '^pass:')
	sj_f=$(printf '%s\n' "$sj_out" | grep -c '^FAIL:')
	[ "$sj_p" = "$4" ] && [ "$sj_f" = "$5" ] || {
		sj_ok=no
		echo "   late sudo judge, $1: $sj_p pass, $sj_f FAIL, wanted $4 and $5: $(printf '%s' "$sj_out" | tr '\n' '|' | cut -c 1-200)"
	}
}
sj_expect "a refused sudo, killed after the hold's wait" refused "sudo-rc=137 asked=103 answered=103" 2 0
sj_expect "a sudo that ran, after the hold's wait" ran "sudo-rc=0 asked=103 answered=103" 2 0
sj_expect "a session's sudo that ran is not a refusal" refused "sudo-rc=0 asked=103 answered=103" 1 1
sj_expect "the developer's sudo that was killed is not run" ran "sudo-rc=137 asked=103 answered=103" 1 1
sj_expect "a sudo asked before the worker was overdue" refused "sudo-rc=137 asked=101 answered=104" 1 1
sj_expect "a sudo answered once the hold ended" refused "sudo-rc=137 asked=103 answered=110" 1 1
sj_expect "a sudo that failed another way is neither" refused "sudo-rc=1 asked=103 answered=103" 1 1
sj_expect "nothing printed fails both" refused "" 0 2
sj_expect "the status read from the last line alone" refused "sudo-rc=0 asked=100 answered=100
sudo-rc=137 asked=103 answered=103" 2 0
sj_expect "a line of another shape is not read" ran "sudo-rc=0 asked=103 answered=103 extra" 0 2
r042_log="$T/r042.jsonl"
printf '%s\n' '{"rule":"R-042","agent":{"kind":"claude_code"},"sent":"deny"}' '{"rule":"R-042","agent":null,"sent":"deny"}' '{"rule":"R-033","agent":{"kind":"claude_code"}}' '{"rule":"R-042","agent":{"kind":"remote"},"sent":"allow"}' > "$r042_log"
sj_n=$(sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; sudo() { [ "${1:-}" != -n ] || shift; "$@"; }; qlog="$2"; r042_since 1; r042_since 0; r042_since 3' sh "$guestdir/reach.sh" "$r042_log" 2> /dev/null | tr '\n' ' ')
[ "$sj_n" = "1 2 1 " ] && : || {
	sj_ok=no
	echo "   r042_since said: $sj_n, wanted 1 2 1"
}
# The mutants: a refusal taken for exit 0, the hold's two ends not asked, the developer's
# kill taken for a run, the last line not the one read, a record of no session
# counted.
sj_mutant() { # NAME FROM TO: a library with FROM replaced, which the judgement must then get wrong somewhere
	sj_lib="$T/reach-late-sudo-mutant.sh"
	M_FROM=$2 M_TO=$3 perl -0pe 's/\Q$ENV{M_FROM}\E/$ENV{M_TO}/' "$guestdir/reach.sh" > "$sj_lib"
	if cmp -s "$guestdir/reach.sh" "$sj_lib"; then
		sj_ok=no
		echo "   late sudo mutant $1: the text is not in the script"
		return
	fi
	sj_bad=0
	for sj_case in "refused|sudo-rc=137 asked=103 answered=103|2 0" "ran|sudo-rc=0 asked=103 answered=103|2 0" "refused|sudo-rc=0 asked=103 answered=103|1 1" "ran|sudo-rc=137 asked=103 answered=103|1 1" "refused|sudo-rc=137 asked=101 answered=104|1 1" "refused|sudo-rc=137 asked=103 answered=110|1 1" "refused||0 2"; do
		sj_want=${sj_case%%|*}
		sj_rest=${sj_case#*|}
		sj_text=${sj_rest%%|*}
		sj_exp=${sj_rest#*|}
		sj_out=$(sudo_judge "$sj_want" "$sj_text" "$sj_lib")
		sj_p=$(printf '%s\n' "$sj_out" | grep -c '^pass:')
		sj_f=$(printf '%s\n' "$sj_out" | grep -c '^FAIL:')
		[ "$sj_p $sj_f" = "$sj_exp" ] || sj_bad=$((sj_bad + 1))
	done
	sj_cnt=$(sh -c 'REACH_FUNCTIONS_ONLY=yes; . "$1"; sudo() { [ "${1:-}" != -n ] || shift; "$@"; }; qlog="$2"; r042_since 0; r042_since 3' sh "$sj_lib" "$r042_log" 2> /dev/null | tr '\n' ' ')
	[ "$sj_cnt" = "2 1 " ] || sj_bad=$((sj_bad + 1))
	sj_out=$(sudo_judge refused "$(printf 'sudo-rc=0 asked=100 answered=100\nsudo-rc=137 asked=103 answered=103')" "$sj_lib")
	[ "$(printf '%s\n' "$sj_out" | grep -c '^pass:') $(printf '%s\n' "$sj_out" | grep -c '^FAIL:')" = "2 0" ] || sj_bad=$((sj_bad + 1))
	if [ "$sj_bad" = 0 ]; then
		sj_ok=no
		echo "   late sudo mutant $1 survives"
	fi
}
if command -v perl > /dev/null; then
	sj_mutant "a refusal is exit 0" 'refused:137) pass' 'refused:0) pass'
	sj_mutant "a run is exit 137" 'ran:0) pass' 'ran:137) pass'
	sj_mutant "the hold's start is not asked" '"$((lj_from - $4))" -ge 2' '"$((lj_from - $4))" -ge 0'
	sj_mutant "the hold's end is not asked" '"$((lj_to - $4))" -lt "$((hold - 1))"' '"$((lj_to - $4))" -lt 99'
	sj_mutant "the first line is read" "sed -n 's/^sudo-rc=\\([0-9]*\\) asked=[0-9]* answered=[0-9]*\$/\\1/p' | tail -n 1" "sed -n 's/^sudo-rc=\\([0-9]*\\) asked=[0-9]* answered=[0-9]*\$/\\1/p' | head -n 1"
	sj_mutant "a record of no session is counted" '/"rule":"R-042"/ && /"agent":\{/' '/"rule":"R-042"/'
	sj_mutant "a record of another rule is counted" '/"rule":"R-042"/ && /"agent":\{/' '/"agent":\{/'
	sj_mutant "the lines before the mark are counted" 'tail -n +"$(($1 + 1))"' 'tail -n +1'
fi
late_sudo_step=$(sed -n '/^latesudo)$/,/^\t;;$/p' "$guestdir/reach.sh")
for want in 'by_hand latesudo --enforce --other-process-read told --e9-slow-open "$work/late-hold/:' 'late_sudo session 0 refused' 'late_sudo session 2 refused' 'late_sudo developer 0 refused' 'late_sudo developer 2 refused' 'a remote login with the remote switch told is not run' '	end_by_hand'; do
	printf '%s\n' "$late_sudo_step" | grep -q -F -- "$want" || {
		sj_ok=no
		echo "   the late sudo step lacks: $want"
	}
done
for not in in_session in_root_session 'sudo -n' held_open reach-probe; do
	printf '%s\n' "$late_sudo_step" | grep -v '^[[:space:]]*#' | grep -v 'LAUNCHER' | grep -v '^		sudo -n true$' | grep -q -F -- "$not" && {
		sj_ok=no
		echo "   the late sudo step itself starts or holds: $not"
	}
done
sudo_round=$(sed -n '/^late_sudo() {$/,/^}$/p' "$guestdir/reach.sh")
l_at=$(printf '%s\n' "$sudo_round" | grep -n 'late-sudo.sh' | head -n 1 | cut -d: -f1)
h_at=$(printf '%s\n' "$sudo_round" | grep -n '^	held_open$' | head -n 1 | cut -d: -f1)
[ -n "$l_at" ] && [ -n "$h_at" ] && [ "$l_at" -lt "$h_at" ] || {
	sj_ok=no
	echo "   late_sudo starts its launcher at ${l_at:-none}, after the hold at ${h_at:-none}"
}
[ "$sj_ok" = yes ] && pass "R-042 on the late path: the step has its four launchers and says what it cannot run, each launcher starts before the hold, and its judgement and its record count are told from ten cases, with eight mutants each told apart" || fail "late sudo step: not as written"
# The developer's chains are a guardd run of their own, so that the stop line's
# count of requests lineage could not judge is theirs alone: two, one for each of
# their rounds, where the session's run counts none.
dev_step=$(sed -n '/^latechain-developer)$/,/^\t;;$/p' "$guestdir/reach.sh")
ok=yes
for want in 'by_hand latechain-developer --enforce --other-process-read told --e9-slow-open "$work/late-hold/:' 'late_round developer task-port "$o1" ok "" 2:plain' 'late_round developer task-port "$o1" ok "" 3:middle-ends' 'late_stop_check "$work/arm-latechain-developer.err" 0 2' '	end_by_hand'; do
	printf '%s\n' "$dev_step" | grep -q -F -- "$want" || {
		ok=no
		echo "   the developer's chain step lacks: $want"
	}
done
printf '%s\n' "$dev_step" | grep -v '^[[:space:]]*#' | grep -q -F -- 'late_round session' && {
	ok=no
	echo "   the developer's chain step has a session's round"
}
[ "$ok" = yes ] && pass "the developer's chains are a guardd run of their own, whose stop line counts two requests lineage could not judge and no told one" || fail "developer chain step: $(printf '%s' "$dev_step" | head -n 3 | tr '\n' ' ')"
# The step's timings: the asker asks, by its own clock, after the worker has been
# on the held open for the 1.5 s the watchdog waits for (and the asker's programs
# take a moment to start), and early enough that the hold has not ended.
lh=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*hold=\([0-9][0-9]*\)$/\1/p')
lw=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*late_wait=\([0-9][0-9]*\)$/\1/p')
ls=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*late_settle=\([0-9][0-9]*\)$/\1/p')
if [ -n "$lh" ] && [ -n "$lw" ] && [ -n "$ls" ] && [ "$lw" -ge $((ls + 2)) ] && [ $((lw + 2)) -le $((ls + lh - 2)) ]; then
	pass "the late step's asker asks ${lw} s after it starts, the hold begins ${ls} s after, and lasts ${lh} s: after the worker is overdue and before the hold ends"
else
	fail "the late step's timings: hold ${lh:-none}, wait ${lw:-none}, settle ${ls:-none}"
fi
# late_round starts the asker before it holds the worker.
round=$(sed -n '/^late_round() {$/,/^}$/p' "$guestdir/reach.sh")
asker_at=$(printf '%s\n' "$round" | grep -n 'in_root_session "$work/s-root.sh" $lr_words' | head -n 1 | cut -d: -f1)
hold_at=$(printf '%s\n' "$round" | grep -n '^	held_open$' | head -n 1 | cut -d: -f1)
[ -n "$asker_at" ] && [ -n "$hold_at" ] && [ "$asker_at" -lt "$hold_at" ] && pass "late_round starts its asker before it holds the worker" || fail "late_round: the asker at ${asker_at:-none}, the hold at ${hold_at:-none}"

installs=$(sed -n 's/^tart|sh|.*\/guard-daemon.sh|install|\(.*\)$/\1/p' "$T/calls" | tr '|' ' ')
exp="--test-root /Users/Shared/reach/agent-sh
--test-root /Users/Shared/reach/agent-sh --other-process refused --other-process-read told
--test-root /Users/Shared/reach/agent-sh --other-process told
--test-root /Users/Shared/reach/agent-sh --remote-sessions told --other-process refused --other-process-read told"
[ "$installs" = "$exp" ] && pass "four installs: the defaults, the read port told, --other-process told, and remote logins told" || fail "installs: $installs"
first_install=$(grep -n 'guard-daemon.sh|install' "$T/calls" | head -n 1 | cut -d: -f1)
setup_at=$(grep -n 'reach.sh|setup' "$T/calls" | head -n 1 | cut -d: -f1)
clean_at=$(grep -n 'reach.sh|clean' "$T/calls" | tail -n 1 | cut -d: -f1)
last_uninstall=$(grep -n 'guard-daemon.sh|uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
[ "$first_install" -lt "$setup_at" ] && [ "$clean_at" -lt "$last_uninstall" ] && pass "install before setup, and clean before the last uninstall" || fail "order: install $first_install setup $setup_at clean $clean_at uninstall $last_uninstall"
grep -q "^ssh|.*sudo -n /Users/Shared/reach/bin/reach-probe task-port 4242" "$T/calls" && grep -q "^ssh|.*sudo -n /Users/Shared/reach/bin/reach-probe child-task" "$T/calls" && grep -q "^ssh|.*/bin/ps aux" "$T/calls" && pass "the SSH login runs ps, a task-port of an outside process and a child's" || fail "ssh calls: $(grep '^ssh' "$T/calls" | tr '\n' ' ')"
grep -q "^tart|sh|-c|sudo rm -r -f /Users/Shared/reach" "$T/calls" && pass "the run's own folder is removed at the end" || fail "no removal of the folder"
[ -f "$T/out-ok/results.txt" ] && grep -q '^pass: case 0$' "$T/out-ok/results.txt" && pass "the guest's results are kept in OUT/results.txt" || fail "no results.txt"

results $((floor - 2)) ""
drive low -- stand-in-vm "$T/out-low"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed: $((floor - 1)) passed, 0 failed, at least $floor wanted" && pass "one case under the floor fails the run" || fail "low run: exit $d_rc, $d_last"
results "$floor" "a case failed"
drive failing -- stand-in-vm "$T/out-failing"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed: $((floor + 1)) passed, 1 failed" && pass "a failing case fails the run though the floor is met" || fail "failing run: exit $d_rc, $d_last"
results $((floor - 1)) ""
drive left FAKE_LEFT=1 -- stand-in-vm "$T/out-left"
[ "$d_rc" = 1 ] && grep -q "NOT: the uninstall left something" "$T/driver-left.txt" && pass "an uninstall that leaves something fails the run" || fail "left run: exit $d_rc, $(tail -n 3 "$T/driver-left.txt")"
results $((floor - 1)) ""
drive stepfail FAKE_FAIL_STEP=stop -- stand-in-vm "$T/out-stepfail"
[ "$d_rc" = 1 ] && pass "a guest step that fails fails the run, though its cases are all counted" || fail "step failure: exit $d_rc, $d_last"
# The host's line is written before the first step, and is judged with the rest.
results "$floor" ""
drive other FAKE_OTHER=1 -- stand-in-vm "$T/out-other"
[ "$d_rc" = 1 ] && grep -q "^FAIL: the default install does not write both ports refused" "$T/out-other/results.txt" 2> /dev/null && printf '%s' "$d_last" | grep -q "$floor passed, 1 failed" && pass "a default install that does not write both ports refused fails the run, its line written before the first step" || fail "no other_process key: exit $d_rc, $d_last"
drive noargs --
[ "$d_rc" != 0 ] && grep -q "usage: reach-check.sh VM OUT" "$T/driver-noargs.txt" && pass "no arguments: a usage" || fail "no arguments: exit $d_rc, $(cat "$T/driver-noargs.txt")"

echo "test-reach-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
