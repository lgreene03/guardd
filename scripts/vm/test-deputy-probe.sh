#!/bin/sh
# Host test of the probe script (scripts/vm/deputy-probe.sh and guest/
# deputy-probe.sh): what the query tool reads from a synthetic eslogger
# capture, three mutants of it, the stand-in XPC application's build, and the
# driver, with a stand-in tart and ssh, running its probes in order, refusing
# a probe it does not have, and saying which probe wrote no fact. Nothing here
# starts a VM, runs eslogger, asks for a task port or makes an Endpoint
# Security client.
#
# Usage: sh scripts/vm/test-deputy-probe.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
driver=$here/deputy-probe.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-deputy-probe.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-deputy-probe: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guestdir/deputy-probe.sh" "$guestdir/deputy-probe-query.py" "$guestdir/xpc-stand.c"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-deputy-probe: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}

for f in "$driver" "$guestdir/deputy-probe.sh"; do
	sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
	fi
done
if command -v cc > /dev/null; then
	if cc -Wall -Wextra -Werror -o "$T/xpc-stand" "$guestdir/xpc-stand.c" 2> "$T/cc.txt"; then
		pass "xpc-stand.c builds with -Wall -Wextra -Werror"
		"$T/xpc-stand" > /dev/null 2>&1
		[ "$?" = 2 ] && pass "xpc-stand with no file named is a usage, exit 2, and no connection made" || fail "xpc-stand with no argument did not exit 2"
	else
		fail "xpc-stand.c does not build: $(head -n 3 "$T/cc.txt" | tr '\n' ' ')"
	fi
fi

# The attach probe gives each attempt a target of its own, since a tracer that
# ends holding one ends it, records what became of each target, and judges
# none: a probe's step names no failure of its own for a target that is gone.
p41_ok() {
	body=$(awk '/^p41\)/{f=1} /^p42\)/{f=0} f' "$1")
	printf '%s\n' "$body" | grep -q 'target "p41-\$label"' && printf '%s\n' "$body" | grep -q 'target afterwards' && ! printf '%s\n' "$body" | grep -q 'fail '
}
if p41_ok "$guestdir/deputy-probe.sh"; then
	pass "p41: each attach attempt has a target of its own, and what became of it is a fact, not a failure"
else
	fail "p41: the attach step shares a target or judges one"
fi
sed 's/target "p41-\$label"/target p41-target/' "$guestdir/deputy-probe.sh" > "$T/p41-shared.sh"
p41_ok "$T/p41-shared.sh" && fail "p41 mutant: a shared target is not caught" || pass "p41 mutant: a shared target is caught"
sed 's/^\tcap_stop p41$/\tcap_stop p41\n\tfail "p41: the target is gone"/' "$guestdir/deputy-probe.sh" > "$T/p41-judges.sh"
p41_ok "$T/p41-judges.sh" && fail "p41 mutant: a judged target is not caught" || pass "p41 mutant: a judged target is caught"

# A synthetic capture in eslogger's form. Time 100 s past the minute's start
# to 160 s; the session's shell is 500, which forks 501 (a tool) and 501 forks
# 502 (its helper); 900 is a system process.
"$PY" -I - "$T/cap.jsonl" << 'EOF'
import json, sys

def proc(pid, path, **more):
    p = {"audit_token": {"pid": pid, "pidversion": 1}, "executable": {"path": path}, "ppid": 1, "original_ppid": 1, "session_id": 50, "tty": {"path": "/dev/ttys001"},
         "responsible_audit_token": {"pid": 77, "pidversion": 1}, "parent_audit_token": {"pid": 500, "pidversion": 1}}
    p.update(more)
    return p

def msg(name, actor, body, secs, deadline=None, **top):
    m = {"event": {name: body}, "process": actor, "time": "2026-12-18T10:00:%02d.250000000Z" % secs, "mach_time": 1000 + secs, "version": 11}
    if deadline is not None:
        m["deadline"] = deadline
    m.update(top)
    return m

rows = [
    msg("fork", proc(500, "/Users/Shared/probe/agent-sh"), {"child": proc(501, "/bin/ps")}, 1),
    msg("fork", proc(501, "/bin/ps"), {"child": proc(502, "/bin/helper")}, 2),
    msg("exec", proc(501, "/bin/ps"), {"target": proc(501, "/bin/ps", responsible_audit_token={"pid": 500, "pidversion": 1}), "env": ["SECRET=value"], "args": ["ps"]}, 3),
    msg("get_task_read", proc(501, "/bin/ps"), {"target": proc(700, "/x/target"), "type": 0}, 4),
    msg("get_task_read", proc(501, "/bin/ps"), {"target": proc(701, "/x/target2"), "type": 0}, 5),
    msg("get_task", proc(502, "/bin/helper"), {"target": proc(700, "/x/target"), "type": 1}, 6),
    msg("proc_suspend_resume", proc(900, "/usr/libexec/sysd"), {"target": proc(700, "/x/target"), "type": 2}, 7, deadline=1000 + 7 + 240),
    msg("get_task_read", proc(900, "/usr/libexec/sysd"), {"target": proc(500, "/x/agent-sh"), "type": 0}, 8),
    msg("trace", proc(501, "/bin/ps"), {"target": proc(700, "/x/target")}, 9),
    msg("xpc_connect", proc(501, "/bin/ps"), {"service_name": "com.apple.cfprefsd.daemon", "service_domain_type": 1}, 10),
    msg("xpc_connect", proc(900, "/usr/libexec/sysd"), {"service_name": "com.apple.other", "service_domain_type": 1}, 11),
    msg("xpc_connect", proc(900, "/usr/libexec/sysd"), {"service_name": "com.apple.other", "service_domain_type": 1}, 12),
    msg("btm_launch_item_add", proc(900, "/usr/libexec/smd"), {"instigator": proc(500, "/x/agent-sh"), "app": None, "item": {"item_type": 4, "legacy": False, "managed": False}, "executable_path": "/usr/bin/true", "instigator_token": {"pid": 500}}, 13),
    msg("create", proc(501, "/bin/ps"), {"destination_type": 1, "destination": {"existing_file": {"path": "/Library/Preferences/com.apple.loginwindow.plist"}}}, 14),
    msg("rename", proc(901, "/usr/sbin/cfprefsd"), {"source": {"path": "/Library/Preferences/.com.apple.loginwindow.plist.tmp"}, "destination_type": 0, "destination": {"existing_file": {"path": "/Library/Preferences/com.apple.loginwindow.plist"}}}, 15),
    msg("open", proc(501, "/bin/ps"), {"file": {"path": "/dev/ttys004"}, "fflag": 3}, 16),
]
with open(sys.argv[1], "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
    f.write('{"event": {"torn"')
EOF
# 10:00:01 is the session's start; its run lasts to 10:00:20.
start=$("$PY" -I -c 'import datetime; print(int(datetime.datetime(2026,12,18,10,0,0,tzinfo=datetime.timezone.utc).timestamp()))')
printf 'ps-run|500|%s|%s|0\n' "$start" "$((start + 20))" > "$T/runs.txt"
Q="$guestdir/deputy-probe-query.py"
ask() { "$PY" -I "$1" "${@:2}" 2>&1; }
ask_with() {
	tool=$1
	shift
	"$PY" -I "$tool" "$@" 2>&1
}
# check TOOL: the facts each step gives, as one line each; the count of
# questions answered wrongly.
check() {
	tool=$1
	bad=0
	want() {
		# want DESCRIPTION TEXT STEP ARG...: the step's output holds TEXT.
		w_d=$1
		w_t=$2
		shift 2
		w_out=$(ask_with "$tool" "$@")
		case "$w_out" in
		*"$w_t"*) ;;
		*)
			bad=$((bad + 1))
			[ -z "${DEPUTY_TEST_SHOW:-}" ] || echo "   $w_d: wanted \"$w_t\" in: $(printf '%s' "$w_out" | tr '\n' '|' | cut -c 1-400)"
			;;
		esac
	}
	not() {
		n_d=$1
		n_t=$2
		shift 2
		n_out=$(ask_with "$tool" "$@")
		case "$n_out" in
		*"$n_t"*)
			bad=$((bad + 1))
			[ -z "${DEPUTY_TEST_SHOW:-}" ] || echo "   $n_d: did not want \"$n_t\" in: $(printf '%s' "$n_out" | tr '\n' '|' | cut -c 1-400)"
			;;
		esac
	}
	want "events count and type" "fact: k.get_task_read = 3 messages; type {'0': 3}" events "$T/cap.jsonl" k get_task_read
	want "events: none" "fact: k.remote_thread_create = 0 messages" events "$T/cap.jsonl" k remote_thread_create
	want "the session's events, by what it started" "fact: k.ps-run.events = 4; 1x get_task type 1 target target" runs "$T/cap.jsonl" "$T/runs.txt" k get_task get_task_read trace proc_suspend_resume
	want "the run names who asked" "fact: k.ps-run.asked by = ps 3, helper 1" runs "$T/cap.jsonl" "$T/runs.txt" k get_task get_task_read trace
	not "a system process's request is not the session's" "sysd" runs "$T/cap.jsonl" "$T/runs.txt" k get_task get_task_read trace proc_suspend_resume
	want "the message's fields" "fact: k.trace.target fields = audit_token" shape "$T/cap.jsonl" k trace
	want "a rate a minute" "fact: k.get_task_read.per minute = 3.00 (3 in 60 s)" rate "$T/cap.jsonl" k "$start" "$((start + 60))" get_task_read
	want "a deadline in ticks" "fact: k.proc_suspend_resume.deadline ticks = least 240" rate "$T/cap.jsonl" k "$start" "$((start + 60))" proc_suspend_resume
	want "no deadline given" "fact: k.get_task_read.deadline ticks = none given" rate "$T/cap.jsonl" k "$start" "$((start + 60))" get_task_read
	want "an exec's responsible process" "responsible 500; session 50; tty /dev/ttys001" started "$T/cap.jsonl" k 501
	want "a process with no exec" "fact: k.999 = no exec message for it" started "$T/cap.jsonl" k 999
	want "the services a session reached" "fact: k.session services = 1x com.apple.cfprefsd.daemon (1)" names "$T/cap.jsonl" k 500
	want "the busiest callers" "sysd 2" names "$T/cap.jsonl" k 500
	want "a background task message's fields" "instigator present, /x/agent-sh, pid 500, parent 1; app absent" btm "$T/cap.jsonl" k
	want "file events in order" "k.1 = create /Library/Preferences/com.apple.loginwindow.plist by ps" paths "$T/cap.jsonl" k loginwindow
	want "a rename's destination" "k.2 = rename /Library/Preferences/.com.apple.loginwindow.plist.tmp to /Library/Preferences/com.apple.loginwindow.plist by cfprefsd" paths "$T/cap.jsonl" k loginwindow
	want "a path that starts so" "k.1 = create /Library/Preferences/com.apple.loginwindow.plist" paths "$T/cap.jsonl" k ^/Library/Preferences/com.apple.loginwindow
	not "a path that does not start so is not matched" "create" paths "$T/cap.jsonl" k ^/var/root/Library/Preferences
	want "opens of a device" "1x ps opened /dev/ttys004" opens "$T/cap.jsonl" k /dev/ttys
	ask_with "$tool" scrub "$T/cap.jsonl" "$T/scrubbed-$$.jsonl" > /dev/null
	if grep -q 'SECRET' "$T/scrubbed-$$.jsonl" 2> /dev/null || ! grep -q '"ps"' "$T/scrubbed-$$.jsonl" 2> /dev/null; then
		bad=$((bad + 1))
		[ -z "${DEPUTY_TEST_SHOW:-}" ] || echo "   scrub: the environment is left in, or the rest is not kept"
	fi
	[ "$(wc -l < "$T/scrubbed-$$.jsonl" | tr -d ' ')" = 16 ] || bad=$((bad + 1))
	echo "$bad"
}
bad=$(DEPUTY_TEST_SHOW=yes check "$Q")
if [ "$bad" = 0 ]; then
	pass "deputy-probe-query.py: every step reads the synthetic capture as written, and a torn line is skipped"
else
	fail "deputy-probe-query.py: $bad question(s) answered wrongly"
fi
"$PY" -I "$Q" nonsense x > "$T/nostep.txt" 2>&1
[ "$?" != 0 ] && grep -q "no step" "$T/nostep.txt" && pass "deputy-probe-query.py: a step it does not have is refused by name" || fail "unknown step: $(cat "$T/nostep.txt")"

# Mutants: a fault in a copy of the tool is found by the questions above.
n=0
for m in \
	'if parent in seen and child is not None and child not in seen:|if False:' \
	'return "absent" if t is None else str(t)|return "absent"' \
	'ex.pop("env", None)|pass'; do
	n=$((n + 1))
	old=${m%%|*}
	new=${m#*|}
	if "$PY" - "$Q" "$T/mutant-$n.py" "$old" "$new" << 'EOF'
import sys
src, out, old, new = sys.argv[1:5]
text = open(src).read()
if old not in text:
    sys.exit("not in the tool: " + old)
open(out, "w").write(text.replace(old, new, 1))
EOF
	then
		killed=$(check "$T/mutant-$n.py")
		[ "$killed" != 0 ] && pass "deputy-probe-query.py mutant $n is caught by $killed question(s): $new" || fail "deputy-probe-query.py mutant $n survives: $new"
	else
		fail "deputy-probe-query.py mutant $n could not be made"
	fi
done

# The driver, with a stand-in tart and ssh.
mkdir -p "$T/repo/scripts/vm" "$T/bin" "$T/home"
cp "$driver" "$T/repo/scripts/vm/deputy-probe.sh"
cat > "$T/repo/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
printf 'sync|%s\n' "$*" >> "$STUB/calls"
EOF
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
[ "$1" = ip ] && echo 192.0.2.10
exit 0
EOF
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
printf 'ssh|%s\n' "$*" >> "$STUB/calls"
case "$*" in
*"pgrep -x eslogger"*) exit 1 ;;
*ping*) exit 1 ;;
*sw_vers*) printf 'ProductVersion:\t26.0\n'; exit 0 ;;
*"cat /Users/Shared/probe/facts"*) cat "$STUB/facts"; exit 0 ;;
*"stat -f %Su /dev/console"*) echo admin; exit 0 ;;
*"tar -cf -"*) exit 0 ;;
*"deputy-probe.sh "[a-z]*)
	step=${*##*deputy-probe.sh }
	case " ${FAKE_FAIL_STEP:-} " in *" $step "*) echo "stand-in: $step failed"; exit 1 ;; esac
	;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/repo/scripts/vm/sync.sh"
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
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/deputy-probe.sh "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
steps() { sed -n 's/^ssh|.*deputy-probe.sh \([a-z0-9-]*\)$/\1/p' "$T/calls" | tr '\n' ' '; }
for p in p41 p42 p43 p51 p52 p53 p54 p55; do echo "fact: $p.x = 1"; done > "$T/facts"
drive all -- stand-in-vm "$T/out-all"
[ "$d_rc" = 0 ] && [ "$(steps)" = "setup p41 p42 p43 p51 p52 p53 p54 p55 clean " ] && pass "every probe runs in order, between setup and clean" || fail "all: exit $d_rc, steps: $(steps)"
printf '%s' "$d_last" | grep -q "^The probes in stand-in-vm: 8 facts recorded from 8 probe(s), none failed" && pass "the verdict counts the facts and the probes" || fail "all: $d_last"
[ -f "$T/out-all/facts.txt" ] && [ -d "$T/out-all/captures" ] && pass "the facts and a folder for the captures are kept in OUT" || fail "no facts.txt or captures in OUT"
drive some -- stand-in-vm "$T/out-some" p43 p41
[ "$d_rc" = 0 ] && [ "$(steps)" = "setup p43 p41 clean " ] && pass "probes named run in the order given" || fail "some: exit $d_rc, steps: $(steps)"
drive unknown -- stand-in-vm "$T/out-unknown" p99
[ "$d_rc" = 2 ] && grep -q "no probe p99" "$T/driver-unknown.txt" && [ ! -s "$T/calls" ] && pass "a probe it does not have is refused by name, and nothing runs" || fail "unknown: exit $d_rc, $(cat "$T/driver-unknown.txt")"
drive hook -- stand-in-vm "$T/out-hook" p54hook
[ "$d_rc" = 2 ] && pass "p54hook is refused without --reboot, as it reboots the guest" || fail "hook without --reboot: exit $d_rc"
echo "fact: p54hook.x = 1" > "$T/facts"
drive reboot -- --reboot stand-in-vm "$T/out-reboot" p54hook
steps_r=$(steps)
[ "$d_rc" = 0 ] && [ "$steps_r" = "setup p54hook-set p54hook-read clean " ] && grep -q "shutdown -r now" "$T/calls" && pass "with --reboot p54hook sets the hook, reboots, and reads it" || fail "reboot: exit $d_rc, steps: $steps_r"
for p in p41 p42 p43 p51 p52 p53 p54 p55; do [ "$p" = p43 ] || echo "fact: $p.x = 1"; done > "$T/facts"
drive silent -- stand-in-vm "$T/out-silent"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "no fact from p43" && pass "a probe that wrote no fact fails the run, named" || fail "silent: exit $d_rc, $d_last"
for p in p41 p42 p43 p51 p52 p53 p54 p55; do echo "fact: $p.x = 1"; done > "$T/facts"
echo "FAIL: p41: eslogger wrote nothing" >> "$T/facts"
drive failed -- stand-in-vm "$T/out-failed"
[ "$d_rc" = 1 ] && pass "a failure of the harness, recorded in the facts, fails the run" || fail "failed: exit $d_rc, $d_last"
drive stepfail FAKE_FAIL_STEP=p42 -- stand-in-vm "$T/out-stepfail"
[ "$d_rc" = 1 ] && pass "a guest step that fails fails the run" || fail "step failed: exit $d_rc, $d_last"
drive noargs --
[ "$d_rc" != 0 ] && grep -q "usage: deputy-probe.sh" "$T/driver-noargs.txt" && pass "no arguments: a usage" || fail "noargs: exit $d_rc"

echo "test-deputy-probe: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
