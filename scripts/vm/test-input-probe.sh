#!/bin/sh
# Host test of the input probe (scripts/vm/input-probe.sh, guest/input-probe.sh,
# guest/batch-lib.sh, guest/probe-fields.py and the stand-in guest/input-stand.m):
# the syntax of each script, the stand-in's build and its refusal of a bad
# usage (it asks nothing of the system then), what probe-fields.py reads from
# a synthetic eslogger capture and that each of five mutants of it is caught,
# the guest library's helpers over a synthetic decision log with four mutants,
# and the driver, with a stand-in tart and ssh, running its probes in order,
# refusing a probe it does not have, stopping where the guest can reach the
# host or an eslogger runs, and saying which probe wrote no fact. Nothing here
# starts a VM, runs eslogger, or runs a request for the screen, the keyboard,
# the clipboard, the microphone or the camera.
#
# Usage: sh scripts/vm/test-input-probe.sh
set -u
name=test-input-probe
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/input-probe.sh
guestdir=$here/guest

for f in "$driver" "$guestdir/input-probe.sh" "$guestdir/batch-lib.sh" "$guestdir/probe-fields.py" "$guestdir/input-stand.m" "$guestdir/deputy-probe-query.py"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done

syntax "$driver" "$guestdir/input-probe.sh" "$guestdir/batch-lib.sh"

# The stand-in builds where the compiler and the frameworks are (macOS), and
# a wrong usage is exit 2 before any request is made. It is never run with a
# mode that asks for anything here.
if [ "$(uname -s)" = Darwin ] && command -v cc > /dev/null; then
	if cc -Wall -Wextra -fobjc-arc -o "$T/input-stand" "$guestdir/input-stand.m" -framework Foundation -framework AppKit -framework AVFoundation -framework CoreGraphics -framework ApplicationServices -framework IOKit 2> "$T/cc.txt"; then
		pass "input-stand.m builds with -Wall -Wextra"
		ok=yes
		for args in "" "nonsense" "screen extra"; do
			# shellcheck disable=SC2086 # each is a few words.
			"$T/input-stand" $args > /dev/null 2>&1
			[ "$?" = 2 ] || {
				ok=no
				echo "   usage: \"$args\" did not exit 2"
			}
		done
		[ "$ok" = yes ] && pass "input-stand: no mode, an unknown mode and extra arguments are exit 2, nothing asked" || fail "input-stand: a usage was not refused"
	else
		fail "input-stand.m does not build: $(head -n 3 "$T/cc.txt" | tr '\n' ' ')"
	fi
else
	echo "note: not macOS, or no cc, so the stand-in is not built"
fi
# Whatever the host, the stand-in is bounded and asks only the modes it names.
grep -q 'alarm(' "$guestdir/input-stand.m" && pass "input-stand gives up on its own (alarm)" || fail "input-stand has no alarm"
modes=$(grep -c 'isEqualToString:@"' "$guestdir/input-stand.m")
[ "$modes" -eq 8 ] && pass "input-stand has the eight modes its header names" || fail "input-stand has $modes modes, not 8"

# A synthetic capture in eslogger's form.
"$PY" -I - "$T/cap.jsonl" << 'EOF'
import json, sys

def proc(path):
    return {"audit_token": {"pid": 700, "pidversion": 1}, "executable": {"path": path}}

def msg(name, actor, body):
    return {"event": {name: body}, "process": proc(actor), "time": "2026-12-18T10:00:01.000000000Z", "mach_time": 1000, "version": 11}

rows = [
    msg("iokit_open", "/Users/Shared/inputprobe/bin/input-stand", {"user_client_class": "IOHIDLibUserClient", "user_client_type": 1, "parent_path": "x"}),
    msg("iokit_open", "/Users/Shared/inputprobe/bin/input-stand", {"user_client_class": "IOHIDLibUserClient", "user_client_type": 1}),
    msg("iokit_open", "/usr/sbin/screencapture", {"user_client_class": "IOSurfaceRootUserClient", "user_client_type": 0}),
    msg("tcc_modify", "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd", {"service": "kTCCServiceSystemPolicyAllFiles", "identity": "/Users/Shared/inputprobe/tcc-sh", "update_type": 1, "right": 2, "reason": 4}),
    msg("open", "/bin/dd", {"file": {"path": "/dev/rdisk4"}, "fflag": 3}),
    msg("open", "/usr/bin/diskutil", {"file": {"path": "/dev/disk4"}, "fflag": 1}),
    msg("open", "/bin/cat", {"file": {"path": "/etc/hosts"}, "fflag": 1}),
    msg("create", "/usr/libexec/ApplicationFirewall/socketfilterfw", {"destination_type": 0, "destination": {"existing_file": {"path": "/dev/disk4s1"}}}),
]
with open(sys.argv[1], "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
    f.write('{"event": {"torn"')
EOF
PF="$guestdir/probe-fields.py"
ask() { "$PY" -I "$1" "${@:2}" 2>&1; }
# check TOOL: the answers each step gives over the synthetic capture; the
# count of wrong ones.
check() {
	tool=$1
	bad=0
	want() {
		w_d=$1
		w_t=$2
		shift 2
		w_out=$(ask "$tool" "$@")
		case "$w_out" in
		*"$w_t"*) ;;
		*)
			bad=$((bad + 1))
			[ -z "${PROBE_TEST_SHOW:-}" ] || echo "   $w_d: wanted \"$w_t\" in: $(printf '%s' "$w_out" | tr '\n' '|' | cut -c 1-400)"
			;;
		esac
	}
	want "flat names the message count" "fact: k.iokit_open.messages = 3" flat "$T/cap.jsonl" k iokit_open 1
	want "flat gives each leaf of the body as a path" "user_client_class=IOHIDLibUserClient; user_client_type=1; parent_path=x" flat "$T/cap.jsonl" k iokit_open 1
	want "flat says by whom" "by input-stand:" flat "$T/cap.jsonl" k iokit_open 1
	want "flat gives the first message" "fact: k.iokit_open.1 =" flat "$T/cap.jsonl" k iokit_open 1
	if ask "$tool" flat "$T/cap.jsonl" k iokit_open 1 | grep -q 'fact: k.iokit_open.2 ='; then
		bad=$((bad + 1))
		[ -z "${PROBE_TEST_SHOW:-}" ] || echo "   flat gave more than the N asked for"
	fi
	want "fields counts each distinct value" "IOHIDLibUserClient x 2" fields "$T/cap.jsonl" k iokit_open user_client_class
	want "fields counts the other" "IOSurfaceRootUserClient x 1" fields "$T/cap.jsonl" k iokit_open user_client_class
	want "fields says absent for a missing field" "absent" fields "$T/cap.jsonl" k iokit_open parent_path
	want "fields reads tcc_modify" "kTCCServiceSystemPolicyAllFiles x 1" fields "$T/cap.jsonl" k tcc_modify service
	want "fields says none for an event the capture lacks" "no messages" fields "$T/cap.jsonl" k mount disposition
	want "by groups by program" "2 x input-stand: IOHIDLibUserClient" by "$T/cap.jsonl" k iokit_open user_client_class
	want "writes tells an open for writing" "1 x dd opened /dev/rdisk4 for writing" writes "$T/cap.jsonl" k /dev/
	want "writes tells an open not for writing" "1 x diskutil opened /dev/disk4 not for writing" writes "$T/cap.jsonl" k /dev/
	want "writes names another event on such a path" "1 x create by socketfilterfw on /dev/disk4s1" writes "$T/cap.jsonl" k /dev/
	want "writes leaves out a path that is not under the prefix" "none" writes "$T/cap.jsonl" k /nowhere/
	want "a torn last line is passed over" "fact: k.tcc_modify.messages = 1" flat "$T/cap.jsonl" k tcc_modify
	echo "$bad"
}
bad=$(check "$PF")
[ "$bad" = 0 ] && pass "probe-fields.py: all sixteen questions answered right over the synthetic capture" || fail "probe-fields.py: $bad question(s) answered wrongly (PROBE_TEST_SHOW=1 shows them)"
# caught NAME TOOL: TOOL's mutant NAME, made from the text on stdin, must make
# some question fail.
caught() {
	c_name=$1
	c_tool=$2
	if mutate "$c_tool" "$T/mutant.py"; then
		m_bad=$(check "$T/mutant.py")
		[ "$m_bad" != 0 ] && pass "probe-fields.py mutant $c_name: caught ($m_bad question(s) failed)" || fail "probe-fields.py mutant $c_name: not caught"
	else
		fail "probe-fields.py mutant $c_name: its text is not in the tool exactly once"
	fi
}
caught "FWRITE read as the read bit" "$PF" << 'EOF'
FWRITE = 0x2
===
FWRITE = 0x1
EOF
caught "by loses the program" "$PF" << 'EOF'
        seen[(program(m), "absent" if v is None else str(v))] += 1
===
        seen[("any", "absent" if v is None else str(v))] += 1
EOF
caught "a missing field is not said" "$PF" << 'EOF'
            seen["absent" if v is None else str(v)] += 1
===
            seen[str(v)] += 1
EOF
caught "flat takes every message" "$PF" << 'EOF'
    for i, m in enumerate(group[:n], 1):
===
    for i, m in enumerate(group, 1):
EOF
caught "writes takes any path" "$PF" << 'EOF'
        if not p.startswith(prefix):
===
        if False:
EOF

# The guest library, over a synthetic decision log in the written form: what
# `recorded` finds, `paired` judges, and four mutants of it.
cat > "$T/decisions.jsonl" << 'EOF'
{"seq":1,"rule":"R-001","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"target":{"path":"/old"}}
{"seq":2,"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code"},"target":{"path":"/a/screencapture"}}
{"seq":3,"rule":"R-035","would":"deny","sent":"deny","agent":{"kind":"codex"},"target":{"path":"/b/screencapture"}}
{"seq":4,"rule":"R-035","would":"log","sent":"allow","agent":null,"target":{"path":"/c/screencapture"}}
EOF
sudo() { "$@"; }
libtest() {
	# libtest LIB: the answers the library's helpers give, as a count of wrong ones.
	(
		base="$T/base"
		guest="$guestdir"
		GUARD_DECISIONS="$T/decisions.jsonl"
		mkdir -p "$base/work"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		bad=0
		[ "$(log_mark)" = 4 ] || bad=$((bad + 1))
		[ "$(log_since 3 | wc -l | tr -d ' ')" = 1 ] || bad=$((bad + 1))
		[ "$(log_since 0 | wc -l | tr -d ' ')" = 4 ] || bad=$((bad + 1))
		recorded 0 R-035 log allow screencapture || bad=$((bad + 1))
		recorded 0 R-035 deny deny screencapture || bad=$((bad + 1))
		recorded 0 R-035 deny allow screencapture && bad=$((bad + 1))
		recorded 0 R-036 log allow screencapture && bad=$((bad + 1))
		recorded 3 R-035 log allow screencapture && bad=$((bad + 1))
		recorded 0 R-035 log allow /nowhere && bad=$((bad + 1))
		[ "$(recorded_count 0 R-035 log allow screencapture)" = 1 ] || bad=$((bad + 1))
		from_developer 0 R-035 || bad=$((bad + 1))
		from_developer 0 R-001 && bad=$((bad + 1))
		[ "$(exit_of "$(printf 'out\nexit 3\n')")" = 3 ] || bad=$((bad + 1))
		fact k v > /dev/null
		[ "$(cat "$facts")" = "fact: k = v" ] || bad=$((bad + 1))
		pass "x" > /dev/null
		fail "y" > /dev/null
		note "z" > /dev/null
		[ "$(cat "$res")" = "pass: x
FAIL: y
note: z" ] || bad=$((bad + 1))
		[ "$status" = 1 ] || bad=$((bad + 1))
		echo "$bad"
	)
}
bad=$(libtest "$guestdir/batch-lib.sh")
[ "$bad" = 0 ] && pass "batch-lib.sh: marks, records, facts and results read and written as they should be" || fail "batch-lib.sh: $bad helper answer(s) wrong"
libcaught() {
	lc_name=$1
	if mutate "$guestdir/batch-lib.sh" "$T/mutant-lib.sh"; then
		lm_bad=$(libtest "$T/mutant-lib.sh")
		[ "$lm_bad" != 0 ] && pass "batch-lib.sh mutant $lc_name: caught ($lm_bad answer(s) wrong)" || fail "batch-lib.sh mutant $lc_name: not caught"
	else
		fail "batch-lib.sh mutant $lc_name: its text is not in the library exactly once"
	fi
}
libcaught "recorded ignores what was sent" << 'EOF'
 | grep -F "\"sent\":\"$4\"" | grep -F '"agent":{' | grep -F -q -- "$5"
===
 | grep -F '"agent":{' | grep -F -q -- "$5"
EOF
libcaught "recorded ignores the session" << 'EOF'
 | grep -F "\"sent\":\"$4\"" | grep -F '"agent":{' | grep -F -q -- "$5"
===
 | grep -F "\"sent\":\"$4\"" | grep -F -q -- "$5"
EOF
libcaught "a failure leaves the status alone" << 'EOF'
	say "FAIL: $*"
	status=1
===
	say "FAIL: $*"
EOF
libcaught "log_since keeps the line it was marked at" << 'EOF'
		sudo tail -n "+$(($1 + 1))" "$decisions"
===
		sudo tail -n "+$1" "$decisions"
EOF

# The driver, with a stand-in tart and ssh: the steps in order, an unknown
# probe refused, a guest that reaches the host or an eslogger already running
# stops it before the guest is touched, a failing step fails the run, and a
# probe that wrote no fact is named.
mkfake
printf 'fact: capture.screen-tool.stand-in said = x\nfact: idle.iokit_open.per minute = 0\nfact: tcc.grant.by-database = written\n' > "$T/facts"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && pass "the driver ran every probe and passed on three facts, one from each" || fail "the driver's run ended $rc: $(tail -n 3 "$T/out")"
order=$(grep -o 'input-probe.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "input-probe.sh setup input-probe.sh capture input-probe.sh idle input-probe.sh tcc input-probe.sh clean " ] && pass "the steps ran in order: setup, capture, idle, tcc, clean" || fail "the steps ran as: $order"
called "sync tahoe-base" && pass "the tree was synced to the guest first" || fail "no sync"
grep -q 'The input probes in tahoe-base: 3 facts recorded from 3 probe(s)' "$T/out" && pass "the summary counts the facts and the probes" || fail "the summary: $(tail -n 2 "$T/out")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out2" tcc
[ "$rc" != 0 ] && grep -q 'no fact from capture' "$T/out" 2> /dev/null && fail "a named probe was judged by another's" || pass "a run of one probe asks of that probe alone"
: > "$T/calls"
drive "" "$driver" tahoe-base "$T/out3" nonsense
[ "$rc" = 2 ] && ! called "ssh" && pass "an unknown probe is refused before the guest is touched" || fail "an unknown probe: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_PING=0" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && grep -q 'STOP: the guest can reach the host' "$T/out" && ! called "input-probe.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a guest that reaches the host: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_ESLOGGER=0" "$driver" tahoe-base "$T/out5"
[ "$rc" = 1 ] && grep -q 'eslogger is running' "$T/out" && ! called "input-probe.sh setup" && pass "an eslogger already running stops the run" || fail "eslogger running: exit $rc"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=idle" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && called "input-probe.sh tcc" && pass "a failing step fails the run, and the steps after it still run" || fail "a failing step: exit $rc"
: > "$T/calls"
printf 'fact: capture.a = 1\nfact: idle.b = 2\n' > "$T/facts-short"
drive "FAKE_FACTS=$T/facts-short" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && grep -q 'no fact from tcc' "$T/out" && pass "a probe that wrote no fact is named, and the run fails" || fail "a silent probe: exit $rc: $(tail -n 2 "$T/out")"
: > "$T/calls"
printf 'fact: capture.a = 1\nfact: idle.b = 2\nfact: tcc.c = 3\nFAIL: setup: x\n' > "$T/facts-fail"
drive "FAKE_FACTS=$T/facts-fail" "$driver" tahoe-base "$T/out8"
[ "$rc" = 1 ] && grep -q '1 failure(s)' "$T/out" && pass "a FAIL line in the facts fails the run" || fail "a FAIL line: exit $rc"
# A clean step that fails fails the run, is said whole, and leaves the folder a
# second clean needs; and a run whose clean step passes removes it.
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=clean" "$driver" tahoe-base "$T/out9"
[ "$rc" = 1 ] && grep -q '^CLEAN FAILED: ' "$T/out" && grep -q 'the clean-up failed, so the guest is not as it was found' "$T/out" && ! grep -q 'none failed' "$T/out" && ! called "rm -r -f" && pass "a clean step that fails fails the run, says so, and keeps the folder in the guest" || fail "a failing clean step: exit $rc, calls: $(grep -c 'rm -r -f' "$T/calls") removal(s): $(tail -n 3 "$T/out")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out10"
[ "$rc" = 0 ] && called "rm -r -f" && ! grep -q 'CLEAN FAILED' "$T/out" && pass "a clean step that passes leaves the run as it was, and removes the folder in the guest" || fail "a passing clean step: exit $rc"

# Mutants of the driver. The four stand-in scenarios, each as the driver
# should meet it: the guest reaches the host, an eslogger is running, a probe
# wrote no fact, a step fails. scenarios DRIVER gives what it did in each.
scenarios() {
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_PING=0" "$1" tahoe-base "$T/outs"
	sc1="$rc $(called 'input-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_ESLOGGER=0" "$1" tahoe-base "$T/outs"
	sc2="$rc $(called 'input-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short" "$1" tahoe-base "$T/outs"
	sc3=$rc
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=idle" "$1" tahoe-base "$T/outs"
	sc4=$rc
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=clean" "$1" tahoe-base "$T/outs"
	sc5="$rc $(called 'rm -r -f' && echo removed || echo kept)"
	echo "$sc1 | $sc2 | $sc3 | $sc4 | $sc5"
}
right=$(scenarios "$driver")
[ "$right" = "1 stopped | 1 stopped | 1 | 1 | 1 kept" ] && pass "the driver meets the five scenarios as it should: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		dc_got=$(scenarios "$T/mutant-driver.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "no containment check" << 'EOF'
if g 'ping -c 2
===
if false && g 'ping -c 2
EOF
drivercaught "an eslogger running is let be" << 'EOF'
if g 'pgrep -x eslogger'; then
===
if false; then
EOF
drivercaught "a silent probe is let be" << 'EOF'
[ -z "$silent" ]
===
true
EOF
drivercaught "a failing clean step is no failure" << 'EOF'
g "sh $guest/input-probe.sh clean" > "$out/clean.txt" 2>&1 || clean_ok=no
===
g "sh $guest/input-probe.sh clean" > "$out/clean.txt" 2>&1 || true
EOF
drivercaught "the guest's folder is removed though its clean step failed" << 'EOF'
if [ "$clean_ok" = yes ]; then
	g "sudo rm -r -f $base" || true
===
if true; then
	g "sudo rm -r -f $base" || true
EOF
drivercaught "a failing step does not fail the run" << 'EOF'
	g "sh $guest/input-probe.sh $p" || status=1
===
	g "sh $guest/input-probe.sh $p" || true
EOF

# The driver's traps, run: killed by TERM, INT or HUP in the middle of its run,
# in dash where the host has it, it calls its guest's clean step, goes no further.
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed by TERM, INT or HUP mid-run, calls its guest's clean step and goes no further" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"
trapcaught "$driver" "the trap on exit is gone" << 'EOF'
trap cleanup EXIT
===
true
EOF
trapcaught "$driver" "the trap on a signal is gone" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapcaught "$driver" "the guest's clean step is not called on exit" << 'EOF'
		g "sh $guest/input-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1
===
	true
EOF

# What the guest's clean step does to the privacy database: removes the rows
# of the probe's own two programs, by path, from the system's and the
# account's, and resets no service, which would take every app's grant. Run
# over stand-in commands that log what they are asked.
input_guest=$guestdir/input-probe.sh
awk '/^clean\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$input_guest" > "$T/input-clean-arm.sh"
tcclog() {
	# tcclog ARM [FAIL [NOUSER]]: what the arm asked, over stand-ins; FAIL is
	# system or user, the delete that is to fail; NOUSER, any word, an account
	# with no database. Its words are left in $T/tcc.out, its status in $T/tcc.status.
	: > "$T/tcc.log"
	rm -f "$T/tcc.out" "$T/tcc.status" "$T/user-TCC.db"
	[ -n "${3:-}" ] || : > "$T/user-TCC.db"
	(
		base="$T/tcctest"
		stand="$base/bin/input-stand"
		tcc_sh="$base/tcc-sh"
		tcc="/system/TCC.db"
		tcc_user="$T/user-TCC.db"
		facts="$base/facts"
		status=0
		fail_on=${2:-}
		sudo() {
			echo "sudo $*" >> "$T/tcc.log"
			[ "$fail_on" != system ]
		}
		sqlite3() {
			echo "sqlite3 $*" >> "$T/tcc.log"
			[ "$fail_on" != user ]
		}
		tccutil() { echo "tccutil $*" >> "$T/tcc.log"; }
		killall() { :; }
		pkill() { :; }
		# shellcheck disable=SC1090 # the step's own text.
		. "$1"
		echo "$status" > "$T/tcc.status"
	) > "$T/tcc.out" 2>&1
	cat "$T/tcc.log"
}
tccunmet() {
	tu_bad=0
	tu_log=$(tcclog "$1")
	case $tu_log in *tccutil*) tu_bad=$((tu_bad + 1)) ;; esac
	case $tu_log in *"sudo sqlite3 /system/TCC.db delete from access where client = '$T/tcctest/tcc-sh' or client = '$T/tcctest/bin/input-stand';"*) ;; *) tu_bad=$((tu_bad + 1)) ;; esac
	case $tu_log in *"sqlite3 $T/user-TCC.db delete from access where client = '$T/tcctest/bin/input-stand' or client = '$T/tcctest/tcc-sh';"*) ;; *) tu_bad=$((tu_bad + 1)) ;; esac
	[ "$(cat "$T/tcc.status")" = 0 ] && grep -q '^clean: the stand-ins are stopped' "$T/tcc.out" && ! grep -q 'NOT DONE' "$T/tcc.out" || tu_bad=$((tu_bad + 1))
	# A delete that fails is said, whichever it is, with a failing status, and
	# the privacy rows are never said to be removed; an account with no
	# database is none the worse, and none is made for it.
	tcclog "$1" system > /dev/null
	[ "$(cat "$T/tcc.status")" = 1 ] && grep -q "^clean: NOT DONE, .* still in: the system's database; so" "$T/tcc.out" && ! grep -q 'are removed' "$T/tcc.out" || tu_bad=$((tu_bad + 1))
	tcclog "$1" user > /dev/null
	[ "$(cat "$T/tcc.status")" = 1 ] && grep -q "^clean: NOT DONE, .* still in: the account's database; so" "$T/tcc.out" && ! grep -q 'are removed' "$T/tcc.out" || tu_bad=$((tu_bad + 1))
	tu_nouser=$(tcclog "$1" "" nouser)
	[ "$(cat "$T/tcc.status")" = 0 ] && ! grep -q 'NOT DONE' "$T/tcc.out" && [ ! -e "$T/user-TCC.db" ] && case $tu_nouser in *"sqlite3 $T/user-TCC.db"*) false ;; *) true ;; esac || tu_bad=$((tu_bad + 1))
	tcclog "$1" > /dev/null
	[ "$(printf '%s\n' "$tu_log" | grep -c 'delete from')" = 2 ] || tu_bad=$((tu_bad + 1))
	echo "$tu_bad"
}
[ "$(tccunmet "$T/input-clean-arm.sh")" = 0 ] && pass "the probe's clean step removes its own programs' privacy rows from both databases and resets no service" || fail "the probe's clean step: $(tccunmet "$T/input-clean-arm.sh") expectation(s) unmet: $(tcclog "$T/input-clean-arm.sh" | head -n 4 | tr '\n' ';')"
tcccaught() {
	tc_name=$1
	if mutate "$T/input-clean-arm.sh" "$T/mutant-tcc-arm.sh"; then
		[ "$(tccunmet "$T/mutant-tcc-arm.sh")" != 0 ] && pass "privacy clean mutant $tc_name: caught" || fail "privacy clean mutant $tc_name: not caught"
	else
		fail "privacy clean mutant $tc_name: its text is not in the step exactly once"
	fi
}
tcccaught "every app's grant of a service is reset" << 'EOF'
	sudo killall tccd > /dev/null 2>&1
===
	sudo killall tccd > /dev/null 2>&1
	for service in Microphone Camera ScreenCapture; do tccutil reset "$service" > /dev/null 2>&1; done
EOF
tcccaught "the account's database is left" << 'EOF'
	sqlite3 "$tcc_user" "delete from access where client = '$stand' or client = '$tcc_sh';" > /dev/null 2>&1
===
	true
EOF
tcccaught "the delete names no client" << 'EOF'
	sudo sqlite3 "$tcc" "delete from access where client = '$tcc_sh' or client = '$stand';" > /dev/null 2>&1
===
	sudo sqlite3 "$tcc" "delete from access;" > /dev/null 2>&1
EOF
tcccaught "a failed delete of the system's rows is swallowed" << 'EOF'
 || undone="$undone the system's database;"
===

EOF
tcccaught "a failed delete of the account's rows is swallowed" << 'EOF'
 || undone="$undone the account's database;"
===

EOF
tcccaught "the step says done after a failure" << 'EOF'
	if [ -n "$undone" ]; then
===
	if false; then
EOF
tcccaught "a failure leaves the status alone" << 'EOF'
		status=1
		echo "clean: NOT DONE
===
		echo "clean: NOT DONE
EOF
tcccaught "an account with no database is given one" << 'EOF'
	if [ -e "$tcc_user" ]; then
===
	if true; then
EOF

done_with
