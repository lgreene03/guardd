#!/bin/sh
# Host test of scripts/linux/trace-programs-check.sh. Runs on the host,
# with no VM and no root, starts no guardd-linux and makes no account: the
# check refuses to run off Linux or as another user than root, which is
# tested; its stand-in helpers, written inside it, are taken out and run here,
# the timing helper counting, and its decision-log query run over a synthetic
# log, which fails when each of four mutants of it is put in; its cases are
# counted by section; and the words it looks for are in the product's own
# source.
#
# Usage: sh scripts/linux/test-trace-programs-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/trace-programs-check.sh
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

[ -f "$script" ] || {
	fail "trace-programs-check.sh is not beside this test, at $script"
	echo "test-trace-programs-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/tpc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-trace-programs-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n trace-programs-check.sh" || fail "sh -n trace-programs-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n trace-programs-check.sh" || fail "dash -n trace-programs-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e /tmp/guard-trace-programs-check ] && [ ! -e /opt/guard-trace-programs-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in loop.py rec.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done
printf 'x\n' > "$T/file"
"$PY" -I "$T/loop.py" "$T/file" 50 > "$T/loop.out" 2>&1
if grep -q '^chmod-us=' "$T/loop.out"; then pass "the timing helper counts, changing a mode"; else fail "the timing helper: $(cat "$T/loop.out")"; fi

# 4. The decision-log query over a synthetic log, and four mutants of it.
cat > "$T/log.jsonl" << 'EOF'
{"ts":"t0","event":"setmode","rule":"R-008","would":"deny","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"}}
{"ts":"t1","event":"setmode","rule":"R-044","would":"deny","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"}}
{"ts":"t2","event":"setowner","rule":"R-044","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"}}
{"ts":"t3","event":"setmode","rule":"R-044","would":"deny","mode":"observe","agent":{"kind":"codex","session":"2.1"}}
{"ts":"t4","event":"setmode","rule":"R-044","would":"deny","mode":"enforce","agent":null}
EOF
good=1
# rc_of QUERY FROM FILTER...: the query's exit status over the synthetic log.
rc_of() {
	rc_q=$1
	rc_from=$2
	shift 2
	"$PY" -I "$rc_q" "$T/log.jsonl" "$rc_from" "$@" > /dev/null 2>&1
	echo $?
}
queries() {
	q=$1
	m=1
	[ "$(rc_of "$q" 0 rule=R-044 would=deny kind=claude_code)" = 0 ] || m=0
	[ "$(rc_of "$q" 0 rule=R-044 would=log kind=claude_code)" = 0 ] || m=0
	[ "$(rc_of "$q" 0 rule=R-044 would=deny mode=observe kind=codex)" = 0 ] || m=0
	[ "$(rc_of "$q" 0 rule=R-044 would=deny kind=-)" = 0 ] || m=0
	[ "$(rc_of "$q" 5 rule=R-044 would=deny)" = 1 ] || m=0
	[ "$(rc_of "$q" 0 rule=R-044 would=log kind=codex)" = 1 ] || m=0
	[ "$(rc_of "$q" 0 rule=R-099)" = 1 ] || m=0
	echo "$m"
}
if [ "$(queries "$T/rec.py")" = 1 ]; then pass "the query finds a record by rule, verdict, mode and kind, after a line, and none that is not there"; else fail "the query over the synthetic log"; fi
mutate() {
	"$PY" -I -c '
import sys
text = open(sys.argv[1]).read()
if sys.argv[2] not in text:
    sys.exit(3)
open(sys.argv[4], "w").write(text.replace(sys.argv[2], sys.argv[3], 1))
' "$T/rec.py" "$2" "$3" "$T/mut.py" || {
		fail "mutant $1: its text is not in the query"
		return
	}
	if [ "$(queries "$T/mut.py")" = 0 ]; then pass "mutant $1 is caught by the query's cases"; else fail "mutant $1 survives the query's cases"; fi
}
mutate "the start line is ignored" "if i < start or not line.strip():" "if not line.strip():"
mutate "a verdict is not compared" "good = good and (got == \"\" if v == \"-\" else got == v)" "good = good and (got == \"\" if v == \"-\" else True)"
mutate "an empty value is no match" "(got == \"\" if v == \"-\" else got == v)" "(got == v)"
mutate "the kind is not read" "return a.get(\"kind\", \"\")" "return \"claude_code\""

# 5. The cases, counted by section.
count() { sed -n "/^echo \"== $1\"\$/,/^echo \"== /p" "$script" | grep -c "$2" || true; }
refused=$(count refused 'ok "\|bad "\|echo "pass\|echo "FAIL')
told=$(count told 'ok "\|bad "\|echo "pass\|echo "FAIL')
off=$(count 'off, as by default' 'ok "\|bad "\|expect_not')
if [ "$refused" -ge 1 ] && [ "$told" -ge 1 ] && [ "$off" -ge 3 ]; then pass "each section holds its cases ($refused, $told, $off lines that judge)"; else fail "the cases are too few: refused $refused, told $told, off $off"; fi
if grep -q 'would="\$3"' "$script" && grep -q 'judged S "a session as root" deny' "$script" && grep -q 'judged S "a session as root" log' "$script"; then pass "the refused section looks for would-deny and the told section for would-log"; else fail "a verdict the sections look for is missing"; fi
if grep -q 'would=deny mode=observe' "$script"; then pass "the observe section looks for would-deny in observe mode"; else fail "the observe section does not look for it"; fi
if sed -n '/^echo "== off, as by default"$/,/^echo "== the conflicts"$/p' "$script" | grep -q 'record "\$from" rule=R-044'; then pass "the off section looks for no R-044 record"; else fail "the off section does not look for the absence of a record"; fi
if grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$script" && grep -q 'written to fail against the build before' "$script"; then pass "the check says where it has run and that each case was written to fail against the build before"; else fail "the check does not say where it has run"; fi

# 6. The words it looks for are in the product's own source.
src=$root/crates/linux-client/src
for w in \
	"a session's change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size" \
	"is refused by Guard's BPF programs (gsetattr)" \
	"is let through and told by Guard's BPF programs (gsetattr)" \
	"is neither told nor refused, as Guard's BPF programs for it (--trace-programs) are off"; do
	if grep -qF -- "$w" "$src/outside/tell.rs"; then pass "the words \"$w\" are in tell.rs"; else fail "the words \"$w\" are not in tell.rs"; fi
done
for opt in --trace-programs --test-trace-place; do
	if grep -q -- "$opt" "$src/config.rs"; then pass "$opt is an option of the product's own"; else fail "$opt is not in config.rs"; fi
done
if grep -q 'needs --trace-programs told or refused' "$src/config.rs" && grep -q 'needs --trace-programs' "$script"; then pass "the conflict the check looks for is the product's own"; else fail "the conflict's words differ from config.rs's"; fi

echo "test-trace-programs-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
