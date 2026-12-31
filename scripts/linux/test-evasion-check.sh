#!/bin/sh
# Host test of scripts/linux/evasion-check.sh. Runs on the host, with no
# VM and no root, starts no guardd-linux and makes no account: the check
# refuses to run off Linux or as another user than root, which is tested; its
# stand-in helpers, written inside it, are taken out and run here, the
# attribute helper on a made-up file where the host allows an attribute, the
# run helper on a program by name and on a mode that is not one, and its
# decision-log query run over a synthetic log, which fails when each of five
# mutants of it is put in; its cases are counted by section, the told section
# recording would-log, the refused section would-deny, the observe section
# would-deny in observe mode and the off section recording nothing; and the
# words it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-evasion-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/evasion-check.sh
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
	fail "evasion-check.sh is not beside this test, at $script"
	echo "test-evasion-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/evc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-evasion-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n evasion-check.sh" || fail "sh -n evasion-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n evasion-check.sh" || fail "dash -n evasion-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e /tmp/guard-evasion-check ] && [ ! -e /opt/guard-evasion-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in fdrun.py attr.py loop.py rec.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done

# 4. The run helper says what refused it and exits 1, and a mode it does not
# know exits 2; the attribute helper sets one where the host allows it, and
# says what refused it where it does not.
"$PY" -I "$T/fdrun.py" name "$T/none/at/all" > "$T/fr.out" 2>&1
rc=$?
if [ "$rc" = 1 ] && grep -q '^refused: ' "$T/fr.out"; then pass "the run helper says what refused a run by name, and exits 1"; else fail "the run helper on a missing program: exit $rc, $(cat "$T/fr.out")"; fi
printf '#!/bin/sh\nexit 0\n' > "$T/prog"
chmod 0755 "$T/prog"
"$PY" -I "$T/fdrun.py" nonsense "$T/prog" > "$T/fm.out" 2>&1
rc=$?
if [ "$rc" = 2 ] && grep -q 'unknown mode' "$T/fm.out"; then pass "the run helper stops on a mode it does not know"; else fail "the run helper on an unknown mode: exit $rc, $(cat "$T/fm.out")"; fi
printf 'x\n' > "$T/file"
"$PY" -I "$T/attr.py" "$T/file" user.payload 300 > "$T/at.out" 2>&1
rc=$?
if [ "$rc" = 0 ] && grep -q '^done$' "$T/at.out"; then
	pass "the attribute helper sets an attribute"
elif grep -q '^refused: ' "$T/at.out"; then
	pass "the attribute helper says what refused it where the host has no attribute to give, as this host"
else
	fail "the attribute helper: exit $rc, $(cat "$T/at.out")"
fi
"$PY" -I "$T/attr.py" "$T/none/at/all" user.payload 300 > "$T/at2.out" 2>&1
rc=$?
if [ "$rc" = 1 ] && grep -q '^refused: ' "$T/at2.out"; then pass "the attribute helper exits 1 on a missing file"; else fail "the attribute helper on a missing file: exit $rc, $(cat "$T/at2.out")"; fi

# 5. The decision-log query over a synthetic log, and five mutants of it.
cat > "$T/log.jsonl" << 'EOF'
{"ts":"t0","event":"exec","rule":"R-013","would":"deny","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"},"args":[]}
{"ts":"t1","event":"exec","rule":"R-046","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"},"args":["exec_fd"]}
{"ts":"t2","event":"setxattr","rule":"R-046","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"1.1"},"args":["setxattr","300"]}
{"ts":"t3","event":"exec","rule":"R-046","would":"deny","mode":"observe","agent":{"kind":"codex","session":"2.1"},"args":["exec_fd"]}
{"ts":"t4","event":"exec","rule":"R-046","would":"log","mode":"enforce","agent":null,"args":["exec_fd"]}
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
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=log args=exec_fd)" = 0 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=log "args=setxattr 300")" = 0 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=deny mode=observe kind=codex args=exec_fd)" = 0 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=log args=300)" = 0 ] || good=0
[ "$(rc_of "$T/rec.py" 5 rule=R-046 would=log args=exec_fd)" = 1 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=deny kind=claude_code)" = 1 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=log args=exec_fd session=-)" = 0 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-046 would=log args=setxattr session=-)" = 1 ] || good=0
[ "$(rc_of "$T/rec.py" 0 rule=R-099)" = 1 ] || good=0
if [ "$good" = 1 ]; then pass "the query finds a record by rule, verdict, mode, kind and args, after a line, and none that is not there"; else fail "the query over the synthetic log"; fi
mutate() {
	# $1 a name, $2 the text, $3 its replacement: the mutant must change the answer.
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
	m=1
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=log args=exec_fd)" = 0 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=log "args=setxattr 300")" = 0 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=deny mode=observe kind=codex args=exec_fd)" = 0 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=log args=300)" = 0 ] || m=0
	[ "$(rc_of "$T/mut.py" 5 rule=R-046 would=log args=exec_fd)" = 1 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=deny kind=claude_code)" = 1 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=log args=exec_fd session=-)" = 0 ] || m=0
	[ "$(rc_of "$T/mut.py" 0 rule=R-046 would=log args=setxattr session=-)" = 1 ] || m=0
	if [ "$m" = 0 ]; then pass "mutant $1 is caught by the query's cases"; else fail "mutant $1 survives the query's cases"; fi
}
mutate "the start line is ignored" "if i < start or not line.strip():" "if not line.strip():"
mutate "a verdict is not compared" "good = good and ((v in got) if k == \"args\" else (got == \"\" if v == \"-\" else got == v))" "good = good and ((v in got) if k == \"args\" else True)"
mutate "args are compared whole" "((v in got) if k == \"args\"" "((v == got) if k == \"args\""
mutate "an empty value is no match" "(got == \"\" if v == \"-\" else got == v)" "(got == v)"
mutate "the kind is not read" "return a.get(\"kind\", \"\")" "return \"claude_code\""

# 6. The cases, counted by section.
count() { sed -n "/^echo \"== $1\"\$/,/^echo \"== /p" "$script" | grep -c "$2" || true; }
told=$(count told 'ok "\|bad "')
refused=$(count refused 'ok "\|bad "')
off=$(count 'off, as by default' 'ok "\|bad "')
if [ "$told" -ge 6 ] && [ "$refused" -ge 3 ] && [ "$off" -ge 4 ]; then pass "the told, refused and off sections hold their cases ($told, $refused, $off lines that judge)"; else fail "the cases are too few: told $told, refused $refused, off $off"; fi
if grep -q 'would=log' "$script" && grep -q 'would=deny kind=claude_code' "$script" && grep -q 'would=deny mode=observe' "$script"; then pass "the told section looks for would-log, the refused for would-deny, the observe section for would-deny in observe mode"; else fail "a verdict the sections look for is missing"; fi
if sed -n '/^echo "== off, as by default"$/,/^echo "== the conflicts"$/p' "$script" | grep -q 'expect_not\|record "\$from" rule=R-046'; then pass "the off section looks for no R-046 record"; else fail "the off section does not look for the absence of a record"; fi
if grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$script" && grep -q 'written to fail against the build before' "$script"; then pass "the check says where it has run and that each case was written to fail against the build before"; else fail "the check does not say where it has run"; fi

# 7. The words it looks for are in the product's own source.
src=$root/crates/linux-client/src
for w in \
	"a session's run of a program from an open file, by /dev/fd/N or /proc/self/fd/N" \
	"a session's set of a user. file attribute of 256 bytes or more" \
	"is let through and told by Guard's BPF program (fdexec)" \
	"is refused by Guard's BPF program (fdexec)" \
	"is neither told nor refused, as Guard's BPF program for it (fdexec) is off" \
	"is let through and told by Guard's BPF program (xattr)" \
	"is neither told nor refused, as Guard's BPF program for it (xattr) is off"; do
	if grep -qF -- "$w" "$src/outside/tell.rs"; then pass "the words \"$w\" are in tell.rs"; else fail "the words \"$w\" are not in tell.rs"; fi
done
for opt in --exec-by-fd --hidden-attributes; do
	if grep -q -- "$opt" "$src/config.rs"; then pass "$opt is an option of the product's own"; else fail "$opt is not in config.rs"; fi
done
if grep -q 'link-fdexec' "$script" && grep -q 'link-xattr' "$script" && grep -q '"fdexec"' "$root/crates/linux-client/src/outside/load.rs" && grep -q '"xattr"' "$root/crates/linux-client/src/outside/load.rs"; then pass "the pins the check looks for are the programs' names in load.rs"; else fail "a pin name differs from the programs' names"; fi

echo "test-evasion-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
