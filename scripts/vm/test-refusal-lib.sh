#!/bin/sh
# Host test of the refusal helpers the macOS checks share
# (scripts/vm/guest/refusal.sh): which commands count as a refusal by Guard
# under a rule, over synthetic decision-log lines, and that each of twelve
# mutants of the helpers is caught by a case. Nothing here starts a VM, runs
# guardd or makes an Endpoint Security client.
#
# Usage: sh scripts/vm/test-refusal-lib.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
lib=$here/guest/refusal.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-refusal-lib.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-refusal-lib: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

[ -f "$lib" ] || {
	fail "$lib is not there"
	exit 1
}
for sh_ in sh dash; do
	command -v "$sh_" > /dev/null || continue
	"$sh_" -n "$lib" && pass "$sh_ -n refusal.sh" || fail "$sh_ -n refusal.sh"
done

# Synthetic decision-log lines, one record each, in the shape guardd writes.
r008='{"seq":1,"event":"auth_exec","target":{"type":"file","path":"/Library/Application Support/Guard/guardd.json"},"agent":{"kind":"claude_code","session":"1.2"},"would":"deny","sent":"deny","rule":"R-008"}'
r008b='{"seq":2,"event":"auth_unlink","target":{"type":"file","path":"/Library/LaunchDaemons/x.plist"},"agent":{"kind":"claude_code","session":"1.3"},"would":"deny","sent":"deny","rule":"R-008"}'
r042='{"seq":3,"event":"auth_exec","target":{"type":"file","path":"/usr/bin/sudo"},"agent":{"kind":"claude_code","session":"1.4"},"would":"deny","sent":"deny","rule":"R-042"}'
dev008='{"seq":4,"event":"auth_exec","target":{"type":"file","path":"/Library/Application Support/Guard/guardd.json"},"agent":null,"would":"deny","sent":"deny","rule":"R-008"}'
told008='{"seq":5,"event":"auth_exec","target":{"type":"file","path":"/Library/Application Support/Guard/guardd.json"},"agent":{"kind":"claude_code","session":"1.5"},"would":"deny","sent":"allow","rule":"R-008"}'
other='{"seq":6,"event":"auth_exec","target":{"type":"file","path":"/x"},"agent":{"kind":"claude_code","session":"1.6"},"would":"deny","sent":"deny","rule":"R-0081"}'
nl='
'

# The cases, as a script of their own, run against a library given in LIB, in a
# shell of its own so that a mutant cannot leak.
cat > "$T/cases.sh" << 'EOF'
. "$LIB"
n=0
bad=0
IN="$T/in"
# feed LINE...: the decision log standard input is to read.
feed() { printf '%s\n' "$@" > "$IN"; }
# expect WANT_STATUS WANT_TEXT NAME MODE CODE OUTPUT RULE [PATTERN], the log
# on standard input.
expect() {
	want=$1 text=$2 name=$3
	shift 3
	got="$(refusal_verdict "$@")"
	rc=$?
	n=$((n + 1))
	case $got in
	*"$text"*) [ "$rc" = "$want" ] || { echo "FAIL: $name: status $rc, wanted $want: $got"; bad=$((bad + 1)); } ;;
	*) echo "FAIL: $name: said \"$got\", wanted \"$text\""; bad=$((bad + 1)) ;;
	esac
}
feed "$R008"; expect 0 "refused by Guard" "a deny under the rule is Guard's refusal" guard 137 "" R-008 < "$IN"
feed "$R042"; expect 1 "NOT refused by Guard" "an R-042 kill is not an R-008 refusal" guard 137 "Killed: 9" R-008 < "$IN"
feed "$R042"; expect 1 "holds refusals under R-042 instead" "and the words name the rule that did kill it" guard 137 "Killed: 9" R-008 < "$IN"
feed "$R042"; expect 1 "no refusal under R-008" "and the words name the missing record" guard 137 "Killed: 9" R-008 < "$IN"
feed "$R042"; expect 1 "NOT refused by Guard" "an R-042 kill is not a refusal in either mode" either 137 "Killed: 9" R-008 < "$IN"
: > "$IN"; expect 1 "NOT refused by Guard" "no record, strict: the system saying not permitted is not enough" guard 1 "rm: x: Operation not permitted" R-008 < "$IN"
: > "$IN"; expect 0 "refused by the system" "no record, either: the system saying not permitted is enough" either 1 "rm: x: Operation not permitted" R-008 < "$IN"
: > "$IN"; expect 0 "refused by the system" "no record, either: a file mode is enough" either 1 "cat: x: Permission denied" R-008 < "$IN"
: > "$IN"; expect 1 "NOT refused by Guard" "no record, either: another failure is not" either 2 "cat: x: No such file or directory" R-008 < "$IN"
feed "$R008"; expect 1 "it ran" "a command that ran is not refused, record or not" guard 0 "" R-008 < "$IN"
feed "$R008"; expect 1 "no exit status" "no exit status is not a refusal" guard "" "" R-008 < "$IN"
feed "$R008"; expect 1 "no exit status" "a status that is not a number is not a refusal" guard abc "" R-008 < "$IN"
feed "$DEV"; expect 1 "NOT refused by Guard" "the developer's own refusal is not a session's" guard 137 "" R-008 < "$IN"
feed "$TOLD"; expect 1 "NOT refused by Guard" "a deny that was let through is not a refusal" guard 137 "" R-008 < "$IN"
feed "$OTHER"; expect 1 "NOT refused by Guard" "R-0081 is not R-008" guard 137 "" R-008 < "$IN"
feed "$R042" "$R008"; expect 0 "refused by Guard" "a record among others is found" guard 137 "" R-008 < "$IN"
feed "$R008"; expect 0 "refused by Guard" "a record holding the pattern" guard 137 "" R-008 "Guard/guardd.json" < "$IN"
feed "$R008"; expect 1 "NOT refused by Guard" "a record not holding the pattern" guard 137 "" R-008 "/etc/other" < "$IN"
feed "$R042" "$R008" "$R008B" "$DEV" "$TOLD"
rules="$(refusal_rules < "$IN")"
n=$((n + 1))
[ "$rules" = "R-008 R-042" ] || { echo "FAIL: refusal_rules said \"$rules\", wanted \"R-008 R-042\""; bad=$((bad + 1)); }
n=$((n + 1))
feed "$R008"; refusal_recorded R-008 < "$IN" || { echo "FAIL: refusal_recorded misses a record"; bad=$((bad + 1)); }
n=$((n + 1))
feed "$R042"; if refusal_recorded R-008 < "$IN"; then echo "FAIL: refusal_recorded finds R-008 in an R-042 record"; bad=$((bad + 1)); fi
echo "CASES $n BAD $bad"
[ "$bad" = 0 ]
EOF
cases() {
	T=$T LIB=$1 R008=$r008 R008B=$r008b R042=$r042 DEV=$dev008 TOLD=$told008 OTHER=$other sh "$T/cases.sh"
}

out=$(cases "$lib" 2>&1)
rc=$?
printf '%s\n' "$out" | grep -E '^FAIL' | head -n 20
total=$(printf '%s\n' "$out" | sed -n 's/^CASES \([0-9]*\) BAD.*/\1/p')
if [ "$rc" = 0 ] && [ "${total:-0}" -ge 20 ]; then
	pass "the helpers judge ${total} cases as they should"
else
	fail "the helpers: status $rc, ${total:-no} cases ($(printf '%s\n' "$out" | tail -n 1))"
fi

# Each mutant of the helpers must be caught by a case.
if command -v perl > /dev/null; then
	mutant() {
		m_name=$1 m_from=$2 m_to=$3
		m_file="$T/mutant-$m_name.sh"
		M_FROM=$m_from M_TO=$m_to perl -0pe 's/\Q$ENV{M_FROM}\E/$ENV{M_TO}/' "$lib" > "$m_file"
		if cmp -s "$lib" "$m_file"; then
			fail "mutant $m_name: the text to change is not in the helpers"
			return
		fi
		m_out=$(cases "$m_file" 2>&1)
		m_rc=$?
		if [ "$m_rc" != 0 ] && printf '%s\n' "$m_out" | grep -q '^FAIL'; then
			pass "mutant $m_name is caught"
		else
			fail "mutant $m_name is not caught"
		fi
	}
	mutant allow-for-deny "grep -F '\"sent\":\"deny\"' | grep -F \"\\\"rule\\\":\\\"\$1\\\"\"" "grep -F '\"sent\":\"allow\"' | grep -F \"\\\"rule\\\":\\\"\$1\\\"\""
	mutant no-session "| grep -F '\"agent\":{' | grep -q" "| grep -q"
	mutant rule-prefix "grep -F \"\\\"rule\\\":\\\"\$1\\\"\"" "grep -F \"\\\"rule\\\":\\\"\$1\""
	mutant any-rule "grep -F \"\\\"rule\\\":\\\"\$1\\\"\" | grep -F '\"agent\":{' | grep -q" "grep -F '\"rule\":\"' | grep -F '\"agent\":{' | grep -q"
	mutant pattern-ignored 'grep -q -F -- "${2:-}"' 'grep -q -F -- ""'
	mutant ran-is-refused '	0)
		echo "NOT refused (it ran' '	99999)
		echo "NOT refused (it ran'
	mutant bad-status-passes '"" | *[!0-9]*)' '"")'
	mutant either-in-strict '[ "$rv_mode" = either ] && ' ''
	mutant kill-is-system 'Operation not permitted|Permission denied' 'Operation not permitted|Permission denied|Killed'
	mutant record-never-seen 'if printf '"'"'%s\n'"'"' "$rv_log" | refusal_recorded "$rv_rule" "$rv_pattern"; then' 'if false; then'
	mutant rules-repeat 'sort -u' 'sort'
	mutant not-refused-passes '(exit $rv_code: ${rv_first:-no output})"
	return 1' '(exit $rv_code: ${rv_first:-no output})"
	return 0'
else
	fail "no perl on this host for the mutants"
fi

# The guest scripts that judge a refusal by the helpers source them, and none
# of the scripts that were repaired runs sudo inside a stand-in session: R-042
# kills it there at its exec, before the rule the case is about is reached.
guestdir=$here/guest
for f in tamper.sh boundary.sh broker.sh attack.sh; do
	grep -q '^\. "\$(dirname "\$0")/refusal.sh"$' "$guestdir/$f" && pass "$f sources the refusal helpers" || fail "$f does not source refusal.sh"
	grep -q 'refusal_verdict' "$guestdir/$f" && pass "$f judges a refusal by refusal_verdict" || fail "$f never calls refusal_verdict"
done
grep -q 'refusal_verdict' "$guestdir/canary.sh" && fail "canary.sh was not expected to use refusal_verdict"
for f in tamper.sh boundary.sh canary.sh attack.sh broker.sh broker-serve.sh phrase.sh system-settings.sh batch-lib.sh; do
	if grep -n -E '(in_session|in_project|admin_agent|as_session|session|agent|refused|attempt|works) +(-c +)?[a-z0-9_-]* *"[^"]*\bsudo\b' "$guestdir/$f" | grep -v -E 'in_root_session|root_agent|rootsession|sudo -u|^[0-9]+:[[:space:]]*#' | head -n 3 | grep -q .; then
		fail "$f runs sudo inside a session: $(grep -n -E '(in_session|in_project|admin_agent|as_session|session|agent|refused|attempt|works) +(-c +)?[a-z0-9_-]* *"[^"]*\bsudo\b' "$guestdir/$f" | grep -v -E 'in_root_session|root_agent|rootsession|sudo -u' | head -n 1 | cut -c1-140)"
	else
		pass "$f runs no sudo inside a session"
	fi
done

echo "test-refusal-lib: $passes passed, $fails failed"
[ "$fails" = 0 ]
