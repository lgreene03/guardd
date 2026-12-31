#!/bin/sh
# Host test of the traces check (scripts/linux/traces-check.sh and its
# decision-log query): the scripts parse, the query counts what it is asked
# over a synthetic log and fails each of nine mutants of it, and the words and
# records the check looks for are in the product's own source. Nothing here
# installs Guard, starts guardd-linux or makes a user, and the check itself is
# written, not run: it needs the Ubuntu VM.
#
# Usage: sh scripts/linux/test-traces-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
check=$here/traces-check.sh
query=$here/traces-query.py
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-traces-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-traces-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$check" "$query"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-traces-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}

# 1. The syntax of each script.
sh -n "$check" && pass "sh -n traces-check.sh" || fail "sh -n traces-check.sh"
if command -v dash > /dev/null; then
	dash -n "$check" && pass "dash -n traces-check.sh" || fail "dash -n traces-check.sh"
fi
"$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$query" && pass "traces-query.py parses" || fail "traces-query.py parses"

# 2. The query over a synthetic log, as the product writes its records.
log=$T/decisions.jsonl
cat > "$log" << 'EOF'
{"event":"auth_open","rule":"R-044","would":"deny","sent":"deny","target":{"type":"file","path":"/home/u/.bash_history"}}
{"event":"auth_unlink","rule":"R-044","would":"log","sent":"allow","target":{"type":"file","path":"/home/u/.bash_history"}}
{"event":"auth_rename","rule":"R-044","would":"log","sent":"allow","target":{"type":"file","path":"/home/u/.ssh/known_hosts"}}
this line is no record
{"event":"auth_open","rule":"R-013","would":"deny","sent":"deny","target":{"type":"file","path":"/home/u/.bashrc"}}
{"event":"auth_open","rule":"R-044","would":"deny","sent":"allow","target":{"type":"socket","path":"/home/u/.bash_history"}}
{"event":"auth_open","rule":"R-044","would":"deny","sent":"deny","target":{"type":"file","path":"/home/u/.sshx/known_hosts"}}
EOF
# battery QUERY DIR: runs each case against the query at DIR/QUERY, and prints
# the cases whose count or exit status differ from what is right.
battery() {
	b_q=$1
	b_bad=
	while IFS='|' read -r b_args b_want b_code; do
		# shellcheck disable=SC2086
		b_got=$("$PY" -I "$b_q" "$log" $b_args 2> /dev/null)
		b_rc=$?
		[ "$b_got" = "$b_want" ] && [ "$b_rc" = "$b_code" ] || b_bad="$b_bad [$b_args: got '$b_got' $b_rc]"
	done << 'EOF'
0 rule=R-044|5|0
0 rule=R-044 would=deny sent=deny|2|0
0 rule=R-044 event=auth_unlink|1|0
0 rule=R-044 event=auth_rename|1|0
1 rule=R-044 event=auth_open|2|0
0 rule=R-044 path=/home/u/.bash_history|2|0
0 rule=R-044 inside=/home/u/.ssh|1|0
0 rule=R-044 inside=/home/u|4|0
0 rule=R-099|0|1
9 rule=R-044|0|1
0 rule=R-044 sent=allow|3|0
EOF
	printf '%s' "$b_bad"
}
bad=$(battery "$query")
if [ -z "$bad" ]; then pass "the query counts every case over the synthetic log"; else fail "the query: $bad"; fi
"$PY" -I "$query" "$log" 0 nokey > /dev/null 2>&1
[ $? = 2 ] && pass "a filter with no value is a wrong use, status 2" || fail "a filter with no value was taken"
"$PY" -I "$query" "$log" 0 colour=red > /dev/null 2>&1
[ $? = 2 ] && pass "a filter of an unknown key is a wrong use, status 2" || fail "an unknown filter was taken"
"$PY" -I "$query" "$T/none" 0 rule=R-044 > /dev/null 2>&1
[ $? = 2 ] && pass "a log that is not there is a wrong use, status 2" || fail "a missing log was taken"

# 3. Nine mutants of the query, each failing at least one case.
mutate() {
	m_n=$1
	"$PY" -I - "$query" "$T/mutant-$m_n.py" "$2" "$3" << 'EOF'
import sys
src = open(sys.argv[1]).read()
old, new = sys.argv[3].replace("\\n", "\n"), sys.argv[4].replace("\\n", "\n")
if src.count(old) != 1:
    sys.exit("the text to change occurs %d times: %s" % (src.count(old), old))
open(sys.argv[2], "w").write(src.replace(old, new))
EOF
}
n=0
while IFS='|' read -r what old new; do
	n=$((n + 1))
	if mutate "$n" "$old" "$new"; then
		mbad=$(battery "$T/mutant-$n.py")
		if [ -n "$mbad" ]; then pass "mutant $n ($what) fails a case"; else fail "mutant $n ($what) passes every case"; fi
	else
		fail "mutant $n ($what) could not be made"
	fi
done << 'EOF'
every record counts from the first|for line in lines[skip:]:|for line in lines[:]:
any filter will do|if all(holds(rec, k, v) for k, v in filters):|if any(holds(rec, k, v) for k, v in filters):
a socket's path is a file's|return target.get("type") == "file" and target.get("path") == want|return target.get("path") == want
inside is a prefix of the name|path.startswith(want.rstrip("/") + "/")|path.startswith(want)
zero is a success|return 0 if n else 1|return 0
a line that is no record counts|        except ValueError:\n            continue|        except ValueError:\n            n += 1
the rule must differ|return rec.get("rule") == want|return rec.get("rule") != want
sent is read as would|return rec.get("sent") == want|return rec.get("would") == want
the count is one more|    print(n)|    print(n + 1)
EOF

# 4. The words and records the check looks for are in the product's source.
has() { grep -q -F -- "$2" "$root/$1"; }
has crates/linux-client/src/decide.rs '{done} a {what} in a session, under {rule}' && has crates/linux-client/src/decide.rs 'r if r == policy::traces::RULE => (r, "write")' && pass "the journal's line beside a decision log, 'refused a write in a session, under RULE', is the daemon's for this rule" || fail "no such line for the rule in decide.rs"
has crates/guard/src/words.rs 'trying to {}' && has crates/guard/src/words.rs 'open {path} for writing' && pass "guard log's 'trying to open PATH for writing' is the words'" || fail "the words of an open for writing are not in words.rs"
has crates/linux-client/src/daemon.rs 'no notice of removals' && pass "the warning 'no notice of removals' is the daemon's" || fail "no 'no notice of removals' in daemon.rs"
has packaging/linux/guard-setup.sh 'traces: ' && pass "status says 'traces: '" || fail "no 'traces: ' in guard-setup.sh"
if [ "$(grep -c 'if \[ "\$how" = link \]; then as_user ln ' "$check")" = 1 ] && grep -q -F "agent ': > ~/h'" "$check" && grep -q -F 'as_user sh -c '"': > ~/h'" "$check"; then
	pass "the check makes a link and a move of the history, which a session's open is refused as the history, and the developer's own is not recorded"
else
	fail "the check does not try a link and a move of the history"
fi
for w in 'auth_open' 'auth_unlink' 'auth_rename'; do
	grep -q -F -- "$w" "$check" && pass "the check looks for $w, which the log writes" || fail "the check does not look for $w"
done
for w in 'AuthUnlink' 'AuthRename' 'AuthOpen'; do
	has crates/model/src/lib.rs "$w" && pass "the model has $w, as the decision log's snake case writes it" || fail "no $w in the model"
done
# The check is registered in the Linux release check, with a floor, a function
# that runs it with the tree and a folder to keep what it makes, and a row of
# the affected-checks table, and in no other release check.
rc="$root/scripts/linux/release-check.sh"
if grep -q -x 'traces:[0-9][0-9]*' "$rc" && [ "$(grep -c '^check_traces() {$' "$rc")" = 1 ] && grep -q 'env SRC="$SRC" OUT="$art/kept" sh scripts/linux/traces-check.sh' "$rc" && grep -q '^traces  *scripts/linux/traces-check.sh' "$root/scripts/affected-checks.sh"; then
	pass "the check is registered in the Linux release check and the affected-checks table"
else
	fail "the check is not registered in the Linux release check and the affected-checks table"
fi
if grep -q 'traces-check' "$root/scripts/vm/release-check.sh" 2> /dev/null; then
	fail "the check is named in the macOS release check"
else
	pass "the check is not in the macOS release check"
fi

echo "test-traces-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
