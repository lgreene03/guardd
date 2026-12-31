#!/bin/sh
# Host test of scripts/linux/guardfiles-check.sh. Runs on the host, with
# no VM and no root, starts no guardd-linux and makes no account: the check
# refuses to run off Linux or as another user than root, which is tested; its
# stand-in helpers, written inside it, are taken out and run here, the
# operations helper doing each operation on a made-up file, the timing helper
# counting, and its decision-log query run over a synthetic log, which fails
# when each of eight mutants of it is put in; its cases are counted by
# section, the refused section refusing and the developer's own operations
# let through, the told section letting through and recording would-log, the
# observe section recording would-deny, and the off section refusing nothing;
# and the words it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-guardfiles-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/guardfiles-check.sh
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
	fail "guardfiles-check.sh is not beside this test, at $script"
	echo "test-guardfiles-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/gfc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-guardfiles-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n guardfiles-check.sh" || fail "sh -n guardfiles-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n guardfiles-check.sh" || fail "dash -n guardfiles-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e /tmp/guard-guardfiles-check ] && [ ! -e /opt/guard-guardfiles-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in ops.py loop.py rec.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done

# 4. The operations helper does each operation on a made-up file, and says
# what an operation the kernel refuses was refused with.
printf 'one\n' > "$T/a"
printf 'two\n' > "$T/b"
"$PY" -I "$T/ops.py" exchange "$T/a" "$T/b" > "$T/ex.out" 2>&1
if grep -q '^done$' "$T/ex.out" && [ "$(cat "$T/a")" = two ] && [ "$(cat "$T/b")" = one ]; then
	pass "the helper exchanges two names"
elif [ "$(uname -s)" != Linux ] && grep -q '^refused: ' "$T/ex.out"; then
	pass "the helper says an exchange is refused where the system has no renameat2, as this host"
else
	fail "the helper's exchange: $(cat "$T/ex.out")"
fi
"$PY" -I "$T/ops.py" otrunc "$T/a" > "$T/ot.out" 2>&1
if grep -q '^done$' "$T/ot.out" && [ ! -s "$T/a" ]; then pass "the helper truncates by an open"; else fail "the helper's open that truncates: $(cat "$T/ot.out")"; fi
"$PY" -I "$T/ops.py" utime "$T/b" > "$T/ut.out" 2>&1
if grep -q '^done$' "$T/ut.out" && [ "$("$PY" -I -c 'import os, sys; print(int(os.stat(sys.argv[1]).st_mtime))' "$T/b")" = 1000000000 ]; then pass "the helper changes times alone"; else fail "the helper's change of times: $(cat "$T/ut.out")"; fi
"$PY" -I "$T/ops.py" owner "$T/b" "$(id -u)" "$(id -g)" > "$T/ow.out" 2>&1
if grep -q '^done$' "$T/ow.out"; then pass "the helper changes owner, to one's own"; else fail "the helper's change of owner: $(cat "$T/ow.out")"; fi
"$PY" -I "$T/ops.py" otrunc "$T/none/at/all" > "$T/no.out" 2>&1
rc=$?
if [ "$rc" = 1 ] && grep -q '^refused: ' "$T/no.out"; then pass "the helper says what refused it, and exits 1"; else fail "the helper on a missing file: exit $rc, $(cat "$T/no.out")"; fi
"$PY" -I "$T/loop.py" "$T/b" "$T/b.t" 20 > "$T/loop.out" 2>&1
if grep -q '^rename-us=[0-9.]* chmod-us=[0-9.]*$' "$T/loop.out" && [ -f "$T/b" ]; then pass "the timing helper counts renames and changes of mode, and puts the file back"; else fail "the timing helper: $(cat "$T/loop.out")"; fi

# 5. The decision-log query, over a synthetic log, and eight ways to break it.
cat > "$T/log.jsonl" << 'EOF'
{"ts":"t0","event":"auth_rename","rule":"R-008","would":"deny","mode":"enforce","agent":{"kind":"claude_code","session":"a.1"},"actor":{"path":"/usr/bin/mv","pid":5},"target":{"Move":"/tmp/d/conf"}}
{"ts":"t1","event":"auth_setmode","rule":"R-008","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"b.2"},"actor":{"path":"/usr/bin/chmod","pid":6},"target":{"File":"/tmp/d/conf"}}
{"ts":"t2","event":"auth_signal","rule":"R-008","would":"deny","mode":"observe","agent":null,"actor":{"path":"/usr/bin/kill","pid":7},"target":{"Signal":901}}
not json at all
{"ts":"t3","event":"auth_unlink","rule":"R-008","would":"deny","mode":"observe","agent":{"kind":"install_script","session":"c.3"},"actor":{"path":"/usr/bin/rm","pid":8},"target":{"File":"/tmp/d/other"}}
EOF
query() {
	q_script=$1
	shift
	"$PY" -I "$q_script" "$T/log.jsonl" "$@" > /dev/null 2>&1
	echo $?
}
cases() {
	c_s=$1
	c_bad=""
	for c in \
		"0 0 rule=R-008 would=deny kind=claude_code event=auth_rename" \
		"1 0 rule=R-008 would=deny kind=codex" \
		"0 0 rule=R-008 would=log kind=claude_code event=auth_setmode" \
		"1 2 rule=R-008 would=log" \
		"0 0 rule=R-008 kind=-" \
		"1 0 rule=R-008 event=auth_signal kind=claude_code" \
		"0 0 rule=R-008 would=deny mode=observe kind=install_script event=auth_unlink" \
		"1 0 rule=R-008 would=deny mode=observe kind=claude_code" \
		"1 0 rule=R-008 would=log kind=-" \
		"0 0 target=/tmp/d/other" \
		"1 0 target=nothing" \
		"0 4 rule=R-008 mode=observe" \
		"1 5 rule=R-008"; do
		# shellcheck disable=SC2086 # each is a few words.
		set -- $c
		c_want=$1
		c_from=$2
		shift 2
		c_got=$(query "$c_s" "$c_from" "$@")
		[ "$c_got" = "$c_want" ] || c_bad="$c_bad [$c_want $c_from $*: got $c_got]"
	done
	printf '%s' "$c_bad"
}
bad=$(cases "$T/rec.py")
if [ -z "$bad" ]; then pass "the query answers each of thirteen cases over the synthetic log"; else fail "the query: $bad"; fi
n=0
mutate() {
	n=$((n + 1))
	"$PY" -I - "$T/rec.py" "$T/rec-$n.py" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "mutant $n ($1): its text is not in the query"
		return
	fi
	m_bad=$(cases "$T/rec-$n.py")
	if [ -n "$m_bad" ]; then pass "mutant $n ($1) is caught"; else fail "mutant $n ($1) is not caught by any case"; fi
}
mutate "the line before FROM is read too" "if i < start" "if i < start - 1"
mutate "FROM is ignored" "if i < start or not line.strip()" "if not line.strip()"
mutate "a line after FROM only is skipped" "if i < start or not line.strip()" "if i <= start or not line.strip()"
mutate "a filter is not all required" "good = good and" "good = good or"
mutate "the absent word is not read" 'got == "" if v == "-"' 'got != "" if v == "-"'
mutate "the target is not searched" "(v in got) if k == \"target\" else" "(v == got) if k == \"target\" else"
mutate "a bad line stops the query" "except ValueError:
            continue" "except ValueError:
            sys.exit(1)"
mutate "the kind is read from the actor" 'return a.get("kind", "")' 'return (r.get("actor") or {}).get("path", "")'

# 6. The cases, counted by section.
section() { awk -v from="$1" -v to="$2" 'index($0, from) == 1 { on = 1; next } index($0, to) == 1 { on = 0 } on' "$script"; }
refused=$(section 'echo "== refused"' '# ---- told')
told=$(section '# ---- told' '# ---- observe mode')
observe=$(section '# ---- observe mode' '# ---- off, as by default')
off=$(section '# ---- off, as by default' '# ---- each program alone')
alone=$(section '# ---- each program alone' '# ---- the conflicts')
count() { printf '%s\n' "$1" | grep -c -E -e "$2"; }
events_ok=yes
for ev in auth_rename auth_unlink auth_setmode auth_setowner auth_truncate auth_signal; do
	printf '%s\n' "$refused" | grep -q -F "$ev" || events_ok="no ($ev)"
done
if [ "$events_ok" = yes ] && [ "$(count "$refused" 'rule=R-008 would=deny kind=claude_code event=')" -ge 2 ]; then
	pass "the refused section looks for a would-deny record of a rename, a removal, a mode, an owner, a truncation and a signal"
else
	fail "the refused section's records: $events_ok"
fi
if [ "$(count "$refused" 'denied "')" -ge 5 ] && [ "$(count "$refused" 'Operation not permitted')" -ge 2 ]; then pass "the refused section holds its refusals, with EPERM's words"; else fail "the refused section's refusals"; fi
if [ "$(count "$refused" '^for who in O OA')" = 1 ] && [ "$(count "$refused" 'the developer \(')" -ge 1 ] && [ "$(count "$refused" 'none of the developer')" -ge 2 ]; then
	pass "the refused section does each operation as the developer, as root and as the account, outside every session, and looks for no record"
else
	fail "the refused section's developer cases"
fi
if [ "$(count "$refused" 'for sig in TERM KILL STOP CONT HUP USR1')" = 1 ] && [ "$(count "$refused" 'kill -0')" -ge 1 ] && [ "$(count "$refused" 'no decoy')" -ge 2 ]; then
	pass "the refused section signals the decoy program with six signals, asks with signal 0, and signals a program that is no decoy"
else
	fail "the refused section's signal cases"
fi
if [ "$(grep -c '^wait_survey$' "$script")" = 2 ] &&[ "$(count "$refused" 'read by the next survey')" -ge 2 ]; then pass "the refused section waits for the survey and finds a replaced decoy and a replaced folder refused again"; else fail "the refused section's survey cases"; fi
if [ "$(count "$refused" 'mv \$T/decoys')" -ge 1 ]; then pass "the refused section renames the folder above the decoys"; else fail "no rename of the folder above the decoys"; fi
if printf '%s\n' "$told" | grep -q -F 'for ev in auth_rename auth_setmode auth_truncate auth_signal' && [ "$(count "$told" 'would=log kind=claude_code event=')" -ge 1 ] && [ "$(count "$told" 'would=deny')" = 1 ] && printf '%s\n' "$told" | grep -q 'no record says deny'; then
	pass "the told section looks for a would-log record of four operations and for none that says deny"
else
	fail "the told section's records"
fi
if printf '%s\n' "$observe" | grep -q -F 'for ev in auth_rename auth_setmode auth_signal' && [ "$(count "$observe" 'would=deny mode=observe kind=claude_code event=')" -ge 1 ] && printf '%s\n' "$observe" | grep -A1 '^MODE=observe$' | grep -q '^restart ' && grep -q -F '"--$MODE"' "$script" && ! printf '%s\n' "$observe" | grep -q 'sleep'; then pass "the observe section starts the daemon observing and looks for a would-deny record of three operations"; else fail "the observe section's records"; fi
if [ "$(count "$off" 'link-\$p')" -ge 1 ] && printf '%s\n' "$off" | grep -q -F 'for p in gunlink grmdir grename gsetattr ggone gsig' && [ "$(count "$off" 'which is the default')" -ge 2 ] && [ "$(count "$off" 'nothing recorded under R-008')" = 1 ]; then pass "the off section looks for none of the six pins, says the default, and finds no R-008 record"; else fail "the off section's cases"; fi
if [ "$(count "$alone" 'link-gsig')" -ge 2 ] && [ "$(count "$alone" 'link-gunlink')" -ge 2 ]; then pass "each program alone is held to its own pins"; else fail "the cases of each program alone"; fi
if grep -q -F 'recorded: with the programs on' "$script" && grep -q -F 'recorded: with the programs off' "$script"; then pass "the timing is recorded with the programs on and off, and not judged"; else fail "no recorded timing"; fi
if grep -q -- 'Each case fails against the build before' "$script"; then pass "the check says each case fails against the build before"; else fail "the check does not say each case fails against the build before"; fi
if grep -q -F 'outside-check.sh and cli-check.sh are run beside this check' "$script"; then pass "the check says the two older checks are run beside it"; else fail "the check does not name the two older checks"; fi

# 7. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	w_file=$root/$1
	shift
	for phrase in "$@"; do
		if grep -q -F -- "$phrase" "$w_file" && grep -q -F -- "$phrase" "$script"; then
			pass "in the check and in $(basename "$w_file"): $phrase"
		else
			fail "not in both the check and $(basename "$w_file"): $phrase"
		fi
	done
}
words crates/linux-client/src/outside/tell.rs \
	"rename, removal and change of mode, owner or size of Guard's own files and folders" \
	"signal other than 0 to one of Guard's own programs" \
	"is refused by Guard's BPF programs" \
	"gunlink, grmdir, grename, gsetattr and ggone" \
	"is neither told nor refused, as Guard's BPF programs for them are off, which is the default" \
	"R-008: a session's signal to one of Guard's own programs is neither told nor refused, as Guard's BPF program for it (gsig) is off, which is the default" \
	"told of"
words crates/linux-client/src/outside/run.rs \
	"held for the programs that keep a session from renaming, removing"
for flag in "--guard-files" "--guard-signals" "--test-guard-place"; do
	if grep -q -F -e "$flag" "$root/crates/linux-client/src/config.rs" && grep -q -F -e "$flag" "$script"; then pass "$flag is the daemon's option and the check's"; else fail "$flag is not both's"; fi
done
for pin in gunlink grmdir grename gsetattr ggone gsig; do
	if grep -q -F "\"$pin\"" "$root/crates/linux-client/src/outside/load.rs" && grep -q -F -w "$pin" "$script"; then pass "the program $pin is the loader's and the check's"; else fail "the program $pin is not both's"; fi
done
if grep -q -F '"gfiles"' "$root/crates/linux-client/src/outside/load.rs" && grep -q -F 'map-gfiles' "$script"; then pass "the guard map's pin, map-gfiles, is the loader's"; else fail "the guard map's pin is not the loader's"; fi
if grep -q -F 'started in {} ms' "$root/crates/linux-client/src/daemon.rs" && grep -q -F 'guardd-linux: started in' "$script"; then pass "the line the check waits for, the start line, is the daemon's"; else fail "the daemon says no start line of that form"; fi
if grep -q -F 'which --outside off does not load' "$root/crates/linux-client/src/config.rs" && grep -q -F -e "--test-guard-place needs --guard-files or --guard-signals told or refused" "$root/crates/linux-client/src/config.rs"; then pass "the conflicts' reasons the check looks for are the daemon's"; else fail "a conflict's reason is not the daemon's"; fi
# No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-guardfiles-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-guardfiles-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
