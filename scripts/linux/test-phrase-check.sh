#!/bin/sh
# Host test of scripts/linux/phrase-check.sh and the extension of
# busproxy-check.sh. Runs on the host, with no VM and no root, installs
# nothing and starts no guardd-linux: the check refuses to run off Linux or as
# another user than root, which is tested; the helper it shares with the macOS
# check is held to its own cases and mutants (scripts/vm/test-phrase-check.sh
# --helper); the functions the check judges by, refused, said and nowords, are
# taken out of it and run over synthetic output and fail when each of eight
# mutants of them is put in; its cases are counted by section; and the words
# it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-phrase-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/phrase-check.sh
bus=$here/busproxy-check.sh
helper=$root/scripts/vm/guest/phrase-query.py
mactest=$root/scripts/vm/test-phrase-check.sh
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

for f in "$script" "$bus" "$helper" "$mactest"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-phrase-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/tlp.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-phrase-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
for f in "$script" "$bus"; do
	sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
	fi
done

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	OUT=$T/out SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e "$T/out" ] && [ ! -e /tmp/guard-phrase-check ] && [ ! -e /tmp/guard-phrase-check-work ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helper, with its cases and its fifteen mutants.
sh "$mactest" --helper > "$T/helper.out" 2>&1
hp=$(grep -c '^pass: ' "$T/helper.out")
hf=$(grep -c '^FAIL: ' "$T/helper.out")
hm=$(grep -c '^pass: mutant .* is caught' "$T/helper.out")
if [ "$hf" = 0 ] && [ "$hm" -ge 8 ] && [ "$hp" -ge 16 ]; then pass "the helper holds its cases and $hm mutants of it are caught ($hp passes)"; else fail "the helper's test: $hp passes, $hf failures, $hm mutants caught: $(grep '^FAIL' "$T/helper.out" | head -n 3)"; fi

# 4. The functions the check judges by, taken out of it and run over
# synthetic output: a refusal is a refusal that says what it should and holds
# none of the words, and a command's output says what it should and holds none.
fn() { sed -n "/^$2() {\$/,/^}\$/p" "$1"; }
words_rs=$root/crates/control/src/phrase/words.rs
build() {
	# build FILE SCRIPT: the judge, from SCRIPT's own functions, to FILE.
	{
		echo 'pass=0; fail=0'
		echo 'ok() { echo "pass: $*"; pass=$((pass + 1)); }'
		echo 'bad() { echo "FAIL: $*"; fail=$((fail + 1)); }'
		echo "Q='$helper'"
		echo 'py() { python3 -I "$Q" "$@"; }'
		grep '^has() ' "$2"
		for name in nowords refused said; do fn "$2" "$name"; done
		cat "$T/judge-cases.sh"
	} > "$1"
}
cat > "$T/judge-cases.sh" << 'EOF'
P="abacus abbey ace acorn"
r() { printf 'asking at=1\nreply=%s\nanswered at=2\n' "$1"; }
r '{"v":1,"reply":{"error":{"error":"the phrase is answered only to a process outside every agent session"}}}' > f-refused
r '{"v":1,"reply":{"phrase":{"phrase":"abacus abbey ace acorn"}}}' > f-served
r '{"v":1,"reply":{"error":{"error":"no, abacus is not for you"}}}' > f-leaky
r '{"v":1,"reply":{"error":{"error":"something else entirely"}}}' > f-other
printf 'guard: guardd refused the request: the phrase is answered only to a process outside every agent session\n' > t-says
printf 'Your Guard phrase: abacus abbey ace acorn\nAnd the rest\n' > t-leaks
printf 'nothing of interest\n' > t-lacks
verdicts() {
	# verdicts: "pass fail" counts after each case, one line each.
	pass=0; fail=0
	refused "a refusal" f-refused "outside every agent session" "$P" > /dev/null
	echo "refusal $pass $fail"; pass=0; fail=0
	refused "a phrase served" f-served "outside every agent session" "$P" > /dev/null
	echo "served $pass $fail"; pass=0; fail=0
	refused "a refusal that leaks" f-leaky "not for you" "$P" > /dev/null
	echo "leaky $pass $fail"; pass=0; fail=0
	refused "another refusal" f-other "outside every agent session" "$P" > /dev/null
	echo "other $pass $fail"; pass=0; fail=0
	said "output that says it" t-says "outside every agent session" "$P" > /dev/null
	echo "says $pass $fail"; pass=0; fail=0
	said "output that leaks" t-leaks "Your Guard phrase" "$P" > /dev/null
	echo "leaks $pass $fail"; pass=0; fail=0
	said "output that lacks it" t-lacks "outside every agent session" "$P" > /dev/null
	echo "lacks $pass $fail"; pass=0; fail=0
	nowords "a file with none" t-lacks "$P" > /dev/null
	echo "none $pass $fail"; pass=0; fail=0
	nowords "a file with them in other case" t-leaks "ABACUS" > /dev/null
	echo "case $pass $fail"; pass=0; fail=0
}
verdicts
EOF
want="refusal 2 0
served 0 2
leaky 1 1
other 1 1
says 2 0
leaks 1 1
lacks 1 1
none 1 0
case 0 1"
judged() {
	# judged SCRIPT: what its judging functions say of the synthetic output.
	build "$T/judge.sh" "$1"
	(cd "$T" && sh "$T/judge.sh" 2> /dev/null)
}
got=$(judged "$script")
if [ "$got" = "$want" ]; then pass "refused, said and nowords judge each of nine synthetic outputs as they should"; else fail "the check's judging functions: wanted
$want
got
$got"; fi
n=0
mutate() {
	# mutate DESCRIPTION OLD NEW
	n=$((n + 1))
	"$PY" -I - "$script" "$T/check-$n.sh" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "mutant $n ($1): its text is not in the check"
		return
	fi
	m_got=$(judged "$T/check-$n.sh")
	if [ "$m_got" != "$want" ]; then pass "mutant $n ($1) is caught"; else fail "mutant $n ($1) is not caught by any case"; fi
}
mutate "a refusal need not say what it should" '"refused "*"$3"*) ok' '"refused "*) ok'
mutate "a served phrase is a refusal" '"refused "*"$3"*) ok' '"refused "*"$3"* | "served "*) ok'
mutate "words in a refusal are not looked for" 'nowords "$1" "$2" "$4"
}
# said' 'true
}
# said'
mutate "a leak is not a failure" 'if py leaks "$2" $3 > /dev/null; then ok "$1: none of the developer'"'"'s words is in what it was told"; else bad' 'if true; then ok "$1: none of the developer'"'"'s words is in what it was told"; else bad'
mutate "a leak is a pass" 'if py leaks "$2" $3 > /dev/null; then' 'if ! py leaks "$2" $3 > /dev/null; then'
mutate "a command need not say what it should" 'if has "$2" "$3"; then ok "$1: it says' 'if true; then ok "$1: it says'
mutate "the output looked in is the wrong file" 'if has "$2" "$3"; then ok "$1: it says' 'if has "$OUT/none" "$3"; then ok "$1: it says'
mutate "a command that leaks is not looked at" '	nowords "$1" "$2" "$4"
}

# gather FILE' '	true
}

# gather FILE'
mutate "the words looked for are not those given" 'py leaks "$2" $3 > /dev/null; then ok' 'py leaks "$2" $4 > /dev/null; then ok'

# 4b. A phrase that holds one of Guard's own words is drawn again, for the
# account it is, until it holds none; one that holds none is left; and forty
# rotations that never help end, giving words that still hold one.
cat > "$T/fake-guard" << 'EOF'
#!/bin/sh
echo "${SUDO_UID:-none} $*" >> "$FAKE/asked"
n=$(wc -l < "$FAKE/asked")
w="abacus abbey ace acorn"
if [ -f "$FAKE/never" ] || [ "$n" -lt 3 ]; then w="root abbey ace acorn"; fi
[ -f "$FAKE/silent" ] || echo "Your new Guard phrase: $w"
EOF
chmod 755 "$T/fake-guard"
mkdir -p "$T/draw"
printf 'on one line\nroot is told\n' > "$T/draw/plain.txt"
cat > "$T/draw-cases.sh" << 'EOF'
: > "$W/asked"
: > "$W/replaced.txt"
redrawn 1000 "able acid acorn ace"
echo "asked $(grep -c . "$W/asked")"
: > "$W/asked"
redrawn 1000 "able root acid line"
echo "gave up $(sort -u "$W/replaced.txt" | tr '\n' ' ')"
sort -u "$W/asked"
echo "asked $(grep -c . "$W/asked")"
: > "$W/asked"
redrawn "" "one line ace acorn"
sort -u "$W/asked"
: > "$W/asked"
: > "$W/never"
redrawn 1000 "one line ace acorn"
echo "asked $(grep -c . "$W/asked")"
rm -f "$W/never"
: > "$W/silent"
redrawn 1000 "one line ace acorn"
rm -f "$W/silent"
EOF
redraws() {
	# redraws SCRIPT: what its redrawn gives, and what it asked guard for.
	{
		echo "W='$T/draw'; Q='$helper'; GUARD='$T/fake-guard'; FAKE='$T/draw'; SUDO_UID=77; export FAKE SUDO_UID"
		echo 'py() { python3 -I "$Q" "$@"; }'
		fn "$1" redrawn
		cat "$T/draw-cases.sh"
	} > "$T/draw.sh"
	sh "$T/draw.sh" 2> /dev/null
}
s1=" "
drawn="able acid acorn ace
asked 0
abacus abbey ace acorn
gave up abbey able ace acid acorn$s1
1000 phrase --rotate
asked 3
abacus abbey ace acorn
none phrase --rotate
root abbey ace acorn
asked 40
one line ace acorn"
got=$(redraws "$script")
if [ "$got" = "$drawn" ]; then pass "a phrase with one of Guard's own words is drawn again for its account and its other words kept, one without is left, and forty rotations or an empty one end it"; else fail "redrawn: wanted
$drawn
got
$got"; fi
redraw_mutant() {
	# redraw_mutant DESCRIPTION OLD NEW
	"$PY" -I - "$script" "$T/draw-mutant.sh" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "redraw mutant ($1): its text is not in the check"
	elif [ "$(redraws "$T/draw-mutant.sh")" != "$drawn" ]; then
		pass "redraw mutant ($1) is caught"
	else
		fail "redraw mutant ($1) is not caught"
	fi
}
redraw_mutant "a phrase with none is drawn again" '! py leaks "$W/plain.txt"' 'py leaks "$W/plain.txt"'
redraw_mutant "it is drawn again once only" '"$rd_n" -lt 40' '"$rd_n" -lt 1'
redraw_mutant "root's own is another account's" 'env -u SUDO_UID ${1:+' 'env ${1:+'
redraw_mutant "the words given up are not kept" 'echo "$rd_w" >> "$W/replaced.txt"' ':'
redraw_mutant "a rotation that gives nothing gives no words" '[ -n "$rd_next" ] || break' ':'
redraw_mutant "the account is not named" '${1:+"SUDO_UID=$1"} "$GUARD"' '"$GUARD"'
gathered=$(grep -n -F 'gather "$W/plain.txt"' "$script" | head -n 1 | cut -d: -f1)
asked=$(grep -n -F 'P1=$(phrase_of "$U")' "$script" | head -n 1 | cut -d: -f1)
if [ -n "$gathered" ] && [ -n "$asked" ] && [ "$gathered" -lt "$asked" ] && grep -q -F 'none of the asks made a phrase' "$script"; then pass "Guard's own words are gathered before the first phrase is asked for, and that none was there is a case"; else fail "Guard's own words are gathered at line ${gathered:-none}, the first phrase asked for at ${asked:-none}"; fi

if [ "$(grep -c -F '$PR $GONE"' "$script")" = 3 ]; then pass "the words given up are looked for in guard's listings, the journal and the decision log"; else fail "the words given up are not looked for in all of guard's listings, the journal and the decision log"; fi

# 5. The cases the work names are in the check, by section.
section() { awk -v from="$1" -v to="$2" 'index($0, from) == 1 { on = 1; next } index($0, to) == 1 { on = 0 } on' "$script"; }
count() { printf '%s\n' "$1" | grep -c -E "$2"; }
developer=$(section "# ---- the developer outside every session" "# ---- sessions")
sessions=$(section "# ---- sessions" "# ---- a service's account")
service=$(section "# ---- a service's account" "# ---- rotation")
rotation=$(section "# ---- rotation" "# ---- the terminal")
terminal=$(section "# ---- the terminal" "# ---- timing")
last=$(section "# ---- an upgrade keeps the file" "echo \"phrase-check:")
if [ "$(count "$developer" 'ok "|expect "|nowords |refused ')" -ge 18 ] && printf '%s\n' "$developer" | grep -q -F 'raw request on the report socket is served the same phrase, by SO_PEERCRED' && printf '%s\n' "$developer" | grep -q -F 'another account has a phrase of its own'; then
	pass "the developer section has the cases of the account's own phrase, the raw request by SO_PEERCRED, another account's and root's, the fields no request may carry, a megabyte and the logs"
else
	fail "the developer section is short: $(count "$developer" 'ok "|expect "|nowords |refused ') cases"
fi
if printf '%s\n' "$sessions" | grep -q -F 'for kind in agent script nested child' && printf '%s\n' "$sessions" | grep -q -F 'as_kind root' && printf '%s\n' "$sessions" | grep -q -F 'after every refusal the developer is given the same phrase'; then
	pass "the sessions section refuses an agent, an install script, a script the agent starts, a child of its shell and root inside, and the developer's own is judged beside them"
else
	fail "the sessions section lacks a kind of session or the developer's own case"
fi
if printf '%s\n' "$service" | grep -q -F 'an account a person logs in to' && [ "$(count "$service" '^runuser ')" -ge 2 ]; then pass "the service section asks as a service's account and as nobody"; else fail "the service section"; fi
if printf '%s\n' "$rotation" | grep -q -F 'SUDO_UID="$UID1"' && printf '%s\n' "$rotation" | grep -q -F 'env -u SUDO_UID' && printf '%s\n' "$rotation" | grep -q -F 'will not ask for your password' && printf '%s\n' "$rotation" | grep -q -F 'the next ask is given the new phrase, with no restart'; then
	pass "the rotation section rotates by SUDO_UID and without it, from an agent and from root inside a session, and looks for the next ask's words"
else
	fail "the rotation section"
fi
if printf '%s\n' "$terminal" | grep -q -F 'canaries on' && printf '%s\n' "$terminal" | grep -q -F 'prints the phrase as its first line'; then pass "the terminal section runs guard canaries on and looks for the phrase first"; else fail "the terminal section"; fi
if printf '%s\n' "$last" | grep -q -F 'an upgrade leaves the phrase file byte for byte as it was' && printf '%s\n' "$last" | grep -q -F 'uninstall leaves no phrase file'; then pass "the last section keeps the file at an upgrade and finds none after uninstall"; else fail "the last section"; fi
grep -q -F 'recorded: 100 asks' "$script" && pass "the timing is recorded and not judged" || fail "no recorded timing"
grep -q -F 'Each case fails against the build before' "$script" && pass "the check says each case fails against the build before" || fail "the check does not say each case fails against the build before"
grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$script" && pass "the check says where it has run" || fail "the check does not say where it has run"
if grep -q -F 'busproxy-check.sh' "$script" && grep -q -F 'From a session: ' "$bus" && grep -q -F '"app_name": "notify-send"' "$bus" && grep -q -F 'type your password' "$bus"; then
	pass "the check names busproxy-check.sh, which holds the marked summary, the program's name and the look-alike summary through a real session bus"
else
	fail "the notification cases are not where the check says"
fi
if grep -q -F 'Each case fails against the build' "$bus" || grep -q -F 'fails against the build' "$bus"; then pass "the extension says each case fails against the build before"; else fail "the extension does not say it"; fi

# 6. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	# words FILE FROM PHRASE...: each PHRASE in FILE and in FROM.
	w_file=$root/$1
	w_from=$2
	shift 2
	for phrase in "$@"; do
		if grep -q -F -- "$phrase" "$w_file" && grep -q -F -- "$phrase" "$w_from"; then
			pass "in $(basename "$w_from") and in $(basename "$w_file"): $phrase"
		else
			fail "not in both $(basename "$w_from") and $(basename "$w_file"): $phrase"
		fi
	done
}
words crates/control/src/phrase.rs "$script" "outside every agent session" "an account a person logs in to"
words crates/guard/src/phrase.rs "$script" "will not ask for your password" "Your new Guard phrase: "
words crates/guard/src/admin.rs "$script" "does not change its guards from inside an agent session" "Guard asks for your password"
words crates/linux-client/src/busproxy/filter.rs "$bus" "From a session: "
words packaging/linux/guard-setup.sh "$script" "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
if grep -q -F 'pub const MAX_REQUEST: usize = 4096;' "$root/crates/control/src/protocol.rs" && grep -q -F 'a request is at most {MAX_REQUEST} bytes' "$root/crates/linux-client/src/report.rs" && grep -q -F 'at most 4096 bytes' "$script"; then pass "the request's bound the check sends past is the protocol's and the report socket's, said as the daemon says it"; else fail "the bound is not the protocol's"; fi
if grep -q -F 'SUDO_UID' "$root/crates/guard/src/phrase.rs" && grep -q -F 'env SUDO_UID=' "$script"; then pass "rotation names the account by SUDO_UID, as guard phrase --rotate reads it on Linux"; else fail "the account is not named as the product reads it"; fi
if grep -q -F '"/etc/guard-linux/phrases"' "$root/crates/control/src/lib.rs" && grep -q -F 'FILE=/etc/guard-linux/phrases' "$script" && grep -q -F '"/run/guard/guardd.sock"' "$root/crates/control/src/lib.rs" && grep -q -F 'SOCKET=/run/guard/guardd.sock' "$script"; then pass "the file and the report socket are where the product puts them"; else fail "the check names another file or socket than the product's"; fi
if grep -q -F '.phrases.lock' "$root/crates/control/src/phrase/store.rs" && grep -q -F 'LOCK=/etc/guard-linux/.phrases.lock' "$script"; then pass "the hold the check looks for after uninstall is the one the product makes"; else fail "the hold is not the product's"; fi
if grep -q -F 'report socket at' "$root/crates/linux-client/src/daemon.rs"; then pass "the line the check waits for, the report socket, is the daemon's"; else fail "the daemon says no report socket line"; fi
if grep -q -F 'to_string()' "$helper" 2> /dev/null || true; then :; fi
# No em or en dash, in the check, the extension or this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$bus" "$here/test-phrase-check.sh"; then fail "a dash in the check, its extension or its test"; else pass "no em or en dash in the check, its extension or its test"; fi

echo "test-phrase-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
