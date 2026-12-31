#!/bin/sh
# Host test of report-hold.py and of the case of cli-check.sh that runs it,
# with no VM, no root and no guardd-linux: the helper against a stand-in daemon
# that refuses past four places, and one that never refuses; and the functions
# the case judges by, taken out of the check and run over synthetic output,
# where each mutant of them must fail.
#
# Usage: sh scripts/linux/test-report-hold.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
check=$here/cli-check.sh
helper=$here/report-hold.py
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
command -v python3 > /dev/null || {
	echo "FAIL: no python3 on this host"
	exit 1
}
T=$(mktemp -d /tmp/trh.XXXXXX) || exit 1
cleanup() {
	rm -f "$T"/*
	rmdir "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if sh -n "$check"; then pass "sh -n cli-check.sh"; else fail "sh -n cli-check.sh"; fi

# ---- the helper ----
cat > "$T/daemon.py" << 'PY'
import json, os, socket, sys, threading
path, places = sys.argv[1], int(sys.argv[2])
lock, held, most = threading.Lock(), 0, 0
def client(c):
    global held
    c.settimeout(0.5)
    try:
        c.recv(100)
    except OSError:
        pass
    with lock:
        held -= 1
    c.close()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(64)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    with lock:
        full = held >= places
        held += 0 if full else 1
        if held > most:
            most = held
            print("most", most, flush=True)
    if full:
        c.sendall((json.dumps({"v": 1, "reply": {"error": {"error": f"too many clients of this session ({places})"}}}) + "\n").encode())
        c.close()
    else:
        threading.Thread(target=client, args=(c,), daemon=True).start()
PY
# hold PLACES: the helper's words against a daemon of so many places.
hold() {
	python3 "$T/daemon.py" "$T/s$1" "$1" > "$T/daemon$1.txt" 2>&1 &
	h_pid=$!
	h_i=0
	while [ "$h_i" -lt 100 ] && ! grep -q ready "$T/daemon$1.txt"; do
		sleep 0.1
		h_i=$((h_i + 1))
	done
	python3 "$helper" "$T/s$1" 2 6 > "$T/hold$1.txt" 2>&1
	kill "$h_pid"
	wait "$h_pid" 2> /dev/null
}
hold 4
if [ "$(sed -n 1p "$T/hold4.txt")" = holding ] && [ "$(grep -c '^holding$' "$T/hold4.txt")" = 1 ]; then pass "refused a place, it says once that it is holding"; else fail "past the places: $(cat "$T/hold4.txt")"; fi
if grep -q '^refused [0-9]*: too many clients of this session (4)$' "$T/hold4.txt"; then pass "and at the end how often, and why"; else fail "no count: $(cat "$T/hold4.txt")"; fi
if grep -q '^most 4$' "$T/daemon4.txt"; then pass "having held every place there was"; else fail "it held no more than: $(tail -n 1 "$T/daemon4.txt")"; fi
hold 99
if grep -q '^most 6$' "$T/daemon99.txt" && [ ! -s "$T/hold99.txt" ]; then pass "never refused, it holds all it was told to and does not say it is held back"; else fail "with room: $(cat "$T/hold99.txt")"; fi

# ---- the functions the case judges by ----
awk '/^has\(\)/ || /^holding\(\)/ || /^answered\(\)/ || /^as_script\(\)/ || /^all_one_share\(\)/' "$check" > "$T/judge.sh"
if [ "$(grep -c '' "$T/judge.sh")" = 5 ]; then pass "the five functions are found in cli-check.sh"; else fail "found: $(cat "$T/judge.sh")"; fi
S="too many clients of this session (4)"
printf 'holding\nholding\nrefused 30: %s\nrefused 9: %s\n' "$S" "$S" > "$T/one.txt"
printf 'holding\nrefused 30: %s\nrefused 2: too many clients of this account'"'"'s sessions (16)\n' "$S" > "$T/apart.txt"
printf 'holding\n' > "$T/none.txt"
printf 'Guard is running and enforcing (guardd-linux pid 7, started\n' > "$T/yes.txt"
printf 'guard: guardd-linux is running but refused to answer: %s\nTry again in a moment.\n' "$S" > "$T/no.txt"
printf 'Guard is running and enforcing (guardd-linux pid 7, started\nguard: guardd-linux is running but refused to answer: %s\n' "$S" > "$T/both.txt"
: > "$T/empty.txt"
W="This command runs inside a session started by"
{ cat "$T/yes.txt"; printf "%s a package's install script (9.1), so it is shown only\n" "$W"; } > "$T/script.txt"
{ cat "$T/yes.txt"; printf '%s Claude Code (8.1), so it is shown only\n' "$W"; } > "$T/agent.txt"
# judged FILE: whether the functions in FILE judge every sample as they should.
judged() (
	. "$1"
	[ "$(holding "$T/one.txt")" = 2 ] && [ "$(holding "$T/empty.txt")" = 0 ] &&
		all_one_share "$T/one.txt" && ! all_one_share "$T/apart.txt" && ! all_one_share "$T/none.txt" &&
		answered "$T/yes.txt" && ! answered "$T/no.txt" && ! answered "$T/both.txt" && ! answered "$T/empty.txt" &&
		as_script "$T/script.txt" && ! as_script "$T/agent.txt" && ! as_script "$T/yes.txt"
)
if judged "$T/judge.sh"; then pass "they judge each sample as they should"; else fail "a sample is judged wrongly"; fi
# mutant NAME SED: the functions with SED's change judge some sample wrongly.
mutant() {
	sed "$2" "$T/judge.sh" > "$T/mutant.sh"
	if cmp -s "$T/judge.sh" "$T/mutant.sh"; then
		fail "mutant $1 changes nothing"
	elif judged "$T/mutant.sh"; then
		fail "mutant $1 is not caught"
	else
		pass "mutant $1 is caught"
	fi
}
mutant "that counts any line as holding" "s/'^holding\$'/''/"
mutant "that takes a refusal for an answer" 's/ && ! has "$1" "refused to answer"//'
mutant "that asks for no answer" '/^answered/s/has "$1" "Guard is running[^"]*" && //'
mutant "that takes any session for a script's" "/^as_script/s/ a package's install script (//"
mutant "that takes refusals by another share" '/^all_one_share/s/ && ! grep.*; }/; }/'
mutant "that takes no refusal for one share" '/^all_one_share/s/{ has[^&]*&& /{ /'

# ---- the words, in the product's own source ----
# said FILE TEXT: the source says it so.
said() { if grep -q -F "$2" "$root/$1"; then pass "$1 says: $2"; else fail "$1 does not say: $2"; fi; }
said crates/control/src/places.rs 'too many clients of this session ({PER_SESSION})'
said crates/control/src/places.rs "too many clients of this account's sessions ({SESSIONS_PER_ACCOUNT})"
said crates/guard/src/answer.rs 'is running but refused to answer: '
said crates/guard/src/main.rs 'This command runs inside a session started by '
said crates/model/src/lib.rs "AgentKind::InstallScript => \"a package's install script\""

echo "test-report-hold: $passes passed, $fails failed"
[ "$fails" = 0 ]
