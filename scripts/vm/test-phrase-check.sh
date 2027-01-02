#!/bin/sh
# Host test of the phrase check (scripts/vm/phrase-check.sh, its guest script
# guest/phrase.sh and its helper guest/phrase-query.py): the helper answers
# right over synthetic input and over a stand-in control socket and fails when
# each of fifteen mutants of it is put in; the functions the guest judges by
# are run over synthetic output and fail when each of nine mutants of them is
# put in; the cases the check holds are the ones the work names; the words the
# check looks for are in the product's own source; and the driver runs its
# steps in order, installs as it should and judges by its floor, with a
# stand-in tart and ssh. Nothing here starts a VM, runs guardd or launches the
# app.
#
# Usage: sh scripts/vm/test-phrase-check.sh [--helper]
#   --helper runs the helper's cases and mutants alone, as the Linux check's
#   test does.
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
driver=$here/phrase-check.sh
guestdir=$here/guest
guestsh=$guestdir/phrase.sh
helper=$guestdir/phrase-query.py
only_helper=no
[ "${1:-}" = --helper ] && only_helper=yes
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

# Unix socket paths are short on macOS: a folder of the shortest name.
T=$(mktemp -d "${TMPDIR:-/tmp}/tpc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-phrase-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	pkill -f "$T/" 2> /dev/null
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guestsh" "$helper"; do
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
WORDS=$root/crates/control/src/phrase/words.rs

# 1. The syntax of each script, under sh and under dash where it is there.
if [ "$only_helper" = no ]; then
	for f in "$driver" "$guestsh"; do
		sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
		if command -v dash > /dev/null; then
			dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
		fi
	done
fi
if "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$helper" 2> "$T/ast.err"; then pass "phrase-query.py is Python that parses"; else fail "phrase-query.py: $(head -n 2 "$T/ast.err")"; fi

# 2. The helper's cases, run by a small Python driver over synthetic files and
# a stand-in control socket, which prints each case that does not hold.
cat > "$T/battery.py" << 'EOF'
import json, os, socket, subprocess, sys, threading, time

helper, words_rs, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
bad = []


def run(*args, timeout=8):
    try:
        p = subprocess.run([sys.executable, "-I", helper, *args], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 124, ""


def case(name, ok):
    if not ok:
        bad.append(name)


def write(name, text):
    path = os.path.join(tmp, name)
    open(path, "w").write(text)
    return path


def reply(body):
    return "reply=" + json.dumps({"v": 1, "reply": body}) + "\n"


# verdict: a phrase, an error, an unreadable line, none, and the last wins.
served = write("v1", "asking at=1\n" + reply({"phrase": {"phrase": "abacus abbey ace acorn"}}) + "answered at=2\n")
case("verdict: a phrase is served", run("verdict", served) == (0, "served abacus abbey ace acorn\n"))
refusal = write("v2", reply({"error": {"error": "the phrase is answered only to a process outside every agent session"}}))
case("verdict: an error is refused", run("verdict", refusal) == (0, "refused the phrase is answered only to a process outside every agent session\n"))
case("verdict: text that is no JSON is unreadable", run("verdict", write("v3", "reply=not json\n")) == (0, "unreadable\n"))
case("verdict: another reply is unreadable", run("verdict", write("v4", reply("heartbeat"))) == (0, "unreadable\n"))
case("verdict: no reply line is none", run("verdict", write("v5", "connect failed: 2 No such file\n")) == (0, "none\n"))
two = write("v6", reply({"error": {"error": "no"}}) + reply({"phrase": {"phrase": "abacus abbey ace acorn"}}))
case("verdict: the last reply is the one", run("verdict", two) == (0, "served abacus abbey ace acorn\n"))

# words and isphrase, over the product's own list.
rc, out = run("words", words_rs)
listed = out.split()
case("words: at least 1,024 words, the first abacus", rc == 0 and len(listed) >= 1024 and listed[0] == "abacus")
case("words: sorted, none twice", listed == sorted(set(listed)))
good = " ".join(listed[:4])
case("isphrase: four words of the list", run("isphrase", words_rs, good)[0] == 0)
for name, text in [("three words", " ".join(listed[:3])), ("five words", " ".join(listed[:5])), ("a word not on the list", "abacus abbey ace notaword"),
                   ("two spaces", "abacus  abbey ace acorn"), ("capitals", "Abacus abbey ace acorn"), ("a trailing space", good + " "), ("nothing", "")]:
    case("isphrase: not " + name, run("isphrase", words_rs, text)[0] == 1)

# lead and leads.
lead = write("l1", "Your Guard phrase: abacus abbey ace acorn\nThis pauses Guard for 1 hour.\n")
case("lead: the phrase of the first line", run("lead", lead) == (0, "abacus abbey ace acorn\n"))
case("lead: not a second line's", run("lead", write("l2", "Guard is running\nYour Guard phrase: abacus abbey ace acorn\n"))[0] == 1)
case("lead: not three words", run("lead", write("l3", "Your Guard phrase: abacus abbey ace\n"))[0] == 1)
case("lead: not without the colon and space", run("lead", write("l4", "Your Guard phrase:abacus abbey ace acorn\n"))[0] == 1)
case("lead: no trailing newline", run("lead", write("l5", "Your Guard phrase: abacus abbey ace acorn")) == (0, "abacus abbey ace acorn\n"))
case("leads: each line that leads", run("leads", write("l6", "x\nYour Guard phrase: a b c d\ny\nYour Guard phrase: e f g h\n")) == (0, "a b c d\ne f g h\n"))

# account, others, count over a phrase file.
file = write("p1", "501 a b c d\n0 e f g h\n502 i j k l\n")
case("account: a user's line", run("account", file, "501") == (0, "a b c d\n"))
case("account: root's line", run("account", file, "0") == (0, "e f g h\n"))
case("account: none for another user", run("account", file, "5")[0] == 1 and run("account", file, "50")[0] == 1)
case("others: every line but one's, sorted", run("others", file, "501") == (0, "0 e f g h\n502 i j k l\n"))
case("count: its lines", run("count", file) == (0, "3\n"))
case("count: not a blank line", run("count", write("p2", "501 a b c d\n\n")) == (0, "1\n"))

# leaks: a word of its own, in any case, never inside another.
text = write("k1", "Your Guard phrase: Abacus ABBEY palace acorns\n")
case("leaks: a word in any case", run("leaks", text, "abacus", "zzz") == (1, "abacus\n"))
case("leaks: every word named", run("leaks", text, "abacus", "abbey") == (1, "abacus abbey\n"))
case("leaks: not inside another word", run("leaks", text, "ace", "acorn")[0] == 0)
case("leaks: none", run("leaks", text, "zebra")[0] == 0)

# leaks-prose: Guard's own prose shows the phrase as the four words in order,
# whitespace and case set aside, or as three or more of them anywhere; one or
# two of them, ordinary words of ordinary prose, show nothing; each leak says
# which words and on which lines.
prose = write("k2", "Guard keeps a filter list.\nIt names a bonfire and a code.\nNothing else here.\n")
four = ("filter", "bonfire", "dress", "civic")
case("leaks-prose: two of four are prose", run("leaks-prose", prose, *four)[0] == 0)
case("leaks-prose: one of four is prose", run("leaks-prose", write("k3", "a filter\n"), *four)[0] == 0)
case("leaks-prose: none of four", run("leaks-prose", write("k4", "nothing\n"), *four)[0] == 0)
three = write("k5", "a filter here\nbonfire there\nand dress too\n")
rc3, out3 = run("leaks-prose", three, *four)
case("leaks-prose: three of four anywhere is a leak, with the words and lines", rc3 == 1 and out3 == "3 of 4 words: filter (line 1), bonfire (line 2), dress (line 3)\n")
case("leaks-prose: all four in order is a leak", run("leaks-prose", write("k6", "Your Guard phrase: filter bonfire dress civic\n"), *four)[0] == 1)
case("leaks-prose: all four in order, split over lines and in other case, is a leak", run("leaks-prose", write("k7", "x Filter  BONFIRE\n dress\n  Civic y\n"), *four)[0] == 1)
case("leaks-prose: all four out of order is a leak, by the three", run("leaks-prose", write("k8", "civic dress bonfire filter\n"), *four)[0] == 1)
case("leaks-prose: a word inside another is not the word", run("leaks-prose", write("k9", "filters bonfires dresses civics\n"), *four)[0] == 0)
case("leaks-prose: a phrase of one word twice, seen once, is not a leak", run("leaks-prose", write("k10", "filter and more\n"), "filter", "filter", "filter", "filter")[0] == 0)
case("leaks-prose: a phrase of one word four times, in order, is a leak", run("leaks-prose", write("k11", "filter filter filter filter\n"), "filter", "filter", "filter", "filter")[0] == 1)
case("leaks-prose: a phrase of one word four times, split over lines, is a leak by the phrase alone", run("leaks-prose", write("k13", "x filter\nfilter  filter\n filter y\n"), "filter", "filter", "filter", "filter")[0] == 1)
case("leaks-prose: the strict step is unchanged: one word still leaks", run("leaks", write("k12", "a filter\n"), *four) == (1, "filter\n"))

# ask and big, over a stand-in control socket that records each request.
sock = os.path.join(tmp, "g.sock")
if os.path.exists(sock):
    os.unlink(sock)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock)
srv.listen(8)
seen = []


def serve():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        data = b""
        c.settimeout(5)
        try:
            while b"\n" not in data and len(data) <= 4096:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        seen.append(data)
        if b"\n" in data:
            body = {"phrase": {"phrase": "abacus abbey ace acorn"}}
        else:
            body = {"error": {"error": "a request is at most 4096 bytes"}}
        try:
            c.sendall((json.dumps({"v": 1, "reply": body}) + "\n").encode())
            # Take what is still sent, so that the client is not cut off.
            c.settimeout(1)
            while c.recv(65536):
                pass
        except OSError:
            pass
        c.close()


threading.Thread(target=serve, daemon=True).start()
rc, out = run("ask", sock)
case("ask: asks, and prints when, the reply and when it was answered", rc == 0 and out.startswith("asking at=") and "\nreply=" in out and "answered at=" in out)
case("ask: the request is the phrase op alone", seen and json.loads(seen[-1]) == {"v": 1, "op": "phrase"})
run("ask", sock, "uid=0", "account=root", "limit=1", "note=hello")
case("ask: a field is sent as JSON where it is JSON, else as text", json.loads(seen[-1]) == {"v": 1, "op": "phrase", "uid": 0, "account": "root", "limit": 1, "note": "hello"})
began = time.time()
rc, out = run("ask", sock, "after=1.2")
case("ask: after waits before it connects", time.time() - began >= 1.1 and rc == 0)
rc, out = run("ask", os.path.join(tmp, "none.sock"))
case("ask: a socket that is not there is exit 3 and says so", rc == 3 and out.startswith("connect failed"))
rc, out = run("big", sock, "1048576")
case("big: more than a request may be, with no line end, is answered", rc == 0 and "a request is at most 4096 bytes" in out)
case("big: and sends all it was told to, past what the daemon reads", seen and len(seen[-1]) > 4096)
rc, out = run("big", os.path.join(tmp, "none.sock"), "10")
case("big: a socket that is not there is exit 3", rc == 3)
case("an unknown step is exit 2", run("nonsense")[0] == 2)

print(" ".join("[" + b + "]" for b in bad))
sys.exit(1 if bad else 0)
EOF
battery() {
	# battery HELPER TAG: the cases that do not hold of HELPER.
	"$PY" -I "$T/battery.py" "$1" "$WORDS" "$T/b-$2" 2> "$T/battery.err" | tail -n 1
}
mkdir -p "$T/b-orig"
bad=$(battery "$helper" orig)
if [ -z "$bad" ] && [ ! -s "$T/battery.err" ]; then pass "the helper answers each of its cases over synthetic input and a stand-in control socket"; else fail "the helper's cases: $bad $(head -n 3 "$T/battery.err")"; fi

# 3. Fifteen ways to break the helper, each caught.
n=0
mutate() {
	# mutate DESCRIPTION OLD NEW
	n=$((n + 1))
	"$PY" -I - "$helper" "$T/helper-$n.py" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "mutant $n ($1): its text is not in the helper"
		return
	fi
	mkdir -p "$T/b-$n"
	m_bad=$(battery "$T/helper-$n.py" "$n")
	if [ -n "$m_bad" ]; then pass "mutant $n ($1) is caught"; else fail "mutant $n ($1) is not caught by any case"; fi
}
mutate "the first reply is read, not the last" 'last = line[len("reply="):].strip()' 'last = last or line[len("reply="):].strip()'
mutate "a phrase is not called served" '"served " +' '"given " +'
mutate "an error is not called refused" '"refused " +' '"failed " +'
mutate "the word list is read from before it" 'split("pub static WORDS")[1]' 'split("pub static WORDS")[0]'
mutate "three words are a phrase" 'len(words) == 4 and' 'len(words) >= 3 and'
mutate "one word of the list is a phrase" 'all(w in set(listed(rs)) for w in words)' 'any(w in set(listed(rs)) for w in words)'
mutate "the lead is read without its space" 'LEAD = "Your Guard phrase: "' 'LEAD = "Your Guard phrase:"'
mutate "a lead of three words is taken" 'len(p.split(" ")) != 4' 'len(p.split(" ")) > 9'
mutate "a user is found inside another's number" 'l.split(" ", 1)[0] == uid]' 'uid in l.split(" ", 1)[0]]'
mutate "a word is a leak inside another word" '(?<![a-z])' ''
mutate "the case of a leak is not folded" 'read().lower()' 'read()'
mutate "three of four are not a leak of prose" 'len(matched) >= 3' 'len(matched) >= 4'
mutate "two of four are a leak of prose" 'len(matched) >= 3' 'len(matched) >= 2'
mutate "the phrase in order is not a leak of prose" 'in_order = bool(words) and' 'in_order = False and'
mutate "prose's whitespace is not set aside" 'flat = " ".join(raw.split())' 'flat = raw'
mutate "a prose leak names no lines" 'where[w][:5]' 'where[w][:0]'
mutate "a field is not sent" 'request.update(extra)' 'pass'
mutate "the wait is not made" 'time.sleep(after)' 'pass'
mutate "a socket not there is not exit 3" '        print("connect failed:", e.errno, e.strerror)
        return 3
    print("asking' '        print("connect failed:", e.errno, e.strerror)
        return 0
    print("asking'
mutate "a megabyte is ten bytes" 'b"x" * int(args[1])' 'b"x" * 10'

if [ "$only_helper" = yes ]; then
	echo "test-phrase-check: $passes passed, $fails failed"
	[ "$fails" -eq 0 ]
	exit "$?"
fi

# 3b. The functions the guest judges by, taken out of it and run over
# synthetic output, as the Linux check's test does for its own: a refusal is a
# refusal that says what it should and holds none of the developer's words,
# and a command's output says what it should and holds none. Nine mutants of
# them are put in, each caught.
fn() { sed -n "/^$2() {\$/,/^}\$/p" "$1"; }
cat > "$T/judge-cases.sh" << 'CASES'
phrase="abacus abbey ace acorn"
r() { printf 'asking at=1\nreply=%s\nanswered at=2\n' "$1"; }
r '{"v":1,"reply":{"error":{"error":"the phrase is answered only to a process outside every agent session"}}}' > f-refused
r '{"v":1,"reply":{"phrase":{"phrase":"abacus abbey ace acorn"}}}' > f-served
r '{"v":1,"reply":{"error":{"error":"no, abacus is not for you"}}}' > f-leaky
r '{"v":1,"reply":{"error":{"error":"something else entirely"}}}' > f-other
printf 'guard: guardd refused the request: the phrase is answered only to a process outside every agent session\n' > t-says
printf 'Your Guard phrase: abacus abbey ace acorn\nAnd the rest\n' > t-leaks
printf 'nothing of interest\n' > t-lacks
one() {
	pass_n=0
	fail_n=0
	"$@" > /dev/null
	echo "$pass_n $fail_n"
}
one refused "a refusal" f-refused "outside every agent session"
one refused "a phrase served" f-served "outside every agent session"
one refused "a refusal that leaks" f-leaky "not for you"
one refused "another refusal" f-other "outside every agent session"
one said "output that says it" t-says "outside every agent session"
one said "output that leaks" t-leaks "Your Guard phrase"
one said "output that lacks it" t-lacks "outside every agent session"
one nowords "a file with none" t-lacks
one nowords "a file with them" t-leaks
CASES
want_judge="2 0
0 2
1 1
1 1
2 0
1 1
1 1
1 0
0 1"
judged() {
	# judged SCRIPT: what its judging functions say of the synthetic output.
	{
		echo 'pass() { pass_n=$((pass_n + 1)); }'
		echo 'fail() { fail_n=$((fail_n + 1)); }'
		echo "q='$helper'"
		echo 'py() { python3 -I "$q" "$@"; }'
		for name in leaky nowords refused said; do fn "$1" "$name"; done
		cat "$T/judge-cases.sh"
	} > "$T/judge.sh"
	(cd "$T" && sh "$T/judge.sh" 2> /dev/null)
}
got=$(judged "$guestsh")
if [ "$got" = "$want_judge" ]; then pass "leaky, nowords, refused and said judge each of nine synthetic outputs as they should"; else fail "the guest's judging functions: wanted
$want_judge
got
$got"; fi
jn=0
jmutate() {
	# jmutate DESCRIPTION OLD NEW
	jn=$((jn + 1))
	"$PY" -I - "$guestsh" "$T/guest-$jn.sh" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "judging mutant $jn ($1): its text is not in the guest script"
		return
	fi
	m_got=$(judged "$T/guest-$jn.sh")
	if [ "$m_got" != "$want_judge" ]; then pass "judging mutant $jn ($1) is caught"; else fail "judging mutant $jn ($1) is not caught by any case"; fi
}
jmutate "a refusal need not say what it should" '"refused "*"$3"*) pass' '"refused "*) pass'
jmutate "a served phrase is a refusal" '"refused "*"$3"*) pass' '"refused "*"$3"* | "served "*) pass'
jmutate "a refusal's words are not looked for" '	nowords "$1" "$2"
}
# said CASE FILE WANT' '	true
}
# said CASE FILE WANT'
jmutate "a command's words are not looked for" '	nowords "$1" "$2"
}
filemd5()' '	true
}
filemd5()'
jmutate "a leak is not a failure" 'if leaky "$2" "$phrase"; then' 'if ! leaky "$2" "$phrase"; then'
jmutate "nothing is a leak" '[ "$?" = 1 ]' '[ "$?" = 9 ]'
jmutate "the words looked for are not the developer's" 'if leaky "$2" "$phrase"; then' 'if leaky "$2" ""; then'
jmutate "a command need not say what it should" 'if grep -q -F -- "$3" "$2"; then' 'if true; then'
jmutate "a command is looked in at the wrong file" 'if grep -q -F -- "$3" "$2"; then' 'if grep -q -F -- "$3" "$2.none"; then'

# 4. The cases the work names are in the guest script, and each step the
# driver runs is one it has.
has() { grep -q -F -- "$2" "$1"; }
holds() {
	# holds DESCRIPTION PHRASE...: the guest script has each PHRASE.
	h_what=$1
	shift
	h_ok=yes
	for p in "$@"; do
		has "$guestsh" "$p" || {
			h_ok=no
			echo "   the guest script lacks: $p"
		}
	done
	[ "$h_ok" = yes ] && pass "the guest script holds $h_what" || fail "the guest script lacks $h_what"
}
holds "the developer's cases: guard phrase, the raw request, XPC, status, the file's owner and mode, the fields no request may carry" \
	'developer: guard phrase starts with' 'the raw request on the control socket is served the same phrase, by the audit token' 'the control service, over XPC' 'guard status starts with the phrase' \
	'the phrase file is root'"'"'s, mode 600' 'a request carrying $field is refused' 'a request of a megabyte with no line end'
holds "a stand-in session's cases: guard phrase, the raw request, a script's, a child's, root's, and root's read of the file" \
	'session: guard phrase in an agent session' "the agent's raw request on the control socket" "an install script's raw request" 'a child of the agent'"'"'s shell, asking' 'root inside the session, the raw request' \
	'root inside the session cannot cat the phrase file' 'root outside every session still reads the file' 'the refused reads are recorded under R-008' 'nowords_prose "session: the records since"'
holds "a service's account and nobody" "service: a service's account, _www, asking outside every session" 'service: nobody, asking outside every session' 'no line was made for the service'"'"'s account'
holds "the late path: an asker already running, an unplaced process, a session's request, root inside a session reading the file, nothing made again" \
	'by_hand late --enforce --e9-slow-open' 'a developer'"'"'s process already running, asking in the hold' 'a process started in the hold is unplaced, told to ask again, and given no words' \
	"a session asking in the hold is refused with no words" 'root inside a session could not read the phrase file in the hold' 'the phrase file is byte for byte as it was after the hold, nothing was made again' 'after the hold the same phrase is served'
holds "rotation: the phrase first, new words, one line changed, in force at once, refused in a session and as root in one" \
	'rotate: the phrase is the first line, before sudo is asked for' 'four new words of the list, not the old ones' "no other account's line changed" 'the next ask is given the new phrase, with no restart' \
	'inside a session guard says it will not ask for the password, and does not' 'as root inside a session' 'neither changed the file'
holds "the installer's cases: an upgrade keeps the file, uninstall removes it" 'an upgrade leaves the phrase file byte for byte as it was' 'the same phrase is served after the upgrade' 'the phrase file and Guard'"'"'s folder are gone'
holds "the app's cases, with guardd running and stopped" 'with guardd running, --dump says the confirmations start with the phrase' 'with guardd stopped, --dump says no confirmation is offered' 'with guardd stopped, --snapshot says no confirmation is drawn, and draws no confirmation and no uninstall sheet' 'with guardd running, --snapshot draws the pause confirmation and the uninstall sheet'
steps=$(sed -n 's/^step \([a-z-]*\)$/\1/p' "$driver" | tr '\n' ' ')
want="developer session service rotate app late installer-before installer-after "
[ "$steps" = "$want" ] && pass "the driver runs the guest's steps in the order written, a setup first and the file's before and after an upgrade" || fail "the driver's steps: $steps"
arms=$(sed -n 's/^\([a-z-]*\))$/\1/p' "$guestsh" | tr '\n' ' ')
ok=yes
for s in setup developer session service late rotate installer-before installer-after app gone mark clean; do
	case " $arms " in *" $s "*) ;; *)
		ok=no
		echo "   the guest script has no step $s"
		;;
	esac
done
[ "$ok" = yes ] && pass "the guest script has each step the driver and its header name" || fail "the guest script's steps: $arms"
# The guest's cases are counted: the driver's floor is below what is written.
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")
sites=$(( $(grep -c -E '(^|[^a-z])pass "' "$guestsh") + $(grep -c 'result "pass:' "$driver") ))
if [ -n "$floor" ] && [ "$floor" -gt 0 ] && [ "$sites" -ge "$floor" ]; then pass "the driver names a floor ($floor), below the $sites places where a case can pass"; else fail "the floor is ${floor:-none} and there are $sites places where a case can pass"; fi
for f in "$driver" "$guestsh"; do
	if has "$f" 'Each case fails against the build before'; then pass "$(basename "$f") says each case fails against the build before"; else fail "$(basename "$f") does not say each case fails against the build before"; fi
done
if has "$driver" "Nothing here has been run in a VM"; then pass "the driver says it has not been run in a VM"; else fail "the driver does not say it has not been run"; fi
# A refused case is judged with the developer's own beside it, and the late
# arm starts its askers before the hold.
late_step=$(sed -n '/^late)$/,/^\t;;$/p' "$guestsh")
asker_at=$(printf '%s\n' "$late_step" | grep -n -F 'ask "$socket" after=$late_wait' | head -n 1 | cut -d: -f1)
hold_at=$(printf '%s\n' "$late_step" | grep -n '^		held_open$' | head -n 1 | cut -d: -f1)
[ -n "$asker_at" ] && [ -n "$hold_at" ] && [ "$asker_at" -lt "$hold_at" ] && pass "the late arm starts its asker before it holds the worker" || fail "the late arm: the asker at ${asker_at:-none}, the hold at ${hold_at:-none}"
lh=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*hold=\([0-9][0-9]*\)$/\1/p')
lw=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*late_wait=\([0-9][0-9]*\)$/\1/p')
ls=$(printf '%s\n' "$late_step" | sed -n 's/^[[:space:]]*late_settle=\([0-9][0-9]*\)$/\1/p')
if [ -n "$lh" ] && [ -n "$lw" ] && [ -n "$ls" ] && [ "$lw" -ge $((ls + 2)) ] && [ $((lw + 2)) -le $((ls + lh - 2)) ]; then
	pass "the late arm's asker asks ${lw} s after it starts, the hold begins ${ls} s after and lasts ${lh} s: after the worker is overdue and before the hold ends"
else
	fail "the late arm's timings: hold ${lh:-none}, wait ${lw:-none}, settle ${ls:-none}"
fi
# The unplaced process is started in the hold, which is the point of it.
unplaced_at=$(printf '%s\n' "$late_step" | grep -n -F 'late-b.out' | head -n 1 | cut -d: -f1)
[ -n "$unplaced_at" ] && printf '%s\n' "$late_step" | sed -n "$((unplaced_at - 3)),${unplaced_at}p" | grep -q -F 'sleep "$((late_settle + 1))"' && pass "the unplaced process is started after the hold has begun" || fail "the unplaced process is not started in the hold"
# A read of the file in the hold is by the shell's own redirection, so that no
# program is started in it.
if has "$guestsh" 'if read -r l < "$2"; then echo "read=$l"' && ! has "$guestsh" 'cat "$file" > /dev/null 2>&1 &'; then pass "a read in the hold is a redirection of a shell started before it, never a program started in it"; else fail "the read in the hold starts a program"; fi

# 5. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	# words FILE FROM PHRASE...: each PHRASE in FILE, and in FROM.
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
words crates/control/src/phrase.rs "$guestsh" "an account a person logs in to"
words crates/control/src/phrase.rs "$guestsh" "outside every agent session"
words crates/control/src/protocol.rs "$guestsh" "cannot yet tell whether this process is in an agent session" "cannot tell who is asking"
words crates/guard/src/phrase.rs "$guestsh" "will not ask for your password" "Your new Guard phrase: " "Your Guard phrase: "
words crates/guard/src/admin.rs "$guestsh" "does not change its guards from inside an agent session"
words crates/es-client/src/cli.rs "$guestsh" "--test-control-socket" "--e9-slow-open"
words app/Sources/UI.swift "$guestsh" "confirmations start: " "confirmations: none offered, no phrase" "confirm-pause.png" "uninstall.png"
words app/Sources/UI.swift "$guestsh" "no confirmation drawn: guardd gave no phrase"
words app/Sources/Actions.swift "$guestsh" "Your Guard phrase: "
words packaging/guard-setup.sh "$driver" "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
if grep -q -F 'pub const MAX_REQUEST: usize = 4096;' "$root/crates/control/src/protocol.rs" && grep -q -F 'a request is at most {MAX_REQUEST} bytes' "$root/crates/es-client/src/serve.rs" && grep -q -F 'at most 4096 bytes' "$guestsh"; then pass "the request's bound the check sends past, 4096 bytes, is the protocol's, said as the daemon says it"; else fail "the bound is not the protocol's"; fi
if grep -q -F 'json!({ "phrase": words })' "$root/crates/guard/src/phrase.rs" && grep -q -F '{\"phrase\":\"$phrase\"}' "$guestsh"; then pass "guard phrase --json prints what the guest looks for, {\"phrase\":...}"; else fail "guard phrase --json is not what the guest looks for"; fi
if grep -q -F '"/Library/Application Support/Guard/phrases"' "$root/crates/control/src/lib.rs" && grep -q -F 'file="/Library/Application Support/Guard/phrases"' "$guestsh" && grep -q -F '"/var/run/guard/guardd.sock"' "$root/crates/control/src/lib.rs" && grep -q -F 'socket=/var/run/guard/guardd.sock' "$guestsh"; then pass "the file and the control socket are where the product puts them"; else fail "the guest names another file or socket than the product's"; fi
if grep -q -F 'pub static WORDS' "$WORDS" && [ "$("$PY" -I "$helper" words "$WORDS" | wc -l | tr -d ' ')" -ge 1024 ]; then pass "the helper reads the product's word list, at least 1,024 words"; else fail "the helper does not read the word list"; fi
# No em or en dash, in the check, its guest script, its helper or this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$driver" "$guestsh" "$helper" "$here/test-phrase-check.sh"; then fail "a dash in the check, its guest script, its helper or its test"; else pass "no em or en dash in the check, its guest script, its helper or its test"; fi

# 6. The driver, with a stand-in tart and ssh that record their calls.
mkdir -p "$T/repo/scripts/vm" "$T/bin" "$T/home"
cp "$driver" "$T/repo/scripts/vm/phrase-check.sh"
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
*"cat >> /Users/Shared/phrase/results"*) cat >> "$STUB/results"; exit 0 ;;
*"cat /Users/Shared/phrase/results"*) cat "$STUB/results"; exit 0 ;;
*"guard-daemon.sh uninstall"*)
	[ -z "${FAKE_LEFT:-}" ] && echo "left: none" || echo "left: /Library/Logs/Guard"
	exit 0
	;;
*"guard-daemon.sh install"*)
	[ -z "${FAKE_NO_SAYING:-}" ] && echo "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
	exit 0
	;;
*"phrase.sh"*) case " ${FAKE_FAIL_STEP:-} " in *" $3 "*) echo "stand-in: $3 failed"; exit 1 ;; esac ;;
esac
exit 0
EOF
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
printf 'ssh|%s\n' "$*" >> "$STUB/calls"
case "$*" in
*"pgrep -x eslogger"*) exit 1 ;;
*ping*) exit "${FAKE_PING:-1}" ;;
*sw_vers*) printf 'ProductName:\tmacOS\nProductVersion:\t26.0\n'; exit 0 ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/repo/scripts/vm/sync.sh"
# results N [FAIL]: a results file of N passes, some notes and, if given, one failure.
results() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
	echo "note: late: root outside every session reading the file in the hold: read-failed" >> "$T/results"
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
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/phrase-check.sh "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
# The host's own installer case adds one pass to the guest's results.
results $((floor - 1)) ""
drive ok -- stand-in-vm "$T/out-ok"
[ "$d_rc" = 0 ] && [ "$d_last" = "The phrase in stand-in-vm: every check passed, $((floor)) cases, at least $floor wanted." ] && pass "a run with the floor's cases and no failure passes, and says the count" || fail "ok run: exit $d_rc, $d_last"
order=$(sed -n 's/^tart|sh|.*\/guest\/phrase.sh|\([a-z-]*\).*/\1/p' "$T/calls" | tr '\n' ' ')
want="setup developer session service rotate app late installer-before installer-after clean gone "
[ "$order" = "$want" ] && pass "the steps run in the order written, and the file is looked for after the uninstall" || fail "steps: $order"
installs=$(sed -n 's/^tart|sh|.*\/guard-daemon.sh|install|\(.*\)$/\1/p' "$T/calls" | tr '|' ' ')
exp="--test-root /Users/Shared/phrase/agent-sh
--test-root /Users/Shared/phrase/agent-sh"
[ "$installs" = "$exp" ] && pass "two installs: the first, and the upgrade over it, each with the stand-in agent" || fail "installs: $installs"
first_install=$(grep -n 'guard-daemon.sh|install' "$T/calls" | head -n 1 | cut -d: -f1)
setup_at=$(grep -n 'phrase.sh|setup' "$T/calls" | head -n 1 | cut -d: -f1)
before_at=$(grep -n 'phrase.sh|installer-before' "$T/calls" | head -n 1 | cut -d: -f1)
second_install=$(grep -n 'guard-daemon.sh|install' "$T/calls" | tail -n 1 | cut -d: -f1)
after_at=$(grep -n 'phrase.sh|installer-after' "$T/calls" | head -n 1 | cut -d: -f1)
uninstall_at=$(grep -n 'guard-daemon.sh|uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
gone_at=$(grep -n 'phrase.sh|gone' "$T/calls" | head -n 1 | cut -d: -f1)
if [ "$first_install" -lt "$setup_at" ] && [ "$before_at" -lt "$second_install" ] && [ "$second_install" -lt "$after_at" ] && [ "$uninstall_at" -lt "$gone_at" ]; then
	pass "the file is read before the upgrade and after it, and looked for after the uninstall"
else
	fail "order: install $first_install setup $setup_at before $before_at upgrade $second_install after $after_at uninstall $uninstall_at gone $gone_at"
fi
grep -q "^tart|sh|-c|sudo cp /bin/bash /Users/Shared/phrase/agent-sh" "$T/calls" || grep -q "sudo cp /bin/bash /Users/Shared/phrase/agent-sh" "$T/calls" && pass "the stand-in agent is a copy of /bin/bash" || fail "no stand-in agent made"
grep -q "sudo rm -r -f /Users/Shared/phrase" "$T/calls" && pass "the run's own folder is removed at the end" || fail "no removal of the folder"
[ -f "$T/out-ok/results.txt" ] && grep -q '^pass: case 0$' "$T/out-ok/results.txt" && pass "the guest's results are kept in OUT/results.txt" || fail "no results.txt"
grep -q "pass: the installer says every confirmation starts with the phrase" "$T/results" && pass "the installer's own words are a case of the host's" || fail "the installer's words are not judged"

results $((floor - 2)) ""
drive low -- stand-in-vm "$T/out-low"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed: $((floor - 1)) passed, 0 failed, at least $floor wanted" && pass "one case under the floor fails the run" || fail "low run: exit $d_rc, $d_last"
results "$floor" "a case failed"
drive failing -- stand-in-vm "$T/out-failing"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed: $((floor + 1)) passed, 1 failed" && pass "a failing case fails the run though the floor is met" || fail "failing run: exit $d_rc, $d_last"
results $((floor - 1)) ""
drive nosaying FAKE_NO_SAYING=1 -- stand-in-vm "$T/out-nosaying"
[ "$d_rc" = 1 ] && grep -q "^FAIL: the installer's output does not say" "$T/results" && pass "an installer that does not say what the phrase is fails the run" || fail "no saying: exit $d_rc, $d_last"
results $((floor - 1)) ""
drive left FAKE_LEFT=1 -- stand-in-vm "$T/out-left"
[ "$d_rc" = 1 ] && grep -q "NOT: the uninstall left something" "$T/driver-left.txt" && pass "an uninstall that leaves something fails the run" || fail "left run: exit $d_rc, $(tail -n 3 "$T/driver-left.txt")"
results $((floor - 1)) ""
drive stepfail FAKE_FAIL_STEP=late -- stand-in-vm "$T/out-stepfail"
[ "$d_rc" = 1 ] && pass "a guest step that fails fails the run, though its cases are all counted" || fail "step failure: exit $d_rc, $d_last"
results $((floor - 1)) ""
drive gonefail FAKE_FAIL_STEP=gone -- stand-in-vm "$T/out-gonefail"
[ "$d_rc" = 1 ] && pass "a phrase file left after the uninstall fails the run" || fail "gone failure: exit $d_rc, $d_last"
results $((floor - 1)) ""
drive uncontained FAKE_PING=0 -- stand-in-vm "$T/out-uncontained"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest can reach the host" "$T/driver-uncontained.txt" && ! grep -q 'guard-daemon.sh|install' "$T/calls" && pass "a guest that reaches the host stops the check before it installs anything" || fail "uncontained: exit $d_rc, $(tail -n 2 "$T/driver-uncontained.txt")"
drive noargs --
[ "$d_rc" != 0 ] && grep -q "usage: phrase-check.sh VM OUT" "$T/driver-noargs.txt" && pass "no arguments: a usage" || fail "no arguments: exit $d_rc, $(cat "$T/driver-noargs.txt")"
# Mutants of the driver's judgement, each making a run that should fail pass.
driver_mutant() {
	# driver_mutant DESCRIPTION SED-EXPRESSION PASSES FAILURE
	sed "$2" "$driver" > "$T/repo/scripts/vm/phrase-check.sh"
	if cmp -s "$driver" "$T/repo/scripts/vm/phrase-check.sh"; then
		fail "driver mutant ($1) changed nothing"
		return
	fi
	results "$3" "$4"
	drive mutant -- stand-in-vm "$T/out-mutant"
	if [ "$d_rc" = 0 ]; then pass "driver mutant ($1) is caught: a run that fails the original passes"; else fail "driver mutant ($1) is not caught: exit $d_rc, $d_last"; fi
}
driver_mutant "the floor is not looked at" 's/\[ "\${passes:-0}" -ge "\$FLOOR" \]/true/' $((floor - 3)) ""
driver_mutant "a failing case is not looked at" 's/\[ "\${fails:-0}" -eq 0 \]/true/' "$floor" "a case failed"
cp "$driver" "$T/repo/scripts/vm/phrase-check.sh"

echo "test-phrase-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
