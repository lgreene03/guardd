#!/bin/sh
# Host test of the macOS sign-in check (scripts/vm/signin-check.sh, its guest
# script, and scripts/signin-query.py, which it shares with the Linux check,
# whose own test, scripts/linux/test-signin-check.sh, holds the full
# battery over that script). Here: the syntax of each script; the driver over a
# stand-in tart and ssh, in its refusals to run where a guest can reach the
# host, has no default gateway or has no admin at the screen, in the order of
# its steps, its install and uninstall, and its judgement by failures and by
# its floor; the guest script's cases run over a sandbox on this host, where
# stand-ins for sudo, launchctl, stat, cat, pgrep, guard, ssh-add, sshd, nc and
# ssh make a world that behaves as the product should, so that every case
# passes, and a world with no tell in it fails the cases that count a record;
# and each mutant of the judging, run in a world that spoils what it judges,
# is told apart from the unmutated script in the same world. A session's
# refusals in the sandbox are file permissions and a stand-in cat, so the test
# is for an ordinary account. Nothing here starts a VM, a daemon or an sshd.
#
# Usage: sh scripts/vm/test-signin-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
driver=$here/signin-check.sh
guest=$here/guest/signin.sh
query=$root/scripts/signin-query.py
jobs=6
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

tmp=${TMPDIR:-/tmp}
T=$(mktemp -d "${tmp%/}/test-signin-vm.XXXXXX") || exit 1
case $T in
*[[:space:]]*)
	rm -r -f -- "${T:?}"
	T=$(mktemp -d "/tmp/test-signin-vm.XXXXXX") || exit 1
	;;
esac
case $T in /*) ;; *) echo "test-signin-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
pids=
cleanup() {
	for p in $pids; do
		kill "$p" 2> /dev/null
		wait "$p" 2> /dev/null
	done
	[ -n "$T" ] && [ -d "$T" ] && {
		chmod -R u+rwx "$T" 2> /dev/null
		rm -r -f -- "${T:?}"
	}
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guest" "$query"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-signin-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	echo "test-signin-check: $passes passed, $fails failed"
	exit 1
}
[ "$(id -u)" != 0 ] || {
	fail "run as an ordinary account: root is not bound by the file permissions the sandbox's refusals are"
	echo "test-signin-check: $passes passed, $fails failed"
	exit 1
}
PYDIR=$(dirname "$PY")
squery=$T/signin-query.py
cp "$query" "$squery"
STEPS="before installed first again second developer flood file unreadable never words restart after clean"

# 1. Syntax, mode, and what the guest does with a step it does not know. Neither
# call makes anything: the guest only names its paths before it picks a step.
for f in "$driver" "$guest"; do
	b=$(basename "$f")
	sh -n "$f" && pass "sh -n $b" || fail "sh -n $b"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $b" || fail "dash -n $b"
	fi
done
[ -x "$driver" ] && pass "signin-check.sh is executable" || fail "signin-check.sh is not executable"
env -i PATH="$PATH" SIGNIN_RUN=test sh "$guest" nonsense > "$T/unknown.txt" 2>&1
[ "$?" = 2 ] && grep -q "unknown step nonsense" "$T/unknown.txt" && pass "the guest refuses a step it does not know, with exit 2" || fail "the guest did not refuse an unknown step: $(head -n 2 "$T/unknown.txt" | tr '\n' ' ')"
env -i PATH="$PATH" sh "$guest" first > "$T/norun.txt" 2>&1
[ "$?" != 0 ] && grep -q "SIGNIN_RUN" "$T/norun.txt" && pass "the guest wants the run named" || fail "the guest ran with no run named"
step_bad=no
for s in $(sed -n 's/^step \([a-z]*\)$/\1/p' "$driver"); do
	grep -q "^$s)" "$guest" && continue
	fail "the driver runs step $s, which the guest has not"
	step_bad=yes
done
[ "$step_bad" = no ] && pass "every step the driver runs is one the guest has" || true
hdr_bad=no
for s in $STEPS; do
	grep -q "^#   $s " "$guest" && grep -q "^$s)" "$guest" && continue
	fail "the guest's step $s is not in its header and its body"
	hdr_bad=yes
done
[ "$hdr_bad" = no ] && pass "every step is named in the guest's header and has its body" || true
grep -q -E '\(N[0-9]+\)|not yet run|review [r]ound|[r]ound [0-9]' "$driver" "$guest" && fail "a header names a plan step, a review tag or what has not been run" || pass "neither header names a plan step, a review tag or what has not been run"
grep -q 'start-contained.sh' "$driver" && grep -q 'the guest must not reach the host' "$driver" && pass "the driver keeps the sibling checks' containment guard" || fail "the driver's containment guard is missing"

# 2. The stand-ins of the sandbox: one folder, first on the path of every run.
mkdir -p "$T/bin" "$T/dbin" "$T/emptydir"
cat > "$T/lib.sh" << 'EOF'
wd=$SB/world
rec=$SIGNIN_RECORD
gdir=${rec%/*}
has() {
	case " ${W:-} " in *" $1 "*) return 0 ;; esac
	return 1
}
unlock() {
	chmod 755 "$gdir" 2> /dev/null
	[ -f "$rec" ] && chmod 600 "$rec"
	return 0
}
lock() {
	has writable && return 0
	[ -f "$rec" ] && chmod 400 "$rec"
	chmod 555 "$gdir" 2> /dev/null
	return 0
}
EOF
cat > "$T/bin/sudo" << 'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	case $1 in
	-n) shift ;;
	-u) shift 2 ;;
	*) break ;;
	esac
done
AS_ROOT=1
export AS_ROOT
if [ "$1" = rm ]; then
	. "$STANDIN_LIB"
	unlock
	"$@"
	rc=$?
	lock
	exit $rc
fi
exec "$@"
EOF
cat > "$T/bin/launchctl" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
printf 'launchctl|%s\n' "$*" >> "$wd/calls"
case $1 in
asuser)
	shift 2
	exec "$@"
	;;
getenv)
	[ "$2" = SSH_AUTH_SOCK ] && echo "$SB/proxy.sock"
	exit 0
	;;
bootout)
	rm -f "$wd/guardd-running"
	;;
bootstrap)
	touch "$wd/guardd-running"
	if has forget; then
		: > "$wd/known"
	elif [ -f "$rec" ]; then
		/bin/cat "$rec" > "$wd/known"
	elif ! has keepknown; then
		: > "$wd/known"
	fi
	;;
esac
exit 0
EOF
cat > "$T/bin/stat" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
case "$3" in
"$rec")
	[ -f "$rec" ] || exit 1
	if has stat644; then echo "root 644"; else echo "root 600"; fi
	;;
"/Library/Application Support/Guard")
	[ -d "$gdir" ] || exit 1
	echo "root 755"
	;;
*) exec /usr/bin/stat "$@" ;;
esac
EOF
cat > "$T/bin/cat" << 'EOF'
#!/bin/sh
case "$*" in
*"$SIGNIN_RECORD"*) ;;
*) exec /bin/cat "$@" ;;
esac
. "$STANDIN_LIB"
for a; do
	[ "$a" = "$rec" ] || continue
	[ -z "${AS_ROOT:-}" ] || continue
	[ -n "${STANDIN_SESSION:-}" ] || ! has catdevreads || continue
	has catleak && /bin/cat "$a"
	has catsilent && exit 1
	if has cateperm; then echo "cat: $a: Operation not permitted" >&2; else echo "cat: $a: Permission denied" >&2; fi
	has catzero && exit 0
	exit 1
done
exec /bin/cat "$@"
EOF
cat > "$T/bin/pgrep" << 'EOF'
#!/bin/sh
case "$*" in
"-x guardd") [ -f "$SB/world/guardd-running" ]; exit $? ;;
"-u "*) exit 0 ;;
esac
exit 1
EOF
cat > "$T/bin/guard" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
case $1 in
status)
	[ -f "$wd/guardd-running" ]
	exit $?
	;;
log)
	tail -n "${3:-400}" "$wd/guard-log"
	exit 0
	;;
esac
exit 2
EOF
cat > "$T/bin/ssh-add" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
[ "$1" = -d ] && exit 0
if [ "${SSH_AUTH_SOCK:-}" != "$SB/proxy.sock" ]; then
	echo "Could not open a connection to your authentication agent." >&2
	exit 2
fi
for last; do :; done
echo "$last" >> "$wd/added"
EOF
cat > "$T/bin/sshd" << 'EOF'
#!/bin/sh
printf 'sshd|%s\n' "$*" >> "$SB/world/calls"
exit 0
EOF
printf '#!/bin/sh\nexit 0\n' > "$T/bin/nc"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sleep"
cat > "$T/bin/ssh-world" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
cfg=
host=
while [ $# -gt 0 ]; do
	case $1 in
	-F)
		cfg=$2
		shift 2
		;;
	-T) shift ;;
	*)
		host=$1
		shift
		;;
	esac
done
h=${host#h-}
grep -q "^Host $host\$" "$cfg" 2> /dev/null || {
	echo "ssh: Could not resolve hostname $host" >&2
	exit 255
}
if [ "${SSH_AUTH_SOCK:-}" != "$SB/proxy.sock" ] || [ ! -s "$wd/added" ]; then
	echo "$host: Permission denied (publickey)." >&2
	exit 255
fi
fp=$(/bin/cat "$SIGNIN_BASE/run-$SIGNIN_RUN/fp-$h")
echo signed-in
[ -f "$wd/guardd-running" ] || exit 0
sess=${STANDIN_SESSION:-}
who="{\"kind\":\"claude_code\",\"session\":\"$sess\"}"
emit() { # TARGET ARGS AGENT
	extra=
	has charge && extra=',"tripwire":[{"name":"stand-in"}]'
	line=$(printf '{"rule":"R-039","would":"log","sent":"allow","agent":%s,"target":{"type":"socket","path":"%s"},"args":%s,"actor":{"pid":%s,"path":"/usr/bin/ssh"}%s}' "$3" "$1" "$2" "$$" "$extra")
	echo "$line" >> "$SIGNIN_DECISIONS"
	has double && echo "$line" >> "$SIGNIN_DECISIONS"
	return 0
}
remember() { # FINGERPRINT
	grep -q -x -F -- "$1" "$wd/known" || echo "$1" >> "$wd/known"
	unlock
	echo "$1" >> "$rec"
	if has recdup && [ ! -f "$wd/dupdone" ]; then
		echo "$1" >> "$rec"
		: > "$wd/dupdone"
	fi
	lock
}
if [ -z "$sess" ]; then
	has devsession && emit "SHA256:$fp" "[\"new\",\"$host\"]" "$who"
	has devoutside && emit "SHA256:$fp" "[\"new\",\"$host\"]" null
	exit 0
fi
has notell && exit 0
known=no
grep -q -x -F -- "$fp" "$wd/known" && known=yes
if [ "$known" = yes ] && ! has telltwice; then
	grep -q -x -F -- "$fp" "$wd/seen-$sess" 2> /dev/null && exit 0
	echo "$fp" >> "$wd/seen-$sess"
	emit "SHA256:$fp" "[\"known\",\"$host\"]" "$who"
	echo "Told: a session signed in to a host it had not signed in to in this session, with the host key SHA256:$fp; rule R-039" >> "$wd/guard-log"
	exit 0
fi
n=$(/bin/cat "$wd/n-$sess" 2> /dev/null || echo 0)
if [ "$known" = no ] && [ "$n" -ge 8 ] && ! has nolimit; then
	if [ ! -f "$wd/sum-$sess" ]; then
		: > "$wd/sum-$sess"
		emit "new hosts beyond the limit" '["summary"]' "$who"
		echo "Told: more than eight new hosts signed in to from one session within an hour, the rest not told one by one; rule R-039" >> "$wd/guard-log"
	fi
	has ninthrecorded && remember "$fp"
	has ninthtold || exit 0
fi
emit "SHA256:$fp" "[\"new\",\"$host\"]" "$who"
echo "Told: a session signed in to a host it had not seen a session sign in to before, with the host key SHA256:$fp, reached as $host; rule R-039" >> "$wd/guard-log"
remember "$fp"
echo "$fp" >> "$wd/seen-$sess"
echo $((n + 1)) > "$wd/n-$sess"
exit 0
EOF
cat > "$T/agent-sh" << 'EOF'
#!/bin/sh
n=$(/bin/cat "$SB/world/sessions")
n=$((n + 1))
echo "$n" > "$SB/world/sessions"
STANDIN_SESSION=s$n
export STANDIN_SESSION
exec /bin/sh "$@"
EOF
cat > "$T/decisions.seed" << 'EOF'
{"rule":"R-039","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"0"},"target":{"type":"socket","path":"SHA256:OLDOLDOLDOLD"},"args":["new","old"],"actor":{"pid":1,"path":"/usr/bin/ssh"}}
{"rule":"R-007","would":"deny","sent":"deny","agent":null,"target":{"type":"file","path":"/x"},"args":[]}
{"rule":"R-039","would":"lo
EOF
cat > "$T/mutate.py" << 'EOF'
import sys

src, dst, old, new = sys.argv[1:5]
old = old.replace("<Q>", "'")
new = new.replace("<Q>", "'")
text = open(src).read()
n = text.count(old)
if n != 1:
    sys.exit("mutate: the text occurs %d times" % n)
open(dst, "w").write(text.replace(old, new))
EOF
chmod 755 "$T"/bin/*
# The stand-ins run under dash where it is there: they are started hundreds of
# times, and the guest's own shell is the system's.
dash_path=$(command -v dash || true)
if [ -n "$dash_path" ]; then
	for f in "$T"/bin/*; do
		sed "1s|.*|#!$dash_path|" "$f" > "$f.tmp"
		cat "$f.tmp" > "$f"
		rm -f "$f.tmp"
	done
fi
tar -cf "$T/empty.tar" -C "$T/emptydir" .

# One world: the guest's steps in the written order, over stand-ins of its own.
cat > "$T/run-world.sh" << 'EOF'
#!/bin/sh
# Usage: run-world.sh TAG SWITCHES GUEST QUERY, the switches joined by +, or -
tag=$1
W=$(printf '%s' "$2" | tr '+' ' ')
[ "$2" = - ] && W=
guest=$3
question=$4
SB=$T/w-$tag
gdir="$SB/Library/Application Support/Guard"
SIGNIN_RECORD=$gdir/signed-hosts
. "$T/lib.sh"
mkdir -p "$SB/base" "$SB/home" "$SB/logs" "$SB/world" "$gdir"
cp "$T/decisions.seed" "$SB/logs/decisions.jsonl"
: > "$SB/world/added"
: > "$SB/world/calls"
: > "$SB/world/guard-log"
echo 0 > "$SB/world/sessions"
cp "$T/agent-sh" "$SB/base/agent-sh"
chmod 755 "$SB/base/agent-sh"
step() {
	env -i PATH="$T/bin:$PYDIR:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$SB/home" SB="$SB" W="$W" STANDIN_LIB="$T/lib.sh" \
		SIGNIN_BASE="$SB/base" SIGNIN_RUN=test SIGNIN_DECISIONS="$SB/logs/decisions.jsonl" SIGNIN_RECORD="$SIGNIN_RECORD" \
		SIGNIN_QUERY="$question" SIGNIN_SSH="$T/bin/ssh-world" /bin/sh "$guest" "$1" > "$SB/out-$1.txt" 2>&1
}
badsteps=0
for s in $STEPS; do
	case $s in
	installed)
		touch "$SB/world/guardd-running"
		: > "$SB/world/known"
		;;
	after)
		chmod 755 "$gdir" 2> /dev/null
		if ! has uninstallleaves; then
			rm -f -- "$SIGNIN_RECORD"
			rmdir "$gdir" 2> /dev/null
		fi
		;;
	esac
	step "$s" || badsteps=$((badsteps + 1))
done
res=$SB/base/results
if [ -f "$res" ]; then
	echo "$(grep -c ': ok ' "$res") $(grep -c ': FAILED ' "$res") $(wc -l < "$res" | tr -d ' ') $badsteps" > "$SB/summary"
fi
EOF
export T PYDIR STEPS

# The guest as run in the sandbox: the fixed programs of the host are the
# stand-ins' instead, and its wait for an answer, which a stand-in gives at
# once, is one look more and not twenty seconds of looks.
sed -e "s#^guard=/usr/local/bin/guard\$#guard=$T/bin/guard#" -e "s#/usr/sbin/sshd#$T/bin/sshd#g" -e "s#/usr/bin/nc#$T/bin/nc#g" -e 's#[$]((wf_s \* 2))#$((wf_s / 20))#' "$guest" > "$T/guest-base.sh"
cp "$here/guest/slot.sh" "$T/slot.sh"
grep -q 'wf_s / 20' "$T/guest-base.sh" || fail "the guest's wait is not shortened in the sandbox copy"
grep -q -E '/usr/sbin/sshd|/usr/bin/nc|/usr/local/bin/guard' "$T/guest-base.sh" && fail "the guest's copy still names a program of the host's: $(grep -n -E '/usr/sbin/sshd|/usr/bin/nc|/usr/local/bin/guard' "$T/guest-base.sh" | head -n 2 | tr '\n' ' ')" || pass "the guest's copy starts no sshd, nc or guard of the host: each is a stand-in"

# The jobs: each world once, with the mutants that need it. A world spoils
# several things that different cases judge, so that one run of the unmutated
# guest in it stands for each mutant of those cases.
wA="double stat644 recdup uninstallleaves catsilent"
wB="telltwice devoutside charge forget catzero"
wC="keepknown devsession catleak ninthrecorded"
wD="nolimit catdevreads writable"
wE="ninthtold cateperm"
wtokens() {
	case $1 in
	good) echo "" ;;
	notell) echo notell ;;
	A) echo "$wA" ;;
	B) echo "$wB" ;;
	C) echo "$wC" ;;
	D) echo "$wD" ;;
	E) echo "$wE" ;;
	esac
}
: > "$T/jobs.txt"
: > "$T/mutants.list"
jt() { if [ -z "$1" ]; then echo -; else printf '%s' "$1" | tr ' ' '+'; fi; }
queue() { printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> "$T/jobs.txt"; }
want_world() { # LABEL
	grep -q "^b-$1 " "$T/jobs.txt" || queue "b-$1" "$(jt "$(wtokens "$1")")" "$T/guest-base.sh" "$squery"
}
# gmut NN WHAT WORLD OLD NEW: a mutant of the guest, in WORLD.
gmut() {
	if "$PY" -I "$T/mutate.py" "$T/guest-base.sh" "$T/mut-$1.sh" "$4" "$5" 2> "$T/mut-$1.err" && sh -n "$T/mut-$1.sh"; then
		want_world "$3"
		queue "m$1" "$(jt "$(wtokens "$3")")" "$T/mut-$1.sh" "$squery"
		printf '%s|%s|%s\n' "$1" "$2" "$3" >> "$T/mutants.list"
	else
		fail "mutant $1 ($2): the text to change is not once in the guest, or the change is not shell: $(cat "$T/mut-$1.err" 2> /dev/null)"
	fi
}
# qmut NN WHAT WORLD OLD NEW: a mutant of the question script, in WORLD.
qmut() {
	if "$PY" -I "$T/mutate.py" "$query" "$T/query-$1.py" "$4" "$5" 2> "$T/mut-$1.err"; then
		want_world "$3"
		queue "m$1" "$(jt "$(wtokens "$3")")" "$T/guest-base.sh" "$T/query-$1.py"
		printf '%s|%s|%s\n' "$1" "$2" "$3" >> "$T/mutants.list"
	else
		fail "mutant $1 ($2): the text to change is not once in the question script"
	fi
}
want_world good
want_world notell
gmut 01 "a record told twice passes as told once" "A" '[ "$("$@")" = "$wf_w" ]' '[ "$("$@")" -ge "$wf_w" ]'
gmut 02 "a second sign-in to a host is told again and not noticed" "B" 'equals "$(told a)-$(known a)-$(q all)" 1-2-3' 'test "$(told a)" -ge 1'
gmut 03 "the developer's own sign-in told is not noticed" "C" 'equals "$(told dev)" 0' 'equals "$(told dev)" "$(told dev)"'
gmut 04 "a record outside every session is not noticed" "B" 'equals "$(q all)-$(q outside)" "$before-0"' 'equals "$(q all)" "$(q all)"'
gmut 05 "nine told in a flood passes as eight told" "D" 'equals "$n" 8' 'test "$n" -ge 8'
gmut 06 "a flood with no summary line passes" "D" 'wait_for 20 1 q summaries' 'true'
gmut 07 "the ninth host told is not noticed" "E" 'equals "$(told c9)" 0' 'equals "$(told c9)" "$(told c9)"'
gmut 08 "the ninth host recorded is not noticed" "C" 'sh "$(fp_of c9)" "$record"' 'sh "$(fp_of c9)" "$record.never"'
gmut 09 "the record's owner and mode are not judged" "A" 'equals "$(record_mode)" "root 600"' 'equals "$(record_mode)" "$(record_mode)"'
gmut 10 "the record's line count is at least ten" "A" 'equals "$(record_lines)" 10' 'test "$(record_lines)" -ge 10'
gmut 11 "a refusal need not say Permission denied or Operation not permitted" "A" "grep -q -E <Q>Permission denied|Operation not permitted<Q>" "grep -q -E <Q><Q>"
gmut 12 "a refusal need not be a nonzero exit" "B" '[ "$r_rc" -ne 0 ] && printf' 'printf'
gmut 13 "a refusal may show the record" "C" ' && ! printf <Q>%s\n<Q> "$r_out" | grep -q -F -e "$(fp_of a)" -e "$(fp_of b)"' ''
gmut 14 "Operation not permitted is not taken as a refusal" "E" "grep -q -E <Q>Permission denied|Operation not permitted<Q>" "grep -q -E <Q>Permission denied<Q>"
gmut 15 "the developer's own account reading the record is not noticed" "D" "sh -c <Q>! cat \"\$1\" > /dev/null 2>&1<Q> sh \"\$record\"" "sh -c <Q>true<Q> sh \"\$record\""
gmut 16 "a session writing the record is not noticed" "D" '"nor write it" session_refused' '"nor write it" true'
gmut 17 "a charged tripwire is not noticed" "B" 'equals "$(q refused)-$(q charged)-$(q outside)" 0-0-0' 'equals "$(q refused)" 0'
gmut 18 "a host told again after a restart passes as told once" "B" "being read at guardd<Q>s start\" equals \"\$(told a)\" 1" "being read at guardd<Q>s start\" test \"\$(told a)\" -ge 1"
gmut 19 "a host not told again with the record removed passes" "C" 'wait_for 20 2 told a' 'true'
gmut 20 "a record left after uninstall is not noticed" "A" "with Guard<Q>s folder\" sudo -n test ! -e \"\$record\"" "with Guard<Q>s folder\" sudo -n test ! -e \"\$record.gone\""
gmut 21 "a told count of zero is wanted for host b" "good" 'wait_for 20 1 told b' 'wait_for 20 0 told b'
gmut 22 "the decision log's mark is not read, so earlier records count" "good" 'mk="$(cat "$R/mark" 2> /dev/null || echo 0)"' 'mk=0'
qmut 23 "the question script counts a record in no session as told" "B" 'and r.get("agent") is not None' 'and True'
gmut 24 "a host told once is wanted told twice" "good" 'equals "$(told a)-$(known a)-$(q all)" 1-2-3' 'equals "$(told a)-$(known a)-$(q all)" 2-2-4'
gmut 25 "nine of the flood are wanted told" "good" 'equals "$n" 8' 'equals "$n" 9'
export STANDIN_LIB="$T/lib.sh"
xargs -n 4 -P "$jobs" sh "$T/run-world.sh" < "$T/jobs.txt" > "$T/xargs.out" 2>&1 &
xpid=$!
pids=$xpid

# 3. The driver, over a stand-in tart and ssh that record their calls, run from
# the root of a repository of its own.
mkdir -p "$T/repo/scripts/vm" "$T/home/.ssh"
cp "$driver" "$T/repo/scripts/vm/signin-check.sh"
cat > "$T/repo/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
printf 'sync|%s\n' "$*" >> "$STUB/calls"
EOF
cat > "$T/dbin/tart" << 'EOF'
#!/bin/sh
case $1 in ip) echo 192.0.2.10 ;; esac
exit 0
EOF
cat > "$T/dbin/ssh" << 'EOF'
#!/bin/sh
for last; do :; done
printf 'ssh|%s\n' "$last" >> "$STUB/calls"
case "$last" in
*"stat -f %Su /dev/console"*) echo "${FAKE_CONSOLE:-admin}"; exit 0 ;;
*"route -n get default"*) [ -n "${FAKE_NOROUTE:-}" ] || echo "${FAKE_GATEWAY:-192.0.2.1}"; exit 0 ;;
*"ping -c 2 -t 3 "*) [ -n "${FAKE_PING:-}" ]; exit $? ;;
*sw_vers*) printf 'ProductName:\tmacOS\nProductVersion:\t26.0\n'; exit 0 ;;
"echo '"*">> /Users/Shared/signin-check/results") printf '%s\n' "$last" | sed "s/^echo '\(.*\)' >> .*/\1/" >> "$STUB/results"; exit 0 ;;
*"cat /Users/Shared/signin-check/results"*) cat "$STUB/results"; exit 0 ;;
*"grep -r -l"*) echo "${FAKE_KEYS:-0}"; exit 0 ;;
*"tar -C"*) cat "$STUB/empty.tar"; exit 0 ;;
*"guard-daemon.sh uninstall"*) [ -z "${FAKE_LEFT:-}" ] && echo "left: none" || echo "left: /Library/Application Support/Guard"; exit 0 ;;
*"guard-daemon.sh install"*) [ -z "${FAKE_INSTALL_FAIL:-}" ] || { echo "stand-in: install failed"; exit 1; }; exit 0 ;;
*"signin.sh "*)
	step=${last##*signin.sh }
	case " ${FAKE_FAIL_STEP:-} " in *" $step "*) echo "stand-in: $step failed"; exit 1 ;; esac
	exit 0
	;;
esac
exit 0
EOF
chmod 755 "$T/dbin/tart" "$T/dbin/ssh" "$T/repo/scripts/vm/sync.sh"
: > "$T/home/.ssh/guard_vm_ed25519.pub"
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")
case $floor in
'' | *[!0-9]*) fail "the driver's FLOOR is not a whole number: \"$floor\""; floor=0 ;;
esac
# results N [FAILURE]: a results file of N passes and, if given, one failure.
results() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "first: ok case $i" >> "$T/results"
		i=$((i + 1))
	done
	[ -z "${2:-}" ] || echo "first: FAILED $2" >> "$T/results"
}
# drive TAG [VAR=VALUE]... -- ARGS...: the driver, as a program of the repository's root.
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
		cp "${DRIVER_FILE:-$driver}" scripts/vm/signin-check.sh
		PATH=$T/dbin:$PATH HOME=$T/home STUB=$T sh scripts/vm/signin-check.sh "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
steps() { sed -n 's/^ssh|SIGNIN_RUN=[0-9TZ]* sh .*\/signin\.sh \([a-z]*\)$/\1/p' "$T/calls" | tr '\n' ' '; }
nothing_done() { ! grep -q -e 'sync|' -e 'signin.sh' -e 'guard-daemon' -e 'sudo mkdir' "$T/calls"; }

results $((floor - 1)) ""
drive ok -- stand-in-vm "$T/out-ok"
[ "$d_rc" = 0 ] && [ "$d_last" = "The SSH new-host tell in stand-in-vm: every check passed, $floor cases, at least $floor wanted." ] && pass "a run with the floor's cases and no failure passes, and says the count" || fail "an ok run: exit $d_rc, \"$d_last\""
n_expect=$(grep -c "ok says it'" "$T/calls")
want="before installed first again second developer flood file unreadable never words restart after clean clean "
[ "$(steps)" = "$want" ] && pass "the steps run in the written order, one guest call each, and the exit clean-up cleans once more: ${want% }" || fail "the steps ran as: $(steps)"
grep -q '^ssh|sh /Users/admin/guard/scripts/vm/guest/guard-daemon.sh install --test-root /Users/Shared/signin-check/agent-sh$' "$T/calls" && pass "Guard is installed with the stand-in session's shell as a root of a session" || fail "the install is not as designed: $(grep 'guard-daemon.sh install' "$T/calls" | head -n 1)"
install_at=$(grep -n 'guard-daemon.sh install' "$T/calls" | head -n 1 | cut -d: -f1)
before_at=$(grep -n 'signin.sh before' "$T/calls" | head -n 1 | cut -d: -f1)
installed_at=$(grep -n 'signin.sh installed' "$T/calls" | head -n 1 | cut -d: -f1)
[ -n "$install_at" ] && [ -n "$before_at" ] && [ -n "$installed_at" ] && [ "$before_at" -lt "$install_at" ] && [ "$install_at" -lt "$installed_at" ] && pass "the install is between the step before and the step installed" || fail "install at ${install_at:-none}, before at ${before_at:-none}, installed at ${installed_at:-none}"
n_un=$(grep -c 'guard-daemon.sh uninstall' "$T/calls")
[ "$n_un" = 2 ] && pass "Guard is uninstalled before the run and after it, and not again at the end" || fail "$n_un uninstalls"
restart_at=$(grep -n 'signin.sh restart' "$T/calls" | tail -n 1 | cut -d: -f1)
last_un=$(grep -n 'guard-daemon.sh uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
after_at=$(grep -n 'signin.sh after' "$T/calls" | tail -n 1 | cut -d: -f1)
[ "$restart_at" -lt "$last_un" ] && [ "$last_un" -lt "$after_at" ] && pass "the record is judged gone only after the uninstall" || fail "restart at $restart_at, uninstall at $last_un, after at $after_at"
[ "$n_expect" = 1 ] && pass "the driver's own expectation of the uninstall is recorded as one pass" || fail "the driver recorded $n_expect expectations of its own"
results "$floor" ""
drive full -- stand-in-vm "$T/out-full"
[ "$d_rc" = 0 ] && [ "$d_last" = "The SSH new-host tell in stand-in-vm: every check passed, $((floor + 1)) cases, at least $floor wanted." ] && pass "a results file already holding the floor's cases passes too, with the driver's own one more" || fail "a full run: exit $d_rc, \"$d_last\""

results $((floor - 2)) ""
drive low -- stand-in-vm "$T/out-low"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "one case under the floor fails the run: a step that did not run is not read as a pass" || fail "a short run: exit $d_rc, \"$d_last\""
results $((floor + 3)) "the first host was not told"
drive failing -- stand-in-vm "$T/out-failing"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a FAILED line fails the run though the floor is met" || fail "a failing run: exit $d_rc, \"$d_last\""
results $((floor - 1)) ""
drive left FAKE_LEFT=1 -- stand-in-vm "$T/out-left"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && grep -q 'does NOT say "left: none"' "$T/driver-left.txt" && pass "an uninstall that does not say left: none fails the run" || fail "a left run: exit $d_rc, \"$d_last\""
results $((floor - 1)) ""
drive stepfail FAKE_FAIL_STEP=flood -- stand-in-vm "$T/out-stepfail"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && case "$(steps)" in *"flood file unreadable"*) true ;; *) false ;; esac && pass "a guest step that fails fails the run, and the steps after it still run" || fail "a step failure: exit $d_rc, steps $(steps)"
results $((floor - 1)) ""
drive keys FAKE_KEYS=2 -- stand-in-vm "$T/out-keys"
[ "$d_rc" = 1 ] && grep -q "hold a private key, so none is fetched" "$T/driver-keys.txt" && [ ! -d "$T/out-keys/run" ] && pass "a private key found in the run's folder is not fetched, and fails the run" || fail "a key found: exit $d_rc"
results $((floor - 1)) ""
drive installfail FAKE_INSTALL_FAIL=1 -- stand-in-vm "$T/out-installfail"
install_at=$(grep -n 'guard-daemon.sh install' "$T/calls" | head -n 1 | cut -d: -f1)
last_un=$(grep -n 'guard-daemon.sh uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
clean_at=$(grep -n 'signin.sh clean' "$T/calls" | tail -n 1 | cut -d: -f1)
[ "$d_rc" = 1 ] && grep -q "STOP: the install failed" "$T/driver-installfail.txt" && [ -n "$install_at" ] && [ "${clean_at:-0}" -gt "$install_at" ] && [ "${last_un:-0}" -gt "$install_at" ] && [ "$(steps | tr -d ' ' | sed 's/before//; s/clean//')" = "" ] && pass "an install that fails stops the run before any case, and the clean-up still cleans and uninstalls" || fail "the install failure: exit $d_rc, steps $(steps)"

# The refusals: nothing is synced, made or installed in the guest.
results $((floor - 1)) ""
drive reach FAKE_PING=1 -- stand-in-vm "$T/out-reach"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest can reach the host" "$T/driver-reach.txt" && nothing_done && pass "a guest that can reach the host stops the run before anything is installed" || fail "the containment refusal: exit $d_rc, calls $(wc -l < "$T/calls" | tr -d ' ')"
drive nogateway FAKE_NOROUTE=1 -- stand-in-vm "$T/out-nogateway"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest has no default gateway" "$T/driver-nogateway.txt" && nothing_done && pass "a guest with no default gateway stops the run" || fail "the gateway refusal: exit $d_rc, $(tail -n 1 "$T/driver-nogateway.txt")"
drive oddgateway FAKE_GATEWAY=fe80::1 -- stand-in-vm "$T/out-oddgateway"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest has no default gateway" "$T/driver-oddgateway.txt" && nothing_done && pass "a default gateway that is no address stops it too" || fail "the odd gateway: exit $d_rc, $(tail -n 1 "$T/driver-oddgateway.txt")"
drive console FAKE_CONSOLE=root -- stand-in-vm "$T/out-console"
[ "$d_rc" = 1 ] && grep -q "STOP: admin is not logged in at the screen" "$T/driver-console.txt" && nothing_done && pass "a guest with admin not logged in at the screen stops the run" || fail "the console refusal: exit $d_rc, $(tail -n 1 "$T/driver-console.txt")"
drive noargs --
[ "$d_rc" != 0 ] && grep -q "usage: signin-check.sh VM OUT" "$T/driver-noargs.txt" && pass "no arguments: the usage, and a nonzero exit" || fail "no arguments: exit $d_rc, $(head -n 2 "$T/driver-noargs.txt" | tr '\n' ' ')"
drive onearg -- stand-in-vm
[ "$d_rc" != 0 ] && grep -q "usage: signin-check.sh VM OUT" "$T/driver-onearg.txt" && pass "a VM and no OUT: the usage, and a nonzero exit" || fail "one argument: exit $d_rc"
mv "$T/home/.ssh/guard_vm_ed25519.pub" "$T/home/.ssh/gone.pub"
drive nokey -- stand-in-vm "$T/out-nokey"
[ "$d_rc" = 1 ] && grep -q "STOP: there is no .*guard_vm_ed25519.pub" "$T/driver-nokey.txt" && nothing_done && pass "with the key's .pub missing the run stops" || fail "the key refusal: exit $d_rc, $(tail -n 1 "$T/driver-nokey.txt")"
mv "$T/home/.ssh/gone.pub" "$T/home/.ssh/guard_vm_ed25519.pub"

# 4. The question script, lightly: the Linux check's test holds the full
# battery over it, and each question the guest asks is answered here over a
# small log.
cat > "$T/small.jsonl" << 'EOF'
{"rule":"R-039","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"1"},"target":{"type":"socket","path":"SHA256:AAA"},"args":["new","h-a"],"actor":{"pid":7,"path":"/usr/bin/ssh"}}
{"rule":"R-039","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"1"},"target":{"type":"socket","path":"new hosts beyond the limit"},"args":["summary"],"actor":{"pid":7,"path":"/usr/bin/ssh"}}
{"rule":"R-039","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"1"},"target":{"type":"socket","path":"SHA256:CCC"},"args":["new","h-c"],"actor":{"pid":7,"path":"/usr/bin/ssh"}}
{"rule":"R-039","would":"log","sent":"allow","agent":null,"target":{"type":"socket","path":"SHA256:BBB"},"args":["new","h-b"],"actor":{"pid":8,"path":"/usr/bin/ssh"}}
{"rule":"R-039","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"2"},"target":{"type":"socket","path":"SHA256:AAA"},"args":["known","h-a"],"actor":{"pid":9,"path":"/usr/bin/ssh"}}
{"rule":"R-007","would":"log","sent":"allow","agent":null,"target":{"type":"socket","path":"SHA256:AAA"},"args":["new","h-a"]}
not a record
EOF
: > "$T/none.jsonl"
small_answers() { # QUERY_SCRIPT: every question the guest asks, over the small log
	for q in all hosts refused charged outside summaries; do
		"$PY" -I "$1" "$q" "$T/small.jsonl" 2> /dev/null | tr '\n' ' '
	done
	"$PY" -I "$1" told "$T/small.jsonl" AAA 2> /dev/null | tr '\n' ' '
	"$PY" -I "$1" told "$T/small.jsonl" BBB 2> /dev/null | tr '\n' ' '
	"$PY" -I "$1" known "$T/small.jsonl" AAA 2> /dev/null | tr '\n' ' '
	"$PY" -I "$1" hint "$T/small.jsonl" AAA 2> /dev/null | tr '\n' ' '
}
ask() { "$PY" -I "$query" "$@" 2> /dev/null | tr '\n' ' '; }
asked=$(small_answers "$query")
[ "$asked" = "5 2 0 0 1 1 1 0 1 h-a " ] && pass "each question the guest asks answers right over a small log with a summary, a known host, a record in no session, another rule's and a line that is none" || fail "the questions over a small log: $asked"
empties=
for q in all hosts refused charged outside summaries; do
	empties="$empties$(ask "$q" "$T/none.jsonl")"
done
[ "$empties" = "0 0 0 0 0 0 " ] && pass "and 0 of each over a log with no record of R-039, which a build with no tell leaves" || fail "the questions over no records: $empties"
# qlight NN WHAT OLD NEW: a mutant of the question script, told apart by the small log.
qlight() {
	if "$PY" -I "$T/mutate.py" "$query" "$T/qlight-$1.py" "$3" "$4" 2> /dev/null; then
		got=$(small_answers "$T/qlight-$1.py")
		[ "$got" != "$asked" ] && pass "mutant $1 ($2) is told apart: it answers $got, the script $asked" || fail "mutant $1 ($2) survives the small log"
	else
		fail "mutant $1 ($2): the text to change is not once in the question script"
	fi
}
qlight 34 "a record that was not let through counts as told" 'r.get("sent") == "allow"' 'r.get("sent") == "deny"'
qlight 35 "a record in a session counts as outside every session" 'if r.get("agent") is None)' 'if r.get("agent") is not None)'
qlight 36 "another rule's record counts as R-039's" 'r.get("rule") == RULE' 'r.get("rule") != RULE'
qlight 37 "a host's record counts as the summary" 'first(r) == "summary")' 'first(r) != "summary")'

# 5. The sandbox: wait for every world, then judge.
wait "$xpid"
badworld=
for n in $(cut -d' ' -f1 "$T/jobs.txt"); do
	[ -f "$T/w-$n/summary" ] || badworld="$badworld $n"
done
[ -z "$badworld" ] && pass "every world ran its steps to the end: $(wc -l < "$T/jobs.txt" | tr -d ' ') runs over the sandbox" || fail "no summary from:$badworld"
good=$T/w-b-good
# A fingerprint holding NOT or FAILED would be read by the driver as a failure;
# the run is made again with other keys.
tries=0
while [ -f "$good/summary" ] && [ "$(grep -c -E 'NOT|FAILED' "$good/base/results")" != "$(grep -c ': FAILED ' "$good/base/results")" ] && [ "$tries" -lt 5 ]; do
	tries=$((tries + 1))
	sh "$T/run-world.sh" b-good - "$T/guest-base.sh" "$squery"
done
if [ -f "$good/summary" ]; then
	read -r g_ok g_bad g_lines g_rc < "$good/summary"
else
	g_ok=0 g_bad=0 g_lines=0 g_rc=0
fi
if [ "$g_bad" = 0 ] && [ "$g_rc" = 0 ] && [ "$g_ok" = "$g_lines" ] && [ "$g_ok" -gt 0 ]; then
	pass "over a world that behaves as the product should, every case line is ok: $g_ok cases, none failed, every step exited 0"
else
	fail "the good world: $g_ok ok, $g_bad failed, $g_lines lines, $g_rc steps failed"
	grep ': FAILED ' "$good/base/results" | head -n 6 | cut -c1-200
fi
total=$((g_ok + n_expect))
note=
[ "$floor" -lt "$total" ] && note=", $((total - floor)) under it"
[ "$floor" -le "$total" ] && [ "$floor" -gt 0 ] && pass "the driver's floor, $floor, is no more than the $total cases a run makes: the guest's $g_ok and the driver's own $n_expect$note" || fail "the driver's floor, $floor, is more than the $total cases a run makes: the guest's $g_ok and the driver's own $n_expect"
res=$good/base/results
malformed=$(grep -c -v -E '^[a-z]+: (ok|FAILED|noted) .' "$res")
missing=
for s in $STEPS; do
	[ "$s" = clean ] && continue
	grep -q "^$s: " "$res" || missing="$missing $s"
done
if [ "$malformed" = 0 ] && [ -z "$missing" ] && [ -z "$(tail -c 1 "$res")" ]; then
	pass "the results file the driver reads is well formed: on every line a name, ok or FAILED and the words, a line of every step but clean, and the last line ended"
else
	fail "the results file: $malformed lines of another shape, no line of:$missing"
fi
cp "$res" "$T/results"
drive sandbox -- stand-in-vm "$T/out-sandbox"
[ "$d_rc" = 0 ] && [ "$d_last" = "The SSH new-host tell in stand-in-vm: every check passed, $total cases, at least $floor wanted." ] && pass "the driver passes the sandbox's own results: $g_ok cases and its own $n_expect" || fail "the driver over the sandbox's results: exit $d_rc, \"$d_last\""
calls=$good/world/calls
[ "$(grep -c '^sshd|' "$calls")" = 24 ] && [ "$(grep -c 'launchctl|bootout' "$calls")" = 2 ] && [ "$(grep -c 'launchctl|bootstrap' "$calls")" = 2 ] && pass "the before step ran as written over a stand-in sshd, twelve configurations tested and twelve started, and guardd was stopped and started twice" || fail "the stand-ins' calls: $(cut -d'|' -f1 "$calls" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
read -r n_ok n_bad n_lines n_rc < "$T/w-b-notell/summary"
[ "$n_bad" -ge 10 ] && [ "$n_bad" -lt "$n_lines" ] && pass "a world with no tell in it fails $n_bad of the $n_lines cases: each that counts a record" || fail "the world with no tell: $n_ok ok, $n_bad failed"

# 6. Mutants of the guest and of the question script, each in its world.
while IFS='|' read -r mn mwhat mworld; do
	b=$T/w-b-$mworld
	m=$T/w-m$mn
	mtokens=$(wtokens "$mworld")
	[ -f "$b/summary" ] && [ -f "$m/summary" ] || {
		fail "mutant $mn ($mwhat): no run to compare"
		continue
	}
	read -r b_ok b_bad b_lines b_rc < "$b/summary"
	read -r m_ok m_bad m_lines m_rc < "$m/summary"
	if [ "$b_lines" != "$m_lines" ]; then
		fail "mutant $mn ($mwhat): its run made $m_lines case lines, the unmutated made $b_lines, so the run broke"
	elif [ "$b_ok $b_bad $b_rc" = "$m_ok $m_bad $m_rc" ]; then
		fail "mutant $mn ($mwhat) survives in the world [${mtokens:-as it should be}]: ok $m_ok, failed $m_bad, as the unmutated"
	else
		pass "mutant $mn ($mwhat) is told apart: in the world [${mtokens:-as it should be}] the unmutated has $b_ok ok and $b_bad failed, the mutant $m_ok ok and $m_bad failed"
	fi
done < "$T/mutants.list"

# 7. Mutants of the driver, each over the scenario its change would hide.
# dmut NN WHAT OLD NEW PASSES FAILURE [VAR=VALUE]...
dmut() {
	dm_n=$1
	dm_what=$2
	if ! "$PY" -I "$T/mutate.py" "$driver" "$T/driver-m$dm_n.sh" "$3" "$4" 2> "$T/mut-$dm_n.err" || ! sh -n "$T/driver-m$dm_n.sh"; then
		fail "mutant $dm_n ($dm_what): the text to change is not once in the driver, or the change is not shell"
		return
	fi
	dm_passes=$5
	dm_failure=$6
	shift 6
	results "$dm_passes" "$dm_failure"
	drive "base$dm_n" "$@" -- stand-in-vm "$T/out-base$dm_n"
	dm_base="$d_rc $d_last"
	results "$dm_passes" "$dm_failure"
	drive "mut$dm_n" DRIVER_FILE="$T/driver-m$dm_n.sh" "$@" -- stand-in-vm "$T/out-mut$dm_n"
	dm_mut="$d_rc $d_last"
	if [ "$dm_base" != "$dm_mut" ]; then
		pass "mutant $dm_n ($dm_what) is told apart: the driver exits $(printf '%s' "$dm_base" | cut -d' ' -f1), the mutant $(printf '%s' "$dm_mut" | cut -d' ' -f1)"
	else
		fail "mutant $dm_n ($dm_what) survives: both say \"$dm_base\""
	fi
}
dmut 26 "the floor is not compared" '[ "$passed" -ge "$FLOOR" ]' '[ "$passed" -ge 0 ]' 3 ""
dmut 27 "the floor must be passed and not met" '[ "$passed" -ge "$FLOOR" ]' '[ "$passed" -gt "$FLOOR" ]' $((floor - 1)) ""
dmut 28 "an uninstall that does not say left: none is accepted" 'expect uninstall.txt "left: none"' 'expect uninstall.txt ""' $((floor - 1)) "" FAKE_LEFT=1
dmut 29 "a guest that can reach the host is accepted" 'if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then' 'if false; then' $((floor - 1)) "" FAKE_PING=1
dmut 30 "a guest with no default gateway is accepted" '"" | *[!0-9.]* | *.*.*.*.*)' '*[!0-9.]* | *.*.*.*.*)' $((floor - 1)) "" FAKE_NOROUTE=1
dmut 31 "a FAILED line among enough passes is accepted" ' && [ "$bad" -eq 0 ]' '' $((floor - 1)) "a case failed"
dmut 32 "a guest with admin not at the screen is accepted" "[ \"\$(g <Q>stat -f %Su /dev/console<Q>)\" = admin ]" 'true' $((floor - 1)) "" FAKE_CONSOLE=root
dmut 33 "a private key in the run's folder is accepted" '[ "$private" -eq 0 ]' '[ "$private" -ge 0 ]' $((floor - 1)) "" FAKE_KEYS=2

# 8. The guest's words and paths are the product's own, where its source is in
# this tree.
sig=$root/crates/guard/src/signin.rs
if [ -f "$sig" ] && [ -f "$root/crates/control/src/lib.rs" ] && [ -f "$root/crates/policy/src/hosts.rs" ] && [ -f "$here/guest/sshagent.sh" ]; then
	grep -q 'SIGNED_HOSTS: &str = "/Library/Application Support/Guard/signed-hosts"' "$root/crates/control/src/lib.rs" && grep -q '^record=${SIGNIN_RECORD:-/Library/Application Support/Guard/signed-hosts}$' "$guest" && pass "the record's path is the product's" || fail "the record's path differs from control::paths::SIGNED_HOSTS"
	grep -q 'pub const RULE: &str = "R-039"' "$root/crates/policy/src/hosts.rs" && grep -q 'rule R-039' "$guest" && pass "the rule number is the product's" || fail "the rule number differs"
	grep -q 'had not seen a session sign in to before, {with}' "$sig" && grep -q 'with the host key {k}' "$sig" && grep -q 'with the host key SHA256:' "$guest" && pass "guard log's words the guest looks for are in the product's own" || fail "guard log's words differ from the product's"
	grep -q 'had not signed in to in this session, {with}' "$sig" && grep -q 'had not signed in to in this session' "$guest" && pass "and a known host's" || fail "a known host's words differ"
	grep -q 'within an hour' "$sig" && grep -q 'within an hour' "$guest" && pass "and the flood's line" || fail "the flood's words differ"
	grep -q '^\. "$(dirname "$0")/slot.sh"$' "$here/guest/sshagent.sh" && grep -q 'guard_label' "$here/guest/sshagent.sh" && grep -q '^\. "$(dirname "$0")/slot.sh"$' "$guest" && grep -q 'bootout "system/$(guard_label)"' "$guest" && grep -q 'bootstrap system "$(guard_plist)"' "$guest" && pass "guardd's job and plist are named by its slot, as the sibling check names them" || fail "guardd's job differs from the sibling check's"
	grep -q 'pub const SUMMARY' "$root/crates/policy/src/hosts.rs" && grep -q 'guard-ssh-agent' "$guest" && pass "the proxy is found by the program the sibling check finds it by" || fail "the proxy's program differs"
else
	echo "skip: the product's source is not in this tree, so the guest's words are not compared with it"
fi

echo "test-signin-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
