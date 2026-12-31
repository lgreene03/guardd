#!/bin/sh
# Host test of scripts/linux/rootsock-check.sh. Runs on the host, with
# no VM and no root, installs nothing and starts no guardd-linux: the check
# refuses to run off Linux or as another user than root, which is tested; its
# stand-in helpers, written inside it, are taken out and run here, the
# stand-in socket as good as root answering, a descriptor for it passed to a
# stand-in process of a session and read there; its decision-log query is
# run over a synthetic log and fails when each of eight mutants of it is put
# in; its cases are counted by section, the told section refusing nothing and
# the scripts section refusing a script's and telling an agent's; and the
# words it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-rootsock-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/rootsock-check.sh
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
	fail "rootsock-check.sh is not beside this test, at $script"
	echo "test-rootsock-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
# Unix socket paths are short on macOS: a folder of the shortest name.
T=$(mktemp -d "${TMPDIR:-/tmp}/rsc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-rootsock-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
pids=""
cleanup() {
	for p in $pids; do kill "$p" 2> /dev/null; done
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n rootsock-check.sh" || fail "sh -n rootsock-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n rootsock-check.sh" || fail "dash -n rootsock-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	OUT=$T/out SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e "$T/out" ] && [ ! -e /tmp/guard-rootsock-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in rootsock.py usersock.py recv.py send.py timed.py rec.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done
own_group=$(id -gn)

# 4. The stand-in socket as good as root answers, in the host's own group in
# place of disk, and any account may connect to it.
"$PY" -I "$T/rootsock.py" "$T/r.sock" "$own_group" > "$T/rootsock.log" 2>&1 &
pids="$pids $!"
i=0
while [ ! -S "$T/r.sock" ] && [ "$i" -lt 50 ]; do
	sleep 0.1
	i=$((i + 1))
done
got=$("$PY" -I -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(s.recv(16).decode().strip())' "$T/r.sock" 2> /dev/null)
if [ "$got" = "root's" ]; then pass "the stand-in socket as good as root answers"; else fail "the stand-in socket answered '$got'"; fi
mode=$("$PY" -I -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$T/r.sock")
if [ "$mode" = 0o666 ]; then pass "it is open to every account, mode 666"; else fail "its mode is $mode"; fi
# And its own timing helper, over it.
"$PY" -I "$T/timed.py" "$T/r.sock" 20 > "$T/timed.out" 2>&1
if grep -q '^connect-us=[0-9]* datagram-us=[0-9.]*$' "$T/timed.out"; then pass "the timing helper counts connections and datagrams"; else fail "the timing helper: $(cat "$T/timed.out")"; fi

# 5. A descriptor for it, connected by one process and passed over a Unix
# socket to another, is received and read there; and with no receiver the
# sender says so and ends.
"$PY" -I "$T/recv.py" "$T/rv.sock" > "$T/recv.out" 2>&1 &
rpid=$!
pids="$pids $rpid"
"$PY" -I "$T/send.py" "$T/r.sock" "$T/rv.sock" > "$T/send.out" 2>&1
wait "$rpid" 2> /dev/null
if grep -q '^sent$' "$T/send.out" && grep -q "^received root's$" "$T/recv.out"; then pass "a descriptor passed to a waiting process is received and read there"; else fail "descriptor passing: $(cat "$T/send.out") / $(cat "$T/recv.out")"; fi
"$PY" -I "$T/send.py" "$T/r.sock" "$T/nobody.sock" > "$T/send2.out" 2>&1 &
spid=$!
i=0
while kill -0 "$spid" 2> /dev/null && [ "$i" -lt 200 ]; do
	sleep 0.1
	i=$((i + 1))
done
if kill -0 "$spid" 2> /dev/null; then
	kill "$spid" 2> /dev/null
	fail "the sender with no receiver waits past 20 s"
else
	wait "$spid" 2> /dev/null
	[ "$?" != 0 ] && grep -q "no receiver" "$T/send2.out" && pass "the sender with no receiver ends, saying so" || fail "the sender with no receiver: $(cat "$T/send2.out")"
fi

# 6. The decision-log query, over a synthetic log, and nine ways to break it.
cat > "$T/log.jsonl" << 'EOF'
{"ts":"t0","event":"x","rule":"R-027","would":"deny","mode":"enforce","agent":{"kind":"install_script","session":"a.1"},"actor":{"path":"/usr/bin/python3","pid":5},"target":{"Socket":"/run/x/root.sock"}}
{"ts":"t1","event":"x","rule":"R-027","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"b.2"},"actor":{"path":"/usr/bin/python3","pid":6},"target":{"Socket":"/run/x/root.sock"}}
{"ts":"t2","event":"x","rule":"R-017","would":"deny","mode":"observe","agent":null,"actor":{"path":"/usr/bin/sh","pid":7},"target":{"Socket":"/run/user/1000/docker.sock"}}
not json at all
{"ts":"t3","event":"x","rule":"R-027","would":"deny","mode":"observe","agent":{"kind":"claude_code","session":"c.3"},"actor":{"path":"/usr/bin/python3","pid":8},"target":{"Socket":"/run/x/root.sock"}}
EOF
# query FROM FILTER...: the query's exit status, over the synthetic log.
query() {
	q_script=$1
	shift
	"$PY" -I "$q_script" "$T/log.jsonl" "$@" > /dev/null 2>&1
	echo $?
}
cases() {
	c_s=$1
	c_bad=""
	# case WANT FROM FILTER...
	for c in \
		"0 0 rule=R-027 would=deny kind=install_script" \
		"1 0 rule=R-027 would=deny kind=codex" \
		"0 0 rule=R-027 would=log kind=claude_code" \
		"1 2 rule=R-027 would=log" \
		"0 0 rule=R-017 kind=-" \
		"1 0 rule=R-027 kind=-" \
		"0 0 rule=R-027 would=deny mode=observe kind=claude_code" \
		"1 0 rule=R-027 would=deny mode=observe kind=install_script" \
		"0 0 target=docker.sock" \
		"1 0 target=nothing.sock" \
		"0 4 rule=R-027 mode=observe" \
		"1 5 rule=R-027"; do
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
if [ -z "$bad" ]; then pass "the query answers each of twelve cases over the synthetic log"; else fail "the query: $bad"; fi
n=0
mutants=0
mutate() {
	# mutate DESCRIPTION OLD NEW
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
	mutants=$((mutants + 1))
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

# 7. The cases, counted by section: told refuses nothing, scripts refuses a
# script's and tells an agent's, all refuses every kind; the developer is
# judged apart from a record in each.
section() { awk -v from="$1" -v to="$2" 'index($0, from) == 1 { on = 1; next } index($0, to) == 1 { on = 0 } on' "$script"; }
told=$(section "# ---- told, no foothold switch on" "# ---- scripts")
scripts=$(section "# ---- scripts" "# ---- observe mode")
all=$(section "# ---- all" "# ---- the setting kept")
count() { printf '%s\n' "$1" | grep -c -E "$2"; }
if [ "$(count "$told" ' R-[0-9]+ refused [a-z_]+$')" = 0 ] && [ "$(count "$told" ' R-[0-9]+ told [a-z_]+$')" -ge 4 ]; then pass "the told section refuses nothing and tells a script's, an agent's and a descriptor's"; else fail "the told section's verdicts"; fi
if [ "$(count "$scripts" ' R-[0-9]+ refused install_script$')" -ge 4 ] && [ "$(count "$scripts" ' R-[0-9]+ told claude_code$')" -ge 2 ] && [ "$(count "$scripts" ' R-[0-9]+ refused claude_code$')" = 0 ]; then
	pass "the scripts section refuses a script's, the script an agent starts and a descriptor for it, and tells the agent's, refusing none of its"
else
	fail "the scripts section's verdicts"
fi
if [ "$(count "$all" ' R-[0-9]+ refused claude_code$')" -ge 3 ] && [ "$(count "$all" ' R-[0-9]+ refused install_script$')" -ge 3 ] && [ "$(count "$all" ' R-[0-9]+ told [a-z_]+$')" = 0 ]; then
	pass "the all section refuses an agent's and a script's, a descriptor's and the rootless engine's, and tells none"
else
	fail "the all section's verdicts"
fi
for s in "$told" "$scripts" "$all"; do
	if [ "$(count "$s" '^judge .* developer .* none ')" -ge 1 ]; then :; else
		fail "a section holds no case of the developer's own connection with no record"
		break
	fi
done
pass "each section holds the developer's own connection with no record"
if grep -q -F -e 'judge_passed "scripts: passed to the developer' "$script" && grep -q -F -e 'judge_passed "all: passed to the developer' "$script"; then pass "a descriptor passed to the developer's own process is judged in scripts and all"; else fail "no case of a descriptor passed to the developer's own process"; fi
if grep -q -F 'recorded: $1, $t_kind' "$script"; then pass "the timing is recorded and not judged"; else fail "no recorded timing"; fi
if grep -q 'mode=observe kind=install_script' "$script"; then pass "the observe case looks for a record of the observe mode that would deny"; else fail "no observe case"; fi
if grep -q -- 'Each case fails against the build before' "$script"; then pass "the check says each case fails against the build before"; else fail "the check does not say each case fails against the build before"; fi

# 8. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	# words FILE PHRASE...: each PHRASE in FILE and in the check.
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
words crates/guard/src/linux.rs \
	"Sockets as good as root (R-027):" \
	"connection to a socket as good as root" \
	"so a session can become root through it" \
	"is refused in an install or build script's session, wherever it runs" \
	"is told, not refused, in any other, a coding agent's, a remote login's and the probe's among them" \
	"in every session, a coding agent's, a remote login's and the probe's among them, and so is a connection to a container engine's own socket (R-017)" \
	"at the cost of docker, podman, lxc and incus to every session" \
	"Told, not refused (R-027)" \
	"Enforced in part (R-027)"
words packaging/linux/guard-setup.sh \
	"sockets as good as root: told, the default: " \
	"sockets as good as root: scripts: " \
	"upgrade keeps the recorded choices"
if grep -q -F 'root-sockets={name}: ' "$root/crates/linux-client/src/exposed.rs" && grep -q -F 'root-sockets=scripts: ' "$script" && grep -q -F 'root-sockets=all: ' "$script"; then
	pass "the start line's form, root-sockets=NAME: , is the daemon's"
else
	fail "the start line's form is not the daemon's"
fi
if grep -q -F 'report socket at' "$root/crates/linux-client/src/daemon.rs"; then pass "the line the check waits for, the report socket, is the daemon's"; else fail "the daemon says no report socket line"; fi
if grep -q -F -e '--root-sockets' "$root/crates/linux-client/src/config.rs" && grep -q -F -e '--root-sockets' "$root/packaging/linux/guard-setup.sh"; then pass "--root-sockets is the daemon's and the installer's option"; else fail "--root-sockets is not both's"; fi
# No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-rootsock-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-rootsock-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
