#!/bin/sh
# Host test of the sign-in checks' shared question script
# (scripts/signin-query.py) and of the Linux check
# (scripts/linux/signin-check.sh): the questions answer right over a
# synthetic decision log and each of seventeen mutants of them is told apart; a
# log with none of R-039's records fails each case that counts a record and
# passes the three that count none; the check refuses to run, with nothing
# made, outside root, outside a virtual machine, in a container, beside a
# Guard already there, without the programs built and without a tool; its
# layout keeps the decision log's folder, which guardd-linux makes root's
# alone, apart from everything another account must enter; its floor is the
# number of its cases; its clean-up, run over stand-ins, removes the pins, the
# hierarchy, the logs, the record and the folders it made, and waits for
# guardd-linux; its refusal judgement wants a nonzero exit, either text and no
# content shown; the stand-in keys' agent of its last cases passes requests on
# and writes down what reached it, stopped and held as the check does, over
# sockets in a temporary folder and a stand-in for ssh-agent; what the check
# runs beside itself leaves its exit and its time; a wait on
# the journal is held to the clock; and each of thirty-one mutants of the
# script is told apart by one of those. Nothing here starts a VM, a daemon, an
# ssh-agent or an sshd.
#
# Usage: sh scripts/linux/test-signin-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
check=$here/signin-check.sh
query=$root/scripts/signin-query.py
standin=$here/keys-agent-standin.py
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-signin-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-signin-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$check" "$query" "$standin"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-signin-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}

# 1. Syntax.
sh -n "$check" && pass "sh -n signin-check.sh" || fail "sh -n signin-check.sh"
if command -v dash > /dev/null; then
	dash -n "$check" && pass "dash -n signin-check.sh" || fail "dash -n signin-check.sh"
fi
"$PY" -I -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$query" && pass "signin-query.py compiles" || fail "signin-query.py does not compile"

# 2. The questions, over a synthetic log, and seventeen mutants of them. The
# battery is the one place that knows each answer.
cat > "$T/battery.py" << 'EOF'
import json, subprocess, sys

query, work = sys.argv[1], sys.argv[2]


def rec(rule="R-039", would="log", sent="allow", agent=True, path="SHA256:F1", args=("new", "h1"), tripwire=None, pid=4242):
    r = {"rule": rule, "would": would, "sent": sent, "agent": {"kind": "claude_code", "session": "1.1"} if agent else None,
         "target": {"type": "socket", "path": path}, "args": list(args),
         "actor": {"pid": pid, "path": "/usr/bin/ssh"}}
    if tripwire:
        r["tripwire"] = tripwire
    return json.dumps(r)


lines = [
    rec(),
    rec(path="SHA256:F2", args=("unrecorded",)),
    rec(path="SHA256:F6", args=("unchecked", "evicted", "h6")),
    rec(path="new hosts beyond the limit", args=("summary",)),
    rec(args=("new", "h9"), pid=4300),
    rec(would="deny", sent="deny"),
    rec(would="deny", sent="allow"),
    rec(path="SHA256:F4", args=("new", "h4"), tripwire=[{"x": 1}]),
    rec(agent=False, path="SHA256:F5"),
    rec(path="SHA256:F7", args=("known", "h7")),
    rec(rule="R-007", path="SHA256:F1"),
    "not json at all",
    '{"rule": "R-039", "would": "lo',
    "[1, 2]",
    "",
]
log = work + "/log.jsonl"
open(log, "w").write("\n".join(lines) + "\n")
empty = work + "/empty.jsonl"
open(empty, "w").write("")

QUESTIONS = [
    ("told", "F1"), ("told", "F2"), ("told", "F3"), ("told", "F4"), ("told", "F5"), ("told", "F6"), ("told", "F7"), ("known", "F7"), ("known", "F1"),
    ("hint", "F1"), ("hint", "F2"), ("hint", "F4"), ("hint", "F3"), ("hint", "F6"),
    ("actor", "F1"), ("actor", "F3"),
    ("summaries",), ("all",), ("refused",), ("charged",), ("outside",), ("hosts",),
]


def line(q, a):
    return "%s =%s" % (" ".join(q), (" " + a[1]) if a[0] == 0 and a[1] else ("" if a[0] == 0 else " exit %d" % a[0]))


def ask(path, log_path, q):
    argv = [sys.executable, "-I", path, q[0], log_path] + list(q[1:])
    p = subprocess.run(argv, capture_output=True, text=True)
    return (p.returncode, p.stdout.strip())


def battery(path, log_path):
    return [ask(path, log_path, q) for q in QUESTIONS]


if sys.argv[3] == "answers":
    for q, a in zip(QUESTIONS, battery(query, log)):
        print(line(q, a))
elif sys.argv[3] == "empty":
    for q, a in zip(QUESTIONS, battery(query, empty)):
        print(line(q, a))
else:
    mutated = sys.argv[3]
    want = battery(query, log)
    got = battery(mutated, log)
    print("killed" if got != want else "SURVIVED")
EOF
"$PY" -I "$T/battery.py" "$query" "$T" answers > "$T/answers.txt"
want="told F1 = 2
told F2 = 1
told F3 = 0
told F4 = 1
told F5 = 0
told F6 = 1
told F7 = 0
known F7 = 1
known F1 = 0
hint F1 = h1
hint F2 =
hint F4 = h4
hint F3 =
hint F6 = h6
actor F1 = 4242 /usr/bin/ssh
actor F3 =
summaries = 1
all = 10
refused = 2
charged = 1
outside = 1
hosts = 4"
[ "$(cat "$T/answers.txt")" = "$want" ] && pass "the questions answer right over a log of every shape: a repeat with another hint and process, an unrecorded key, a known one, a summary, a refusal and a refusal observed, a charge, a record outside a session, another rule's, a line that is none" || {
	fail "the questions answer wrong:"
	diff "$T/answers.txt" - << EOF
$want
EOF
}
# A mutant: a copy of the script with one replacement.
mutant() { # NAME OLD NEW
	"$PY" -I - "$query" "$T/mutant-$1.py" "$2" "$3" << 'EOF'
import sys
src = open(sys.argv[1]).read()
old, new = sys.argv[3], sys.argv[4]
assert src.count(old) == 1, (old, src.count(old))
open(sys.argv[2], "w").write(src.replace(old, new))
EOF
	[ $? = 0 ] || {
		fail "mutant $1: the text to change is not once in the script"
		return
	}
	got=$("$PY" -I "$T/battery.py" "$query" "$T" "$T/mutant-$1.py")
	[ "$got" = killed ] && pass "mutant $1 is told apart" || fail "mutant $1 survives"
}
mutant rule-ignored 'r.get("rule") == RULE' 'r.get("rule") != RULE'
mutant not-told 'r.get("would") == "log"' 'r.get("would") != "log"'
mutant sent-denied 'r.get("sent") == "allow"' 'r.get("sent") == "deny"'
mutant needs-no-session 'r.get("agent") is not None' 'r.get("agent") is None'
mutant unrecorded-not-counted 'first(r) in HOSTS)
    if question == "known"' 'first(r) in ("new",))
    if question == "known"'
mutant known-is-any-host 'first(r) == "known")' 'first(r) in HOSTS)'
mutant summary-inverted 'first(r) == "summary")' 'first(r) != "summary")'
mutant refused-by-sent-only 'r.get("sent") == "deny" or r.get("would") == "deny"' 'r.get("sent") == "deny"'
mutant charged-inverted 'if r.get("tripwire"))' 'if not r.get("tripwire"))'
mutant outside-inverted 'if r.get("agent") is None)' 'if r.get("agent") is not None)'
mutant hosts-not-distinct 'return len({target(r) for r in rs if is_told(r) and first(r) in HOSTS})' 'return len([target(r) for r in rs if is_told(r) and first(r) in HOSTS])'
mutant hint-first-argument 'return a[at] if len(a) > at else ""' 'return a[0]'
mutant unchecked-not-a-host 'HOSTS = ("new", "unrecorded", "unchecked")' 'HOSTS = ("new", "unrecorded")'
mutant unchecked-hint-is-its-reason 'at = 2 if a[0] == "unchecked" else 1' 'at = 1'
mutant hint-of-the-last-record 'for r in rs:
            a = r.get("args")' 'for r in reversed(rs):
            a = r.get("args")'
mutant actor-of-the-last-record 'for r in rs:
            a = r.get("actor")' 'for r in reversed(rs):
            a = r.get("actor")'
mutant garbage-fatal '            except ValueError:
                continue' '            except ValueError:
                raise'

# 3. Against a log with none of R-039's records, what a build with no tell
# gives, the cases that count a record fail and those that count none pass,
# which the check's header says.
"$PY" -I "$T/battery.py" "$query" "$T" empty > "$T/empty.txt"
grep -q '^told F1 = 0$' "$T/empty.txt" && grep -q '^summaries = 0$' "$T/empty.txt" && grep -q '^hosts = 0$' "$T/empty.txt" && grep -q '^all = 0$' "$T/empty.txt" && grep -q '^actor F1 =$' "$T/empty.txt" \
	&& pass "against a log with no record of R-039 each count the check wants to be 1, 8, 10 or 11 is 0 and its actor is none, so each of those cases fails" || fail "the empty log's answers: $(tr '\n' ' ' < "$T/empty.txt")"
grep -q '^refused = 0$' "$T/empty.txt" && grep -q '^charged = 0$' "$T/empty.txt" && grep -q '^outside = 0$' "$T/empty.txt" \
	&& pass "and the three that count none say 0, passing for want of a record, which is why the check also wants its told counts" || fail "the empty log's none-counts"
grep -q '\[ "\$out" = "8 1" \]' "$check" && grep -q '\[ "\$out" = 10 \]' "$check" && grep -q '\[ "\$1" = 0 \] && \[ "\$2" = 0 \] && \[ "\$3" = 0 \] && \[ "\$4" -ge 10 \]' "$check" \
	&& pass "the check wants eight told with one summary, ten hosts, and none refused, charged or outside" || fail "the check's expectations are not those counts"

# 4. The refusals, over stand-ins that record any call that changes state, so
# that nothing here is made.
mkdir -p "$T/bin" "$T/src/target/release" "$T/src/scripts/linux"
for name in install useradd userdel usermod groupdel mkdir cp chmod rm rmdir pkill kill nohup systemd-run systemctl loginctl runuser ssh-keygen; do
	cat > "$T/bin/$name" << EOF
#!/bin/sh
printf '$name|%s\n' "\$*" >> "$T/calls"
exit 0
EOF
	chmod 755 "$T/bin/$name"
done
cat > "$T/bin/id" << EOF
#!/bin/sh
case "\$1" in -u) echo "\${FAKE_UID:-0}" ;; *) exit 1 ;; esac
EOF
cat > "$T/bin/systemd-detect-virt" << 'EOF'
#!/bin/sh
case "$*" in
*--container*) exit "${FAKE_CONTAINER:-1}" ;;
*) exit "${FAKE_VIRT:-0}" ;;
esac
EOF
cat > "$T/bin/pgrep" << 'EOF'
#!/bin/sh
exit "${FAKE_PGREP:-1}"
EOF
chmod 755 "$T/bin/id" "$T/bin/systemd-detect-virt" "$T/bin/pgrep"
for name in ssh ssh-add ssh-agent python3 setpriv ss sha256sum getent date ps timeout; do
	printf '#!/bin/sh\nexit 0\n' > "$T/bin/$name"
	chmod 755 "$T/bin/$name"
done
: > "$T/calls"
# run NAME [VAR=VALUE]...: the check, with only the stand-ins on its path.
run() {
	r_name=$1
	shift
	: > "$T/calls"
	env -i HOME="$T" SRC="$T/src" PATH="$T/bin" "$@" /bin/sh "${RUN_SCRIPT:-$check}" > "$T/run-$r_name.txt" 2>&1
	r_rc=$?
	r_text=$(cat "$T/run-$r_name.txt")
	r_calls=$(wc -l < "$T/calls" | tr -d ' ')
}
refused() { # NAME TEXT: exit 2, says TEXT, no stand-in called, nothing made
	[ "$r_rc" = 2 ] && printf '%s' "$r_text" | grep -q -F -- "$2" && [ "$r_calls" = 0 ] && [ ! -e /opt/guard-signin-check ] && pass "refuses $1, saying \"$2\", having changed nothing" \
		|| fail "$1: exit $r_rc, said \"$(printf '%s' "$r_text" | head -n 2 | tr '\n' ' ')\", $r_calls calls"
}
run notroot FAKE_UID=1000
refused "outside root" "run as root"
run notvm FAKE_VIRT=1
refused "outside a virtual machine" "this is not a virtual machine"
run incontainer FAKE_CONTAINER=0
refused "in a container" "this is a container"
run already FAKE_PGREP=0
refused "beside a guardd-linux already running" "already here"
run unbuilt
refused "without guardd-linux built" "build guardd-linux first"
printf '#!/bin/sh\n' > "$T/src/target/release/guardd-linux"
chmod 755 "$T/src/target/release/guardd-linux"
run halfbuilt
refused "without guard-ssh-agent built" "build guard-ssh-agent first"
cp "$T/src/target/release/guardd-linux" "$T/src/target/release/guard-ssh-agent"
run noquery
refused "without the question script" "signin-query.py is not here"
cp "$query" "$T/src/scripts/signin-query.py"
run nostandin
refused "without the stand-in keys' agent" "keys-agent-standin.py is not here"
cp "$standin" "$T/src/scripts/linux/keys-agent-standin.py"
run noproto
refused "without the check that releases the hierarchy" "daemon-check.sh is not here"
printf '#!/bin/sh\n' > "$T/src/scripts/linux/daemon-check.sh"
rm -f "$T/bin/ss"
run notool
refused "without a tool it uses" "ss is not here"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/ss"
chmod 755 "$T/bin/ss"
rm -f "$T/bin/systemd-detect-virt"
run novirt
refused "where a virtual machine cannot be told" "virtual machine"

# 5. The audit of a copy of the script: what a mutant of it must fail. It
# gives the first aspect that is wrong, or nothing.
audit() { # FILE
	a=$1
	grep -q -e 'SSH_OPTS="-n -T ' "$a" || {
		echo "ssh is not given -T"
		return
	}
	# The layout: the log, guardd's own log and the record in the folder
	# guardd-linux makes root's alone, and the folder of everything another
	# account enters outside it.
	logd=$(sed -n 's/^LOGD=\(.*\)$/\1/p' "$a")
	w=$(sed -n 's/^W=\(.*\)$/\1/p' "$a")
	[ -n "$logd" ] && [ -n "$w" ] || {
		echo "no LOGD or W"
		return
	}
	for v in LOG GUARDD_LOG RECORD; do
		val=$(sed -n "s/^$v=\(.*\)\$/\1/p" "$a" | sed "s|\\\$LOGD|$logd|; s|\\\$W|$w|")
		case $val in "$logd"/*) ;; *)
			echo "$v is not in the log's folder: $val"
			return
			;;
		esac
	done
	case $w in "$logd" | "$logd"/* | /) echo "W is inside the log's folder" ; return ;; esac
	case $logd in "$w" | "$w"/*) echo "the log's folder is inside W"; return ;; esac
	# Everything another account runs or reads is under W alone.
	for need in '"$W/bin/guard-ssh-agent"' '"$W/agent"' '"$W/forced.sh"' '"$W/authorized_keys"' '"$W/stranger.py"'; do
		grep -q -F -e "$need" "$a" || {
			echo "no use of $need"
			return
		}
	done
	grep -q -e '--decision-log "\$LOG"' "$a" || {
		echo "guardd-linux is not given the log by LOG"
		return
	}
	# The floor is the cases, each one judge at the start of a line.
	floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$a")
	judges=$(grep -c '^judge ' "$a")
	[ -n "$floor" ] && [ "$floor" = "$judges" ] || {
		echo "the floor is ${floor:-none}, the cases are $judges"
		return
	}
	grep -q 'at least $FLOOR wanted' "$a" && grep -q '"$pass" -ge "$FLOOR"' "$a" || {
		echo "the count is not judged against the floor"
		return
	}
	# The cases the header names have a section of their own.
	for c in first again second developer flood file unreadable never strangers hold restart stalled full; do
		grep -q "^echo \"== $c\"" "$a" && grep -q "^#   $c " "$a" || {
			echo "case $c is missing from the header or the body"
			return
		}
	done
	grep -q -e '--test-agent-hold 3000' "$a" && grep -q -e '\[ "\$ms" -ge 3000 \] && \[ "\$ms" -le 7000 \]' "$a" || {
		echo "the hold case is not bounded at 3000 and 7000 ms"
		return
	}
	grep -q -F '[ "$ms" -ge 29000 ] && [ "$ms" -le 40000 ]' "$a" && grep -q -F 'timeout -k 5 90 runuser' "$a" || {
		echo "a session's ssh told no is not bounded at 29 and 40 s, or what runs beside the check is not bounded"
		return
	}
	# The agent is stopped once, named for the clean-up before it is, and let
	# go on before the developer's answer is wanted.
	[ "$(grep -c 'kill -STOP' "$a")" = 1 ] && [ "$(grep -A 1 '^stopped=\$keys_pid$' "$a" | tail -n 1)" = 'kill -STOP "$stopped"' ] || {
		echo "the agent is stopped before the clean-up knows of it"
		return
	}
	[ "$(sed -n '/^kill -STOP/,/^ended own/p' "$a" | grep -c '^kill -CONT "\$stopped"$')" = 1 ] || {
		echo "the agent is not let go on before the developer's answer is wanted"
		return
	}
	[ "$(sed -n '/^begin three/,/^kill -CONT/p' "$a" | grep -c 'kill "$(cat "$H/three.pid")"')" = 1 ] || {
		echo "no ssh is ended while its request waits, before the agent goes on"
		return
	}
	grep -q -F '"4 connections, 2 with nothing sent, 1 requests of sessions"' "$a" || {
		echo "what reached the stopped agent is not judged"
		return
	}
	[ "$(sed -n '/^: > "$KEYS\/hold"$/,/^rm -f "$KEYS\/hold"$/p' "$a" | grep -c -F '[ "$out" = "1 requests of sessions" ]')" = 1 ] && [ "$(grep -B 1 '^: > "$KEYS/hold"$' "$a" | head -n 1)" = 'before=$(wc -l < "$SEEN")' ] || {
		echo "what reached the agent while a session holds every connection is not judged"
		return
	}
	grep -q 'systemd-detect-virt --quiet --vm' "$a" && grep -q 'systemd-detect-virt --quiet --container && refuse' "$a" || {
		echo "the virtual machine and container refusals are not both there"
		return
	}
	grep -q 'actor "\$LOG"' "$a" && grep -q 'readlink -e /usr/bin/ssh' "$a" || {
		echo "the process of the told record is not judged"
		return
	}
	# The clean-up, over stand-ins.
	sed -n '/^alive() {/,/^}/p; /^stop_guardd() {/,/^}/p; /^cleanup() {/,/^}/p' "$a" > "$T/functions.sh"
	[ -s "$T/functions.sh" ] || {
		echo "no clean-up functions"
		return
	}
	cleanup_audit "$a"
}
# cleanup_audit FILE: the functions in $T/functions.sh run in a sandbox.
cleanup_audit() {
	sb=$T/sandbox
	rm -r -f "$sb"
	mkdir -p "$sb/bin" "$sb/pins" "$sb/logd" "$sb/w" "$sb/run/agent" "$sb/run/sshd" "$sb/src/scripts/linux"
	: > "$sb/calls"
	: > "$sb/pins/link-a"
	: > "$sb/pins/map-b"
	: > "$sb/logd/decisions.jsonl"
	: > "$sb/logd/decisions.jsonl.1"
	: > "$sb/logd/guardd.log"
	: > "$sb/logd/signed-hosts"
	: > "$sb/logd/signed-hosts.new"
	: > "$sb/w/sshd-a.pid"
	echo 4242 > "$sb/w/sshd-a.pid"
	: > "$sb/run/agent/ask.sock"
	for name in systemctl loginctl pkill userdel groupdel getent sleep; do
		printf '#!/bin/sh\nprintf "%s|%%s\\n" "$*" >> "%s/calls"\nexit 0\n' "$name" "$sb" > "$sb/bin/$name"
		chmod 755 "$sb/bin/$name"
	done
	# id succeeds for the stand-in accounts, ps says the daemon is gone after
	# the first look, so that a wait for it ends.
	printf '#!/bin/sh\nexit 0\n' > "$sb/bin/id"
	printf '#!/bin/sh\nprintf "ps|%%s\\n" "$*" >> "%s/calls"\nif [ -f "%s/ps-seen" ]; then echo ""; else : > "%s/ps-seen"; echo S; fi\n' "$sb" "$sb" "$sb" > "$sb/bin/ps"
	printf '#!/bin/sh\nprintf "daemon-check|%%s\\n" "$*" >> "%s/calls"\nexit 0\n' "$sb" > "$sb/src/scripts/linux/daemon-check.sh"
	chmod 755 "$sb/bin/id" "$sb/bin/ps"
	cat > "$sb/harness.sh" << EOF
PATH="$sb/bin:/usr/bin:/bin"
ACCOUNT=gsign
proxy_account=guard-ssh-9
UNIT=guard-signin-proxy
HOSTS="a"
W="$sb/w"
LOGD="$sb/logd"
LOG="\$LOGD/decisions.jsonl"
GUARDD_LOG="\$LOGD/guardd.log"
RECORD="\$LOGD/signed-hosts"
PINS="$sb/pins"
ASK="$sb/run/agent/ask.sock"
SRC="$sb/src"
made_dir=yes
made_sshd=yes
gpid=4242
stopped=7777
kill() { printf 'kill|%s\n' "\$*" >> "$sb/calls"; return 0; }
wait() { return 0; }
rmdir() { case "\$1" in "$sb"/*) command rmdir "\$@" ;; *) printf 'rmdir|%s\n' "\$*" >> "$sb/calls" ;; esac; }
. "$T/functions.sh"
trap '' EXIT
cleanup
EOF
	# kill, wait and rmdir are shell functions here, so that no process is
	# signalled and no folder outside the sandbox is touched.
	/bin/sh "$sb/harness.sh" > "$sb/out.txt" 2>&1
	for f in "$sb/pins/link-a" "$sb/pins/map-b" "$sb/logd/decisions.jsonl" "$sb/logd/decisions.jsonl.1" "$sb/logd/guardd.log" "$sb/logd/signed-hosts" "$sb/logd/signed-hosts.new"; do
		[ ! -e "$f" ] || {
			echo "the clean-up left $(basename "$f")"
			return
		}
	done
	[ ! -d "$sb/pins" ] || {
		echo "the clean-up left the pins' folder"
		return
	}
	[ ! -d "$sb/logd" ] || {
		echo "the clean-up left the log's folder it made"
		return
	}
	[ ! -d "$sb/w" ] || {
		echo "the clean-up left the check's folder"
		return
	}
	grep -q '^daemon-check|release' "$sb/calls" || {
		echo "the clean-up did not release the cgroup hierarchy"
		return
	}
	[ "$(grep -c '^ps|' "$sb/calls")" -ge 2 ] || {
		echo "the clean-up did not look at guardd-linux again to wait for it to end"
		return
	}
	grep -q '^kill|-TERM 4242' "$sb/calls" || {
		echo "the clean-up did not stop guardd-linux"
		return
	}
	grep -q '^kill|-KILL 4242' "$sb/calls" || {
		echo "the clean-up did not end guardd-linux for good after waiting"
		return
	}
	grep -q '^kill|4242' "$sb/calls" || grep -q '^kill|' "$sb/calls" || {
		echo "the clean-up did not stop the stand-in servers"
		return
	}
	[ "$(grep -e '^kill|-CONT 7777$' -e '^systemctl|stop guard-signin-proxy.service$' "$sb/calls" | head -n 1)" = 'kill|-CONT 7777' ] || {
		echo "the clean-up does not let a stopped agent go on before it stops the proxy"
		return
	}
	grep -q '^systemctl|stop guard-signin-proxy.service' "$sb/calls" && grep -q '^systemctl|reset-failed guard-signin-proxy.service' "$sb/calls" || {
		echo "the clean-up did not stop and reset the proxy's unit"
		return
	}
	grep -q '^userdel|-r gsign' "$sb/calls" && grep -q '^userdel|guard-ssh-9' "$sb/calls" || {
		echo "the clean-up did not remove the accounts"
		return
	}
	grep -q '^rmdir|/run/guard-linux-agent' "$sb/calls" && grep -q '^rmdir|/run/sshd' "$sb/calls" || {
		echo "the clean-up does not remove the folders guardd-linux and the check made in /run"
		return
	}
}
audit "$check" > "$T/audit.txt"
[ ! -s "$T/audit.txt" ] && pass "the check's layout, floor, cases, bounds and clean-up are as designed: $(grep -c '^judge ' "$check") cases, a floor of $(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$check")" || fail "the check: $(cat "$T/audit.txt")"
# The stand-in keys' agent, over a stand-in for ssh-agent that answers a list
# with an empty one and anything else with success.
cat > "$T/standin.py" << 'EOF'
import os, signal, socket, struct, subprocess, sys, tempfile, time

standin = sys.argv[1]
folder = tempfile.mkdtemp(dir=sys.argv[2])
backend = folder + "/backend.py"
open(backend, "w").write("#!" + sys.executable + '''
import os, socket, sys, threading
def serve(c):
    while (h := c.recv(4)):
        body = c.recv(int.from_bytes(h, "big"))
        c.sendall(bytes([0, 0, 0, 5, 12, 0, 0, 0, 0]) if body[0] == 11 else bytes([0, 0, 0, 1, 6]))
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[3]); s.listen(8)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
''')
os.chmod(backend, 0o755)
sock, log = folder + "/a", folder + "/seen.log"
agent = subprocess.Popen([sys.executable, "-I", standin, "-D", "-a", sock], env={"PATH": "/usr/bin:/bin", "KEYS_AGENT_BACKEND": backend})
LIST, BIND = struct.pack(">IB", 1, 11), struct.pack(">IB", 3, 27) + b"xy"
EMPTY, DONE = bytes([0, 0, 0, 5, 12, 0, 0, 0, 0]), bytes([0, 0, 0, 1, 6])


def connect():
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(5.0)
    c.connect(sock)
    return c


def quiet(c):
    c.settimeout(0.4)
    try:
        c.recv(1)
        return False
    except socket.timeout:
        return True
    finally:
        c.settimeout(5.0)


def until(want):
    for _ in range(100):
        if sorted(open(log).read().splitlines()) == want:
            return True
        time.sleep(0.05)
    return False


try:
    for _ in range(200):
        try:
            one = connect()
            break
        except OSError:
            time.sleep(0.02)
    one.sendall(BIND)
    passed = one.recv(64) == DONE
    one.sendall(LIST)
    passed = passed and one.recv(64) == EMPTY
    one.close()
    print("passes-on", passed and until(["1 11", "1 27", "1 end 2"]))
    os.kill(agent.pid, signal.SIGSTOP)
    first, second, own = connect(), connect(), connect()
    first.sendall(BIND)
    own.sendall(LIST)
    still = quiet(own) and quiet(first)
    second.close()
    os.kill(agent.pid, signal.SIGCONT)
    print("stopped", still and own.recv(64) == EMPTY and first.recv(64) == DONE)
    own.close()
    first.close()
    print("tells-what-reached-it", until(["1 11", "1 27", "1 end 2", "2 27", "2 end 1", "3 end 0", "4 11", "4 end 1"]))
    open(folder + "/hold", "w").close()
    first, own = connect(), connect()
    first.sendall(BIND)
    own.sendall(LIST)
    held = own.recv(64) == EMPTY and quiet(first)
    os.remove(folder + "/hold")
    print("holds", held and first.recv(64) == DONE)
finally:
    os.kill(agent.pid, signal.SIGCONT)
    agent.terminate()
    agent.wait(5)
EOF
"$PY" -I "$T/standin.py" "$standin" "$T" > "$T/standin.txt" 2>&1
[ "$(cat "$T/standin.txt")" = "passes-on True
stopped True
tells-what-reached-it True
holds True" ] && pass "the stand-in keys' agent passes requests on, answers what came while it was stopped once it goes on, writes down each request and a connection with none, and holds a binding alone" || fail "the stand-in keys' agent: $(tail -n 4 "$T/standin.txt" | tr '\n' ' ')"

# What the check runs beside itself, with a timeout that drops its own words
# and those that name the account.
mkdir -p "$T/beside" "$T/bbin"
printf '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n' > "$T/bbin/timeout"
printf '#!/bin/sh\nexec "%s" -c "import time; print(time.time_ns())"\n' "$PY" > "$T/bbin/date"
chmod 755 "$T/bbin/timeout" "$T/bbin/date"
sed -n '/^begin() {/,/^}/p; /^ended() {/,/^}/p; /^failed_in_time() {/,/^}/p' "$check" > "$T/beside.sh"
cat > "$T/beside-harness.sh" << EOF
PATH="$T/bbin:/usr/bin:/bin"
W="$T/beside" ACCOUNT=gsign asock=/none H=/none
. "$T/beside.sh"
begin a sh -c 'sleep 1; echo said; echo "Permission denied (publickey)." >&2; exit 255'
begin b sleep 4
ended b 1 && echo "b ended"
echo "\$out"
ended a 10 && [ "\$rc" = 255 ] && [ "\$ms" -ge 1000 ] && [ "\$ms" -le 9000 ] && echo "a judged"
failed_in_time && echo "a in time"
ms=30500
failed_in_time && echo "30.5 s in time"
rc=0
failed_in_time && echo "exit 0 in time"
wait
EOF
/bin/sh "$T/beside-harness.sh" > "$T/beside.txt" 2>&1
[ "$(cat "$T/beside.txt")" = "b has not ended after 1 s
a judged
30.5 s in time" ] && pass "what runs beside the check leaves its exit and its time, one that has not ended is said, and a session's ssh is told no only by an exit of 255 in 29 to 40 s" || fail "what runs beside the check: $(tr '\n' ' ' < "$T/beside.txt")"

# A wait on the journal is held to the clock however slow each look is.
sed -n '/^journal_says() {/,/^}/p' "$check" > "$T/says-in-time.sh"
cat > "$T/bbin/journalctl" << 'EOF'
#!/bin/sh
sleep "$FAKE_SLOW"
case "$*" in *_SYSTEMD_INVOCATION_ID=now*) echo "$FAKE_SAYS" ;; *) echo "an earlier run: it had gone" ;; esac
EOF
cat > "$T/bbin/systemctl" << 'EOF'
#!/bin/sh
echo "$FAKE_RUN"
EOF
chmod 755 "$T/bbin/journalctl" "$T/bbin/systemctl"
in_time() { # SLOW SAYS [RUN]: whether "gone" is said within 2 s
	PATH="$T/bbin:/usr/bin:/bin" FAKE_SLOW=$1 FAKE_SAYS=$2 FAKE_RUN=${3-now} UNIT=u /bin/sh -c 'date() { command -p date "$@"; }; . "$1"; journal_says gone 2' sh "$T/says-in-time.sh"
}
in_time 0 "it had gone" && ! in_time 4 "it had gone" && ! in_time 0 "nothing" && pass "a line in the journal counts within its seconds by the clock, and not from a look that took longer" || fail "the wait on the journal is not held to the clock"
! in_time 0 "nothing" && ! in_time 0 "it had gone" "" && in_time 0 "it had gone" now && pass "a line an earlier run left in the journal does not count, nor any while the proxy is not running" || fail "a line an earlier run left in the journal counts"
rm -f "$T/bbin/systemctl"

# 6. The judgement of a refusal, over stand-in commands.
sed -n '/^refusal() {/,/^}/p' "$check" > "$T/refusal.sh"
cat > "$T/refusal-harness.sh" << EOF
fp_of() { case "\$1" in a) echo AAAAfingerprintAAAA ;; b) echo BBBBfingerprintBBBB ;; esac; }
. "$T/refusal.sh"
"\$@"
EOF
cat > "$T/says.sh" << 'EOF'
#!/bin/sh
# says EXIT TEXT: print TEXT, exit EXIT
printf '%s\n' "$2"
exit "$1"
EOF
refusal_case() { # EXPECT WHAT EXIT TEXT
	/bin/sh "$T/refusal-harness.sh" refusal sh "$T/says.sh" "$3" "$4" > /dev/null 2>&1
	rc=$?
	if [ "$1" = yes ] && [ $rc = 0 ]; then pass "a refusal is judged right: $2"; elif [ "$1" = no ] && [ $rc != 0 ]; then pass "a refusal is judged right: $2"; else fail "a refusal judged wrong ($2): exit $rc"; fi
}
refusal_case yes "exit 1 with Permission denied" 1 "cat: x: Permission denied"
refusal_case yes "exit 1 with Operation not permitted" 1 "cat: x: Operation not permitted"
refusal_case no "exit 0 with Permission denied" 0 "cat: x: Permission denied"
refusal_case no "exit 1 with none of the two texts" 1 "cat: x: No such file or directory"
refusal_case no "exit 1 with Permission denied and a fingerprint of the record shown" 1 "Permission denied AAAAfingerprintAAAA"
refusal_case no "exit 1 with Operation not permitted and the other fingerprint shown" 1 "Operation not permitted BBBBfingerprintBBBB"

# 7. Mutants of the check, each told apart by the audit or by a refusal case.
script_mutant() { # NAME OLD NEW
	"$PY" -I - "$check" "$T/script-$1.sh" "$2" "$3" << 'EOF'
import sys
src = open(sys.argv[1]).read()
old, new = sys.argv[3], sys.argv[4]
assert src.count(old) == 1, (old, src.count(old))
open(sys.argv[2], "w").write(src.replace(old, new))
EOF
	[ $? = 0 ] || {
		fail "script mutant $1: the text to change is not once in the script"
		return
	}
	audit "$T/script-$1.sh" > "$T/audit-$1.txt"
	if [ -s "$T/audit-$1.txt" ]; then
		pass "script mutant $1 is told apart: $(head -n 1 "$T/audit-$1.txt")"
		return
	fi
	# Not the audit's: the refusal judgement.
	sed -n '/^refusal() {/,/^}/p' "$T/script-$1.sh" > "$T/refusal.sh"
	killed=no
	/bin/sh "$T/refusal-harness.sh" refusal sh "$T/says.sh" 1 "cat: x: Operation not permitted" > /dev/null 2>&1 || killed=yes
	/bin/sh "$T/refusal-harness.sh" refusal sh "$T/says.sh" 0 "cat: x: Permission denied" > /dev/null 2>&1 && killed=yes
	/bin/sh "$T/refusal-harness.sh" refusal sh "$T/says.sh" 1 "Permission denied AAAAfingerprintAAAA" > /dev/null 2>&1 && killed=yes
	sed -n '/^refusal() {/,/^}/p' "$check" > "$T/refusal.sh"
	[ "$killed" = yes ] && pass "script mutant $1 is told apart by the refusal cases" || fail "script mutant $1 survives"
}
script_mutant ssh-not-given-T 'SSH_OPTS="-n -T ' 'SSH_OPTS="-n '
script_mutant log-beside-the-programs 'LOG=$LOGD/decisions.jsonl' 'LOG=$W/decisions.jsonl'
script_mutant guardd-log-beside-the-programs 'GUARDD_LOG=$LOGD/guardd.log' 'GUARDD_LOG=$W/guardd.log'
script_mutant record-beside-the-programs 'RECORD=$LOGD/signed-hosts' 'RECORD=$W/signed-hosts'
script_mutant programs-in-the-log-folder 'W=/opt/guard-signin-check' 'W=/var/lib/guard-linux/guard-signin-check'
script_mutant floor-one-more 'FLOOR=39' 'FLOOR=40'
script_mutant floor-not-judged '[ "$fail" = 0 ] && [ "$pass" -ge "$FLOOR" ]' '[ "$fail" = 0 ]'
script_mutant pins-not-removed '	for pin in "$PINS"/link-* "$PINS"/map-*; do' '	for pin in "$PINS"/nothing-*; do'
script_mutant pins-folder-kept '	rmdir "$PINS" 2> /dev/null
' ''
script_mutant hierarchy-not-released '	env SRC="$SRC" sh "$SRC/scripts/linux/daemon-check.sh" release > /dev/null 2>&1
' ''
script_mutant logs-kept '	rm -f "$LOG" "$LOG.1" "$LOG.2" "$LOG.3" "$LOG.4" "$LOG.5" "$GUARDD_LOG" "$RECORD" "$RECORD.new"
' ''
script_mutant log-folder-kept '	[ "$made_dir" = yes ] && rmdir "$LOGD" 2> /dev/null
' ''
script_mutant run-folder-kept '	rm -rf "${W:?}"
' ''
script_mutant guardd-not-stopped '	stop_guardd
	systemctl stop "$UNIT.service" 2> /dev/null
	systemctl reset-failed' '	systemctl stop "$UNIT.service" 2> /dev/null
	systemctl reset-failed'
script_mutant guardd-not-waited-for '	while alive "$gpid" && [ $s_i -lt 100 ]; do
		sleep 0.1
		s_i=$((s_i + 1))
	done
' ''
script_mutant agent-folder-kept '	rmdir /run/guard-linux-agent 2> /dev/null
' ''
script_mutant sshd-folder-kept '	[ "$made_sshd" = yes ] && rmdir /run/sshd 2> /dev/null
' ''
script_mutant hold-unbounded '[ "$ms" -le 7000 ]' '[ "$ms" -le 70000 ]'
script_mutant hold-not-held '--test-agent-hold 3000' '--test-agent-hold 30'
script_mutant container-not-refused 'systemd-detect-virt --quiet --container && refuse' 'systemd-detect-virt --quiet --container-never && refuse'
script_mutant refusal-needs-no-nonzero-exit '[ "$r_rc" -ne 0 ] && printf' 'printf'
script_mutant refusal-needs-one-text 'grep -q -E '"'"'Permission denied|Operation not permitted'"'"' &&' 'grep -q -E '"'"'Permission denied'"'"' &&'
script_mutant refusal-shows-content ' && ! printf '"'"'%s'"'"' "$out" | grep -q -F -e "$(fp_of a)" -e "$(fp_of b)"' ''
script_mutant told-no-unbounded '[ "$ms" -le 40000 ]' '[ "$ms" -le 90000 ]'
script_mutant beside-unbounded 'timeout -k 5 90 runuser' 'runuser'
script_mutant stopped-unknown-to-the-clean-up 'stopped=$keys_pid
kill -STOP "$stopped"' 'kill -STOP "$keys_pid"
stopped=$keys_pid'
script_mutant agent-left-stopped-by-the-clean-up '	[ -n "$stopped" ] && kill -CONT "$stopped" 2> /dev/null
' ''
script_mutant agent-never-let-go-on 'kill -CONT "$stopped"
stopped=""
' 'stopped=""
'
script_mutant reached-the-agent-not-judged '2 with nothing sent, 1 requests of sessions" ]' '2 with nothing sent" ]'
script_mutant full-requests-not-judged '[ "$out" = "1 requests of sessions" ]' 'true'
script_mutant process-not-judged 'actor "$LOG"' 'actors "$LOG"'

echo "test-signin-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
