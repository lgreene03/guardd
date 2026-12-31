#!/bin/sh
# R-046 on Linux: a session's run of a program from an open file, by
# guardd-linux's --exec-by-fd, and its set of a user. file attribute of 256
# bytes or more, by --hidden-attributes. Runs as root inside the Ubuntu VM
# linux-spike, never on a physical machine, with guardd-linux built at
# $SRC/target/release. It starts the daemon itself, with its own run name,
# and never touches an installed Guard. Its sessions are a stand-in coding
# agent, a copy of dash where the agent's root rule looks, started as root,
# which the daemon's open check does not contain, and as a disposable account
# it makes and deletes, gev1; its developer is the same account and root
# outside every session.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64.
# Each case was written to fail against the build before it, which refuses
# --exec-by-fd and --hidden-attributes as options it does not know, so the
# first start stops the check, and the off section's cases, which give
# neither, hold as they were.
#
# It checks:
#   - told (--exec-by-fd told --hidden-attributes told): the start's lines
#     and the group's pin; from a session, as root and as the account, a run
#     of a copy of true by execveat of a descriptor (a memfd, and a file
#     deleted after it was opened) and by execve of /proc/self/fd/N, each let
#     through and recorded under R-046 as would-log with the session's kind
#     and the act exec_fd; a run by the program's name, let through and not
#     recorded; a set of a user. attribute of 256, 300 and 65,536 bytes
#     recorded with its size, and of 255 bytes, of security., system.,
#     trusted.-free names and of a name that only looks like user. not; the
#     developer's own, as the account and as root outside every session, the
#     same ones let through with no record at all, and setcap as root outside
#     every session, where it is installed, unaffected;
#   - refused (--exec-by-fd refused): the three runs by descriptor refused with
#     EPERM and recorded as would-deny, the program not run, a run by name let
#     through; the developer's own let through; the attribute never refused;
#   - observe: the runs let through and recorded as would-deny in observe mode;
#   - off, as by default: neither program, no R-046 record, every operation let
#     through, the start lines saying both are off;
#   - the conflicts: --outside off with either setting, and --hidden-attributes
#     refused, each refused at the start with its reason.
# How long 300 runs of a copy of true by name and 3,000 sets of a small
# attribute take outside every session, with the programs on and off, is
# recorded, not judged. VM facts the run is for: the verifier takes both
# programs on 6.8 and 7.0 and on x86_64; the name of an execveat by descriptor
# with an empty path reads /dev/fd/N in linux_binprm.filename; setcap and a
# package's attributes are unaffected.
# outside-check.sh and cli-check.sh are run beside this check, not by it,
# and must stay at their floors.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
D=/opt/guard-evasion-check
T=/tmp/guard-evasion-check
W=$D/work
AGENT=$D/agent
DLOG=$D/log/decisions.jsonl
LOG=$W/guardd.log
PINS=/sys/fs/bpf/guard-linux
U=gev1
F=$D/attrs
pass=0
fail=0
gpid=""
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	echo "FAIL: this check runs as root inside the Linux VM, and starts a guardd-linux of its own"
	exit 2
fi
if pgrep -x guardd-linux > /dev/null; then
	echo "FAIL: a guardd-linux runs already; stop it first (guard-setup.sh uninstall)"
	exit 2
fi
if [ -e "$PINS" ]; then
	echo "FAIL: $PINS is here already, another's; this check removes only what it makes"
	exit 2
fi
[ -x "$GUARDD" ] || {
	echo "FAIL: build guardd-linux first: no $GUARDD"
	exit 2
}
. "$SRC/scripts/linux/journal-wait.sh"
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
has() { grep -qF -- "$2" "$1"; }
expect() {
	if has "$2" "$3"; then ok "$1"; else bad "$1: no \"$3\" in $2"; fi
}
expect_not() {
	if has "$2" "$3"; then bad "$1: \"$3\" in $2"; else ok "$1"; fi
}
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# record FROM FILTER...: whether the decision log holds, after its line FROM, a
# record every FILTER, KEY=VALUE, names.
record() { python3 -I "$W/rec.py" "$DLOG" "$@"; }
daemon_said() { grep -q -F -- "$1" "$LOG"; }

stop_guardd() {
	[ -n "$gpid" ] || return 0
	kill -TERM "$gpid" 2> /dev/null
	s_i=0
	while kill -0 "$gpid" 2> /dev/null && [ $s_i -lt 100 ]; do
		sleep 0.1
		s_i=$((s_i + 1))
	done
	kill -KILL "$gpid" 2> /dev/null
	wait "$gpid" 2> /dev/null
	gpid=""
}
setup_remove_pins() {
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	)
}
cleanup() {
	stop_guardd
	if [ -d "$PINS" ]; then
		setup_remove_pins > /dev/null 2>&1 || echo "evasion-check: $PINS could not be removed"
	fi
	pkill -KILL -u "$U" 2> /dev/null
	id "$U" > /dev/null 2>&1 && userdel -r "$U" 2> /dev/null
	rm -rf "${T:?}" "${D:?}"
}
trap cleanup EXIT

# start_guardd [OPTION...]: guardd-linux with the stand-in agent's root and its
# decision log, and OPTION; its start line waited for. Its record of held
# files is the check's own, so that no folder of an installed Guard is made
# and left.
g_mode=--enforce
start_guardd() {
	g_before=$(grep -c 'guardd-linux: started in' "$LOG" 2> /dev/null || true)
	nohup "$GUARDD" "$g_mode" --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run evasion-check \
		--held-file "$W/held" --decision-log "$DLOG" --stats-every 2 "$@" < /dev/null >> "$LOG" 2>&1 &
	gpid=$!
	g_i=0
	while [ "$(grep -c 'guardd-linux: started in' "$LOG" 2> /dev/null || true)" = "${g_before:-0}" ] && kill -0 "$gpid" 2> /dev/null && [ $g_i -lt 600 ]; do
		sleep 0.1
		g_i=$((g_i + 1))
	done
	sleep 0.5
	if ! kill -0 "$gpid" 2> /dev/null; then
		gpid=""
		return 1
	fi
	return 0
}
restart() {
	stop_guardd
	[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
	start_guardd "$@" || {
		bad "guardd-linux did not start and stay running with $*: $(tail -n 4 "$LOG" | tr '\n' ' ')"
		exit 1
	}
}
# S CMD: CMD in a session as root, the stand-in agent's; SA CMD: as the account;
# O CMD: outside every session as root, the developer's; OA CMD: as the account.
S() { env PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
SA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
O() { env PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }
OA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }

echo "== setup"
install -d -m 0755 -o root -g root "$D" "$W" "$T"
# Of its own, since guardd-linux closes the folder of its log to others.
install -d -m 0700 -o root -g root "${DLOG%/*}"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
cp /bin/true "$D/true-copy"
chmod 0755 "$D/true-copy"
if ! id "$U" > /dev/null 2>&1; then useradd -m -s /bin/sh "$U" || exit 2; fi
echo "an attribute is set on this file" > "$F"
chown "$U:$U" "$F"
cat > "$W/fdrun.py" << 'EOF'
import os, sys
mode, prog = sys.argv[1], sys.argv[2]
try:
    if mode == "name":
        os.execv(prog, [prog])
    src = os.open(prog, os.O_RDONLY)
    data = os.read(src, 1 << 20)
    if mode == "memfd":
        fd = os.memfd_create("evasion-check", 0)
        os.write(fd, data)
        os.fchmod(fd, 0o755)
        os.execve(fd, ["true"], {})
    elif mode == "memfd-path":
        fd = os.memfd_create("evasion-check", 0)
        os.write(fd, data)
        os.fchmod(fd, 0o755)
        os.execve("/proc/self/fd/%d" % fd, ["true"], {})
    elif mode == "deleted":
        copy = "/tmp/evasion-check-%d.deleted" % os.getpid()
        with open(copy, "wb") as f:
            f.write(data)
        os.chmod(copy, 0o755)
        fd = os.open(copy, os.O_RDONLY)
        os.unlink(copy)
        os.execve(fd, ["true"], {})
    else:
        print("unknown mode")
        sys.exit(2)
except (OSError, AttributeError) as e:
    print("refused: %s" % e)
    sys.exit(1)
EOF
cat > "$W/attr.py" << 'EOF'
import os, sys
path, name, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    os.setxattr(path, name, b"a" * size)
    print("done")
except (OSError, AttributeError) as e:
    print("refused: %s" % e)
    sys.exit(1)
EOF
cat > "$W/loop.py" << 'EOF'
import os, subprocess, sys, time
prog, path, runs, sets = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
t = time.perf_counter()
for _ in range(runs):
    subprocess.run([prog], check=False)
run = (time.perf_counter() - t) / runs * 1e6
t = time.perf_counter()
for i in range(sets):
    os.setxattr(path, "user.k", b"a" * (i % 200))
attr = (time.perf_counter() - t) / sets * 1e6
print("run-us=%.1f setxattr-us=%.1f" % (run, attr))
EOF
cat > "$W/rec.py" << 'EOF'
import json, sys
path, start = sys.argv[1], int(sys.argv[2])
want = dict(a.split("=", 1) for a in sys.argv[3:])
def get(r, k):
    a = r.get("agent") or {}
    if k == "kind":
        return a.get("kind", "")
    if k == "session":
        return a.get("session", "")
    if k == "args":
        return " ".join(r.get("args") or [])
    v = r.get(k)
    return "" if v is None else str(v)
with open(path, errors="replace") as f:
    for i, line in enumerate(f):
        if i < start or not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        good = True
        for k, v in want.items():
            got = get(r, k)
            good = good and ((v in got) if k == "args" else (got == "" if v == "-" else got == v))
        if good:
            print("recorded: " + json.dumps({"ts": r.get("ts"), "event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "mode": r.get("mode"), "args": r.get("args")})[:500])
            sys.exit(0)
sys.exit(1)
EOF
chmod 0644 "$W/fdrun.py" "$W/attr.py" "$W/loop.py" "$W/rec.py"
chmod 0755 "$W"
RUNS="memfd memfd-path deleted"

# runs_through WHO: each run by descriptor let through and recorded as would-log
# under R-046 with the act exec_fd, by the caller WHO (S or SA); each run by
# name let through and not recorded.
runs_through() {
	for m in $RUNS; do
		from=$(lines)
		$1 "python3 -I $W/fdrun.py $m $D/true-copy" > "$W/r.out"
		if grep -q '^refused' "$W/r.out"; then bad "$2: the run by $m was refused: $(cat "$W/r.out")"; else ok "$2: the run by $m is let through"; fi
		if journal_wait record "$from" rule=R-046 would=log kind=claude_code args=exec_fd > "$W/rec.out"; then ok "$2: the run by $m is recorded as would-log under R-046"; else bad "$2: no R-046 record of the run by $m"; fi
	done
	from=$(lines)
	$1 "python3 -I $W/fdrun.py name $D/true-copy" > "$W/r.out"
	sleep 0.5
	if record "$from" rule=R-046 > "$W/rec.out"; then bad "$2: a run by name was recorded: $(cat "$W/rec.out")"; else ok "$2: a run by name is let through and not recorded"; fi
}
# attrs WHO: the attribute sets, recorded where they are 256 bytes or more of a
# user. name and nowhere else.
attrs() {
	for size in 256 300 65536; do
		from=$(lines)
		$1 "python3 -I $W/attr.py $F user.payload $size" > "$W/a.out"
		if journal_wait record "$from" rule=R-046 would=log kind=claude_code args="setxattr $size" > "$W/rec.out"; then ok "$2: a user. attribute of $size bytes is told, with its size"; else bad "$2: no R-046 record of a user. attribute of $size bytes: $(cat "$W/a.out")"; fi
	done
	for case in "user.payload 255" "user.payload 0" "user.payload 100"; do
		set -- "$1" "$2" $case
		from=$(lines)
		$1 "python3 -I $W/attr.py $F $3 $4" > "$W/a.out"
		sleep 0.5
		if record "$from" rule=R-046 > "$W/rec.out"; then bad "$2: a user. attribute of $4 bytes was told"; else ok "$2: a user. attribute of $4 bytes is not told"; fi
	done
}

echo "== told"
restart --exec-by-fd told --hidden-attributes told
daemon_said "R-046: a session's run of a program from an open file, by /dev/fd/N or /proc/self/fd/N, is let through and told by Guard's BPF program (fdexec)" && ok "the start says the program for a run tells" || bad "the start does not say the program for a run tells: $(grep -F 'R-046' "$LOG" | head -n 3 | tr '\n' ' ')"
daemon_said "R-046: a session's set of a user. file attribute of 256 bytes or more, is let through and told by Guard's BPF program (xattr)" && ok "the start says the program for an attribute tells" || bad "the start does not say the program for an attribute tells"
if [ -e "$PINS/link-fdexec" ] && [ -e "$PINS/link-xattr" ]; then ok "both programs are pinned"; else bad "a pin is missing in $PINS: $(ls "$PINS" 2> /dev/null | tr '\n' ' ')"; fi
runs_through S "a session as root"
runs_through SA "a session as the account"
attrs S "a session as root"
attrs SA "a session as the account"
for name in security.capability system.posix_acl_access trusted.x users.x user; do
	from=$(lines)
	S "python3 -I $W/attr.py $F $name 300" > "$W/a.out"
	sleep 0.5
	if record "$from" rule=R-046 > "$W/rec.out"; then bad "a $name attribute of 300 bytes was told"; else ok "a $name attribute of 300 bytes is not told"; fi
done
# The developer's own: nothing recorded, nothing refused.
from=$(lines)
for m in $RUNS name; do
	O "python3 -I $W/fdrun.py $m $D/true-copy" > "$W/r.out"
	OA "python3 -I $W/fdrun.py $m $D/true-copy" > "$W/r.out"
done
O "python3 -I $W/attr.py $F user.payload 300" > "$W/a.out"
OA "python3 -I $W/attr.py $F user.payload 300" > "$W/a.out"
sleep 1
if record "$from" rule=R-046 > "$W/rec.out"; then bad "the developer's own run or attribute was recorded: $(cat "$W/rec.out")"; else ok "the developer's own runs and attribute sets, as root and as the account, are let through and not recorded"; fi
if command -v setcap > /dev/null; then
	cp /bin/true "$D/cap-copy"
	if O "$(command -v setcap) cap_net_raw+ep $D/cap-copy" > "$W/s.out"; then ok "setcap as root outside every session is unaffected"; else bad "setcap as root outside every session failed: $(cat "$W/s.out")"; fi
else
	echo "recorded: setcap is not installed in this VM, so its case is not met"
fi

echo "== refused"
restart --exec-by-fd refused --hidden-attributes told
daemon_said "R-046: a session's run of a program from an open file, by /dev/fd/N or /proc/self/fd/N, is refused by Guard's BPF program (fdexec)" && ok "the start says the program for a run refuses" || bad "the start does not say the program for a run refuses"
for m in $RUNS; do
	from=$(lines)
	S "python3 -I $W/fdrun.py $m $D/true-copy" > "$W/r.out"
	denied=$(grep -c "Operation not permitted" "$W/r.out")
	if [ "$denied" -ge 1 ]; then ok "refused: a session's run by $m is refused with EPERM"; else bad "refused: a session's run by $m was not refused: $(cat "$W/r.out")"; fi
	if journal_wait record "$from" rule=R-046 would=deny kind=claude_code args=exec_fd > "$W/rec.out"; then ok "refused: the run by $m is recorded as would-deny"; else bad "refused: no would-deny record of the run by $m"; fi
done
S "python3 -I $W/fdrun.py name $D/true-copy" > "$W/r.out"
expect_not "refused: a run by name is let through" "$W/r.out" "Operation not permitted"
O "python3 -I $W/fdrun.py memfd $D/true-copy" > "$W/r.out"
expect_not "refused: the developer's own run by descriptor is let through" "$W/r.out" "Operation not permitted"
S "python3 -I $W/attr.py $F user.payload 300" > "$W/a.out"
expect_not "refused: the attribute is never refused" "$W/a.out" "Operation not permitted"

echo "== observe"
g_mode=--observe
restart --exec-by-fd refused
g_mode=--enforce
from=$(lines)
S "python3 -I $W/fdrun.py memfd $D/true-copy" > "$W/r.out"
expect_not "observe: a session's run by descriptor is let through" "$W/r.out" "Operation not permitted"
if journal_wait record "$from" rule=R-046 would=deny mode=observe kind=claude_code args=exec_fd > "$W/rec.out"; then ok "observe: recorded as a would-deny"; else bad "observe: no would-deny record; the run said: $(tail -n 2 "$W/r.out"); recorded since: $(tail -n +"$((from + 1))" "$DLOG" | cut -c1-600 | tail -n 3); the daemon said: $(grep -v stats "$LOG" | tail -n 6 | cut -c1-300)"; fi

echo "== off, as by default"
restart
daemon_said "R-046: a session's run of a program from an open file, by /dev/fd/N or /proc/self/fd/N, is neither told nor refused, as Guard's BPF program for it (fdexec) is off" && ok "the start says the program for a run is off" || bad "the start does not say the program for a run is off"
daemon_said "R-046: a session's set of a user. file attribute of 256 bytes or more, is neither told nor refused, as Guard's BPF program for it (xattr) is off" && ok "the start says the program for an attribute is off" || bad "the start does not say the program for an attribute is off"
if [ -e "$PINS/link-fdexec" ] || [ -e "$PINS/link-xattr" ]; then bad "a pin of R-046's is here with both off"; else ok "neither program is pinned"; fi
from=$(lines)
S "python3 -I $W/fdrun.py memfd $D/true-copy" > "$W/r.out"
expect_not "off: a session's run by descriptor is let through" "$W/r.out" "Operation not permitted"
S "python3 -I $W/attr.py $F user.payload 300" > "$W/a.out"
sleep 1
if record "$from" rule=R-046 > "$W/rec.out"; then bad "off: an R-046 record was made"; else ok "off: no R-046 record"; fi

echo "== the conflicts"
stop_guardd
[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
for opts in "--outside off --exec-by-fd told" "--outside off --hidden-attributes told" "--hidden-attributes refused"; do
	# shellcheck disable=SC2086 # the options are words.
	"$GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run evasion-conflict $opts > "$W/c.out" 2>&1
	rc=$?
	if [ "$rc" != 0 ] && grep -q "outside off\|never refused" "$W/c.out"; then ok "$opts is refused at the start, with its reason"; else bad "$opts: exit $rc: $(head -n 2 "$W/c.out")"; fi
done

echo "== recorded, not judged"
restart
O "python3 -I $W/loop.py $D/true-copy $F 300 3000" > "$W/off.out"
echo "recorded: with both programs off, $(cat "$W/off.out")"
restart --exec-by-fd told --hidden-attributes told
O "python3 -I $W/loop.py $D/true-copy $F 300 3000" > "$W/on.out"
echo "recorded: with both programs on, $(cat "$W/on.out")"

echo "evasion-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
