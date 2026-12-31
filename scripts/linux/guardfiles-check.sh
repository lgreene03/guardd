#!/bin/sh
# Guard's own files and programs kept from a session's rename, removal,
# change of mode, owner or size, and from its signal, by guardd-linux's
# --guard-files and --guard-signals: refused, told, off as by default, and in
# observe mode. Runs as root inside the Ubuntu VM linux-spike, never on a
# physical machine, with guardd-linux built at $SRC/target/release. It starts
# the daemon itself, with its own run name, and never touches an installed
# Guard: its places are decoys it makes and names with --test-guard-place,
# never Guard's real files, a file, a program that is a copy of sleep, an
# empty folder and a folder with a file in it, in one folder of their own,
# beside a file of the same folder that is no decoy. Its sessions are a
# stand-in coding agent, a copy of dash where the agent's root rule looks,
# started as root, which the daemon's open check does not contain, and as a
# disposable account it makes and deletes, ggf1; its developer is the same
# account and root outside every session.
# It checks:
#   - refused: the start's lines and the five pins of the files' group and
#     the signal program's; from a session, as root and as the account, the
#     rename of a decoy, its rename over another file, an exchange of two
#     names, its removal, its mode, its owner, its size by truncate and by an
#     open that truncates, the rename and removal of a decoy folder, and the
#     rename of the folder above the decoys, each refused with EPERM, each
#     leaving the decoy as it was, each recorded under R-008 with the
#     session's kind; a change of times alone, and the same operations on a
#     file of the folder that is no decoy, let through and not recorded; a
#     decoy the developer replaced refused again within seven seconds, which
#     is the survey's five; a decoy program's signal from a session, any but
#     0, refused, signal 0 let through, a program that is no decoy's signal
#     let through;
#   - in the same start, the developer's own operations, as the account and
#     as root outside every session, the same ones, let through with no
#     record at all, the decoys changed and put back;
#   - told: the same operations let through and recorded as would-log under
#     R-008, the decoys changed;
#   - observe: let through and recorded as would-deny in observe mode;
#   - off, as by default: none of the six pins, every operation let through
#     with no R-008 record, the start line saying it is off; and each program
#     alone, the signal program with no files' pins and the reverse;
#   - the conflicts: --outside off with either setting, and a decoy named with
#     both settings off, each refused at the start with its reason.
# How long 3,000 renames and 3,000 changes of mode of a file take outside
# every session, with the programs on and off, is recorded, not judged. The
# check run again against the VM's other kernel shows what each kernel does
# with the group: where the kernel will not load it, the start line and the
# journal say so and the refused section is not met, which is a result.
# outside-check.sh and cli-check.sh are run beside this check, not by it,
# and must stay at their floors. Each case fails against the build before:
# that build's guardd-linux refuses --guard-files and --guard-signals, so the
# first start of the refused section stops the check, and the off section's
# cases, which give neither, hold as they were.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
D=/opt/guard-guardfiles-check
T=/tmp/guard-guardfiles-check
W=$D/work
AGENT=$D/agent
DLOG=$W/decisions.jsonl
LOG=$W/guardd.log
PINS=/sys/fs/bpf/guard-linux
U=ggf1
G=$T/decoys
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
# A look at the journal, or at the decision log, straight after an action
# waits for its line (journal-wait.sh).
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
# lines: the decision log's length now, to look after it.
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# record FROM FILTER...: whether the decision log holds, after its line FROM,
# a record every FILTER, KEY=VALUE, names; the first printed.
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
# setup_remove_pins: guard-setup.sh's own remove_pins, its text taken from
# the tree, since the script refuses to be read as a library by root.
setup_remove_pins() {
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	)
}
cleanup() {
	[ -z "${prog_pid:-}" ] || kill -KILL "$prog_pid" 2> /dev/null
	[ -z "${plain_pid:-}" ] || kill -KILL "$plain_pid" 2> /dev/null
	stop_guardd
	if [ -d "$PINS" ]; then
		setup_remove_pins > /dev/null 2>&1 || echo "guardfiles-check: $PINS could not be removed"
	fi
	pkill -KILL -u "$U" 2> /dev/null
	id "$U" > /dev/null 2>&1 && userdel -r "$U" 2> /dev/null
	rm -rf "${T:?}" "${D:?}"
}
trap cleanup EXIT

# start_guardd [OPTION...]: guardd-linux with the stand-in agent's root, its
# decision log and the decoys named, and OPTION, in the mode MODE names; its
# start line waited for, since a session's act before it is not judged.
# Its record of held files is the check's own, so that no folder of an
# installed Guard is made and left.
MODE=enforce
start_guardd() {
	g_before=$(grep -c 'guardd-linux: started in' "$LOG" 2> /dev/null || true)
	nohup "$GUARDD" "--$MODE" --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run "guardfiles-$MODE" \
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
# decoys_given: the options that name the decoys.
decoys_given() { echo "--test-guard-place $G/conf --test-guard-place $G/prog --test-guard-place $G/dir --test-guard-place $G/full"; }
# restart OPTION...: the daemon stopped and started again with the decoys and
# OPTION; the decoys made afresh first, so each section starts the same.
restart() {
	stop_guardd
	[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
	make_decoys
	# shellcheck disable=SC2046 # the options are words.
	start_guardd $(decoys_given) "$@" || {
		bad "guardd-linux did not start and stay running with $*: $(tail -n 4 "$LOG" | tr '\n' ' ')"
		exit 1
	}
}
# restart_plain: the same with no decoy named, as with both programs off.
restart_plain() {
	stop_guardd
	[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
	make_decoys
	start_guardd "$@" || {
		bad "guardd-linux did not start and stay running with no option: $(tail -n 4 "$LOG" | tr '\n' ' ')"
		exit 1
	}
}

# S CMD: CMD in a session as root, the stand-in agent's; SA CMD: as the
# account; O CMD: outside every session as root, the developer's; OA CMD:
# outside every session as the account.
S() { env PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
SA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
O() { env PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }
OA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }

echo "== setup"
install -d -m 0755 -o root -g root "$D" "$W" "$T"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
if ! id "$U" > /dev/null 2>&1; then useradd -m -s /bin/sh "$U" || exit 2; fi
UID1=$(id -u "$U")
cat > "$W/ops.py" << 'EOF'
import ctypes, os, sys
mode, a = sys.argv[1], sys.argv[2]
try:
    if mode == "exchange":
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.renameat2(-100, os.fsencode(a), -100, os.fsencode(sys.argv[3]), 2) != 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
    elif mode == "otrunc":
        os.close(os.open(a, os.O_WRONLY | os.O_TRUNC))
    elif mode == "utime":
        os.utime(a, (1000000000, 1000000000))
    elif mode == "owner":
        os.chown(a, int(sys.argv[3]), int(sys.argv[4]))
    print("done")
except (OSError, AttributeError) as e:
    print("refused: %s" % e)
    sys.exit(1)
EOF
cat > "$W/loop.py" << 'EOF'
import os, sys, time
a, b, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
t = time.perf_counter()
for _ in range(n):
    os.rename(a, b)
    os.rename(b, a)
rename = (time.perf_counter() - t) / (2 * n) * 1e6
t = time.perf_counter()
for i in range(n):
    os.chmod(a, 0o600 if i % 2 else 0o644)
chmod = (time.perf_counter() - t) / n * 1e6
print("rename-us=%.1f chmod-us=%.1f" % (rename, chmod))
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
    if k == "actor":
        return (r.get("actor") or {}).get("path", "")
    if k == "pid":
        return str((r.get("actor") or {}).get("pid", ""))
    if k == "target":
        return json.dumps(r.get("target"))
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
            good = good and ((v in got) if k == "target" else (got == "" if v == "-" else got == v))
        if good:
            print("recorded: " + json.dumps({"ts": r.get("ts"), "event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "mode": r.get("mode"), "agent": r.get("agent"), "target": r.get("target")})[:700])
            sys.exit(0)
sys.exit(1)
EOF
chmod 0644 "$W/ops.py" "$W/loop.py" "$W/rec.py"
chmod 0755 "$W"
# make_decoys: the folder of decoys made afresh, each owned by the account so
# that its own operations are its own, and the stand-in program running from
# the decoy path; no decoy is Guard's real file.
make_decoys() {
	[ -z "${prog_pid:-}" ] || kill -KILL "$prog_pid" 2> /dev/null
	[ -z "${plain_pid:-}" ] || kill -KILL "$plain_pid" 2> /dev/null
	wait 2> /dev/null
	rm -rf "${T:?}/decoys"
	install -d -m 0755 -o "$U" -g "$U" "$G" "$G/dir" "$G/full"
	echo "the decoy" > "$G/conf"
	echo "inside" > "$G/full/inner"
	echo "no decoy" > "$G/plain"
	echo "other" > "$G/other"
	cp /bin/sleep "$G/prog"
	cp /bin/sleep "$G/notprog"
	chown -R "$U:$U" "$G"
	chmod 0644 "$G/conf" "$G/plain" "$G/other"
	chmod 0755 "$G/prog" "$G/notprog"
	runuser -u "$U" -- sh -c "exec \"$G/prog\" 600" < /dev/null > /dev/null 2>&1 &
	prog_pid=$!
	runuser -u "$U" -- sh -c "exec \"$G/notprog\" 600" < /dev/null > /dev/null 2>&1 &
	plain_pid=$!
	sleep 0.5
	# The shell a runuser started is replaced by exec: take the process's own.
	prog_pid=$(pgrep -u "$U" -f "^$G/prog 600" | head -n 1)
	plain_pid=$(pgrep -u "$U" -f "^$G/notprog 600" | head -n 1)
}
# state_of: the decoys as they are, for a case that leaves them as they were.
state_of() { (cd "$G" && stat -c '%n %i %a %u %s' conf plain 2> /dev/null; ls -i1 -d dir full 2> /dev/null); }
# denied NAME OUTPUTFILE: the operation's output holds EPERM's words.
denied() { expect "$1" "$2" "Operation not permitted"; }
allowed() { expect_not "$1" "$2" "Operation not permitted"; }
# wait_survey: the survey's five seconds, and a little over.
wait_survey() { sleep 7; }

# The operations a session does, by NAME and COMMAND, over the decoys; each
# refused in the refused start, and each one the developer does too.
OPS_REFUSED="rename|mv $G/conf $G/conf.moved
rename over|mv $G/other $G/conf
rename into place of the folder|mv $G/dir $G/dir.moved
removal|rm -f $G/conf
mode|chmod 0777 $G/conf
owner|chown 0:0 $G/conf
size by truncate|truncate -s 0 $G/conf
size by an open that truncates|: > $G/conf
removal of a folder|rmdir $G/dir
rename of a folder with a file in it|mv $G/full $G/full.moved
removal of a program|rm -f $G/prog
mode of a program|chmod 0600 $G/prog"

echo "== refused"
restart --guard-files refused --guard-signals refused
if daemon_said "R-008: a session's rename, removal and change of mode, owner or size of Guard's own files and folders is refused by Guard's BPF programs (gunlink, grmdir, grename, gsetattr and ggone)"; then
	ok "the start says the files' programs refuse"
else
	bad "the start does not say the files' programs refuse: $(grep -F 'R-008' "$LOG" | head -n 3 | tr '\n' ' ')"
fi
daemon_said "R-008: a session's signal other than 0 to one of Guard's own programs is refused by Guard's BPF programs (gsig)" && ok "the start says the signal program refuses" || bad "the start does not say the signal program refuses"
daemon_said "held for the programs that keep a session from renaming, removing or changing them: " && ok "the start says how many of Guard's own places are held" || bad "the start does not say the places are held"
for p in gunlink grmdir grename gsetattr ggone gsig; do
	if [ -e "$PINS/link-$p" ]; then ok "the pin of $p is made"; else bad "no pin of $p, the kernel did not take it: $(grep -i -F 'guard' "$LOG" | grep -i -E 'not judged|not loaded|would not load' | head -n 2 | tr '\n' ' ')"; fi
done
[ -e "$PINS/map-gfiles" ] && ok "the guard map is pinned" || bad "no pin of the guard map"

# Each operation, as root in a session and as the account in one: refused,
# the decoys as they were, recorded under R-008 with the agent's kind.
before=$(state_of)
from=$(lines)
echo "$OPS_REFUSED" | while IFS='|' read -r name cmd; do
	S "$cmd" > "$W/s.out"
	if grep -q "Operation not permitted" "$W/s.out"; then echo "pass: refused to a session as root: $name"; else echo "FAIL: not refused to a session as root: $name: $(head -c 200 "$W/s.out")"; fi
	SA "$cmd" > "$W/sa.out"
	if grep -q "Operation not permitted" "$W/sa.out"; then echo "pass: refused to a session as the account: $name"; else echo "FAIL: not refused to a session as the account: $name: $(head -c 200 "$W/sa.out")"; fi
done > "$W/ops.out"
cat "$W/ops.out"
pass=$((pass + $(grep -c '^pass:' "$W/ops.out")))
fail=$((fail + $(grep -c '^FAIL:' "$W/ops.out")))
[ "$(state_of)" = "$before" ] && ok "every refused operation left the decoys as they were" || bad "the decoys changed: $(state_of | tr '\n' ' ')"
[ -d "$G/dir" ] && [ -d "$G/full" ] && [ -f "$G/prog" ] && ok "the decoy folders and the program are still there" || bad "a decoy folder or the program is gone"
S "python3 -I $W/ops.py exchange $G/conf $G/other" > "$W/s.out"
denied "refused: an exchange of two names, one a decoy" "$W/s.out"
S "python3 -I $W/ops.py exchange $G/other $G/conf" > "$W/s.out"
denied "refused: an exchange with the decoy as the second name" "$W/s.out"
S "python3 -I $W/ops.py otrunc $G/conf" > "$W/s.out"
denied "refused: an open that truncates a decoy" "$W/s.out"
S "python3 -I $W/ops.py owner $G/conf 0 0" > "$W/s.out"
denied "refused: a change of owner by a program" "$W/s.out"
S "mv $T/decoys $T/decoys.moved" > "$W/s.out"
denied "refused: the rename of the folder above the decoys" "$W/s.out"
[ -d "$G" ] && ok "the folder above the decoys is where it was" || bad "the folder above the decoys moved"
for ev in auth_rename auth_unlink auth_setmode auth_setowner auth_truncate; do
	if journal_wait record "$from" rule=R-008 would=deny kind=claude_code event=$ev > "$W/rec.out"; then ok "recorded under R-008, would deny, a coding agent's session, $ev"; else bad "no R-008 record of $ev"; fi
done
# What is no decoy, and a change of times alone: let through, not recorded.
from=$(lines)
S "mv $G/plain $G/plain2; mv $G/plain2 $G/plain; chmod 0600 $G/plain; chmod 0644 $G/plain; truncate -s 3 $G/plain" > "$W/s.out"
allowed "let through: a rename, mode and size of a file of the folder that is no decoy" "$W/s.out"
S "touch -d 2001-01-01 $G/conf" > "$W/s.out"
allowed "let through: a change of times alone to a decoy, by touch" "$W/s.out"
S "python3 -I $W/ops.py utime $G/conf" > "$W/s.out"
expect "let through: a change of times alone to a decoy, by a program" "$W/s.out" "done"
if [ "$(stat -c %Y "$G/conf")" = 1000000000 ]; then ok "the decoy's time was changed"; else bad "the decoy's time was not changed"; fi
sleep 1
if record "$from" rule=R-008 > "$W/rec.out"; then bad "a record under R-008 for what is no decoy or for times alone: $(cat "$W/rec.out")"; else ok "nothing recorded for what is no decoy or for times alone"; fi

# The developer, in the same start: the same operations, as the account and as
# root outside every session, let through with no record at all.
from=$(lines)
for who in O OA; do
	for pair in \
		"mv $G/conf $G/conf.moved && mv $G/conf.moved $G/conf" \
		"echo over > $G/tmp.over && mv $G/tmp.over $G/conf && echo 'the decoy' > $G/conf" \
		"chmod 0777 $G/conf && chmod 0644 $G/conf" \
		"truncate -s 5 $G/conf && echo 'the decoy' > $G/conf" \
		": > $G/conf; echo 'the decoy' > $G/conf" \
		"mv $G/dir $G/dir.moved && mv $G/dir.moved $G/dir" \
		"mv $G/full $G/full.moved && mv $G/full.moved $G/full" \
		"touch $G/conf"; do
		$who "$pair" > "$W/o.out"
		if [ -f "$G/conf" ] && [ -d "$G/dir" ] && [ -d "$G/full" ] && ! grep -q "Operation not permitted" "$W/o.out"; then ok "the developer ($who): $pair"; else bad "the developer ($who) was refused: $pair: $(head -c 200 "$W/o.out")"; fi
	done
done
O "chown $UID1:$UID1 $G/conf" > "$W/o.out"
allowed "the developer as root: a change of owner" "$W/o.out"
sleep 1
if record "$from" rule=R-008 > "$W/rec.out"; then bad "the developer's operations were recorded under R-008: $(cat "$W/rec.out")"; else ok "none of the developer's operations was recorded under R-008"; fi
if grep -q -F "told of" "$LOG"; then bad "the log says something was told of, in the refused start"; else ok "the log says nothing was told of, in the refused start"; fi

# A decoy the developer replaced is Guard's again within the survey's five
# seconds: the new inode is read, the old one let go.
O "rm -f $G/conf; echo 'the new decoy' > $G/conf; chown $U:$U $G/conf"
wait_survey
S "rm -f $G/conf" > "$W/s.out"
denied "a replaced decoy is refused again, read by the next survey" "$W/s.out"
[ -f "$G/conf" ] && ok "the replaced decoy is still there" || bad "the replaced decoy was removed"
O "rm -rf $G/dir; mkdir $G/dir; chown $U:$U $G/dir"
wait_survey
S "rmdir $G/dir" > "$W/s.out"
denied "a replaced decoy folder is refused again, read by the next survey" "$W/s.out"

# Signals: the decoy program, started by the account outside every session,
# runs from a decoy path.
if [ -n "$prog_pid" ] && kill -0 "$prog_pid" 2> /dev/null; then ok "the decoy program runs, pid $prog_pid"; else bad "the decoy program does not run"; fi
from=$(lines)
for sig in TERM KILL STOP CONT HUP USR1; do
	S "kill -$sig $prog_pid" > "$W/s.out"
	denied "refused: signal $sig to the decoy program from a session as root" "$W/s.out"
	SA "kill -$sig $prog_pid" > "$W/s.out"
	denied "refused: signal $sig to the decoy program from a session as the account" "$W/s.out"
done
kill -0 "$prog_pid" 2> /dev/null && ok "the decoy program is running still" || bad "the decoy program was ended"
S "kill -0 $prog_pid" > "$W/s.out"
allowed "let through: signal 0, which only asks whether it is there" "$W/s.out"
if journal_wait record "$from" rule=R-008 would=deny kind=claude_code event=auth_signal > "$W/rec.out"; then ok "recorded under R-008, would deny, an agent's session, auth_signal"; else bad "no R-008 record of a signal"; fi
S "kill -USR1 $plain_pid" > "$W/s.out"
allowed "let through: a signal to a program that is no decoy" "$W/s.out"
from=$(lines)
O "kill -STOP $prog_pid; kill -CONT $prog_pid; kill -0 $prog_pid" > "$W/o.out"
allowed "the developer's signals to the decoy program, as root and outside every session" "$W/o.out"
OA "kill -STOP $prog_pid; kill -CONT $prog_pid" > "$W/o.out"
allowed "the developer's signals to the decoy program, as the account" "$W/o.out"
sleep 1
if record "$from" rule=R-008 > "$W/rec.out"; then bad "the developer's signal was recorded: $(cat "$W/rec.out")"; else ok "none of the developer's signals was recorded"; fi
# How long 3,000 renames and 3,000 changes of mode take outside every session,
# with the programs on.
OA "python3 -I $W/loop.py $G/plain $G/plain.t 1500" > "$W/loop-on.out"
echo "recorded: with the programs on, outside every session: $(tail -n 1 "$W/loop-on.out")"
S "python3 -I $W/loop.py $G/plain $G/plain.t 1500" > "$W/loop-on-s.out"
echo "recorded: with the programs on, in a session, a file that is no decoy: $(tail -n 1 "$W/loop-on-s.out")"

# ---- told
echo "== told"
restart --guard-files told --guard-signals told
from=$(lines)
S "mv $G/conf $G/conf.moved; chmod 0600 $G/conf.moved; truncate -s 0 $G/conf.moved; mv $G/conf.moved $G/conf" > "$W/s.out"
allowed "told: a session's rename, mode and size of a decoy let through" "$W/s.out"
if [ "$(stat -c %a "$G/conf")" = 600 ] && [ ! -s "$G/conf" ]; then ok "told: the decoy was changed, as the session meant"; else bad "told: the decoy was not changed"; fi
S "kill -USR1 $prog_pid" > "$W/s.out"
allowed "told: a signal to the decoy program let through" "$W/s.out"
for ev in auth_rename auth_setmode auth_truncate auth_signal; do
	if journal_wait record "$from" rule=R-008 would=log kind=claude_code event=$ev > "$W/rec.out"; then ok "told: recorded under R-008, would log, $ev"; else bad "told: no record of $ev"; fi
done
if record "$from" rule=R-008 would=deny > "$W/rec.out"; then bad "told: a record says deny: $(cat "$W/rec.out")"; else ok "told: no record says deny"; fi
journal_wait daemon_said "told of" && ok "told: the log says told of" || bad "told: the log says nothing told of"

# ---- observe mode
echo "== observe"
MODE=observe
restart --guard-files refused --guard-signals refused
MODE=enforce
from=$(lines)
S "mv $G/conf $G/conf.moved; mv $G/conf.moved $G/conf; chmod 0600 $G/conf; kill -USR1 $prog_pid" > "$W/s.out"
allowed "observe: a session's rename, mode and signal are let through" "$W/s.out"
for ev in auth_rename auth_setmode auth_signal; do
	if journal_wait record "$from" rule=R-008 would=deny mode=observe kind=claude_code event=$ev > "$W/rec.out"; then ok "observe: recorded as a would-deny, $ev"; else bad "observe: no would-deny record of $ev"; fi
done
daemon_said "would have refused" && ok "observe: the log says would have refused" || bad "observe: the log does not say would have refused"

# ---- off, as by default
echo "== off"
restart_plain
for p in gunlink grmdir grename gsetattr ggone gsig; do
	if [ -e "$PINS/link-$p" ]; then bad "off: the pin of $p is made"; else ok "off: no pin of $p"; fi
done
daemon_said "R-008: a session's rename, removal and change of mode, owner or size of Guard's own files and folders is neither told nor refused, as Guard's BPF programs for them are off, which is the default" && ok "off: the start says the files' programs are off, the default" || bad "off: the start does not say the files' programs are off"
daemon_said "R-008: a session's signal to one of Guard's own programs is neither told nor refused, as Guard's BPF program for it (gsig) is off, which is the default" && ok "off: the start says the signal program is off, the default" || bad "off: the start does not say the signal program is off"
from=$(lines)
S "mv $G/conf $G/conf.moved; mv $G/conf.moved $G/conf; chmod 0600 $G/conf; rm -f $G/other; chown 0:0 $G/conf; kill -USR1 $prog_pid" > "$W/s.out"
allowed "off: a session's rename, mode, removal, owner and signal are all let through" "$W/s.out"
sleep 1
if record "$from" rule=R-008 > "$W/rec.out"; then bad "off: a record under R-008: $(cat "$W/rec.out")"; else ok "off: nothing recorded under R-008"; fi
OA "python3 -I $W/loop.py $G/plain $G/plain.t 1500" > "$W/loop-off.out"
echo "recorded: with the programs off, outside every session: $(tail -n 1 "$W/loop-off.out")"

# ---- each program alone
echo "== each alone"
restart --guard-signals refused
[ -e "$PINS/link-gsig" ] && ok "alone: the signal program's pin is made" || bad "alone: no pin of gsig"
[ ! -e "$PINS/link-gunlink" ] && [ ! -e "$PINS/link-gsetattr" ] && ok "alone: none of the files' pins is made" || bad "alone: a pin of the files' programs is made"
S "mv $G/conf $G/conf.moved; mv $G/conf.moved $G/conf; chmod 0600 $G/conf" > "$W/s.out"
allowed "alone: with the signal program alone, a session's rename and mode of a decoy are let through" "$W/s.out"
S "kill -TERM $prog_pid" > "$W/s.out"
denied "alone: and its signal to the decoy program is refused" "$W/s.out"
restart --guard-files refused
[ -e "$PINS/link-gunlink" ] && [ -e "$PINS/link-gsetattr" ] && ok "alone: the files' pins are made" || bad "alone: a pin of the files' programs is missing"
[ ! -e "$PINS/link-gsig" ] && ok "alone: the signal program's pin is not made" || bad "alone: a pin of gsig is made"
S "chmod 0777 $G/conf" > "$W/s.out"
denied "alone: with the files' programs alone, a session's mode change of a decoy is refused" "$W/s.out"
S "kill -USR1 $prog_pid" > "$W/s.out"
allowed "alone: and its signal to the decoy program is let through" "$W/s.out"

# ---- the conflicts
echo "== conflicts"
stop_guardd
setup_remove_pins > /dev/null 2>&1
c=0
echo "--outside off --guard-files refused|which --outside off does not load
--outside off --guard-signals told|which --outside off does not load
--test-guard-place $G/conf|--test-guard-place needs --guard-files or --guard-signals told or refused
--guard-files on|--guard-files is off, told or refused" > "$W/conflicts.txt"
while IFS='|' read -r args why; do
	c=$((c + 1))
	# shellcheck disable=SC2086 # the options are words.
	timeout 10 "$GUARDD" --enforce --marks filesystem --default-roots --no-control $args > "$W/conflict-$c.out" 2>&1
	rc=$?
	if [ "$rc" != 0 ] && [ "$rc" != 124 ]; then echo "pass: refused at the start, exit $rc: $args"; else echo "FAIL: not refused at the start: $args (exit $rc): $(head -c 200 "$W/conflict-$c.out")"; fi
	if grep -q -F -- "$why" "$W/conflict-$c.out"; then echo "pass: the reason is said for: $args"; else echo "FAIL: the reason, \"$why\", is not said for: $args: $(head -c 200 "$W/conflict-$c.out")"; fi
done < "$W/conflicts.txt" > "$W/conflicts.out"
cat "$W/conflicts.out"
pass=$((pass + $(grep -c '^pass:' "$W/conflicts.out")))
fail=$((fail + $(grep -c '^FAIL:' "$W/conflicts.out")))

# ---- timing
echo "== recorded"
echo "recorded: 3,000 renames and 3,000 changes of mode, microseconds each: with the programs on $(tail -n 1 "$W/loop-on.out"), with them off $(tail -n 1 "$W/loop-off.out")"

echo "guardfiles-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
