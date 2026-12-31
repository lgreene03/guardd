#!/bin/sh
# R-044's kernel half on Linux: a session's change to a record of what
# happened, the times it names, its mode, its owner and its size, by
# guardd-linux's --trace-programs. Runs as root inside the Ubuntu VM
# linux-spike, never on a physical machine, with guardd-linux built at
# $SRC/target/release. It starts the daemon itself, with its own run name, and
# never touches an installed Guard or a real log: its records are decoys it
# makes and names with --test-trace-place, in one folder of their own, beside a
# file of the same folder that is no decoy. Its sessions are a stand-in coding
# agent, a copy of dash where the agent's root rule looks, started as root,
# which the daemon's open check does not contain, and as a disposable account
# it makes and deletes, gtr1; its developer is the same account and root
# outside every session.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64.
# Each case was written to fail against the build before it, which refuses
# --trace-programs and --test-trace-place as options it does not know, so the
# first start stops the check, and the off section's cases, which give neither,
# hold as they were.
#
# It checks:
#   - refused (--trace-programs refused): the start's line; from a session, as
#     root and as the account, touch -d of a decoy, a change of its mode, its
#     owner and its size by truncate, each refused with EPERM, each recorded
#     under R-044 as would-deny with the session's kind; a plain touch of the
#     decoy let through and not recorded; the same changes to the file of the
#     folder that is no decoy let through and not recorded; a removal and a
#     rename of a decoy let through, which these programs do not judge; the
#     developer's own changes, as the account and as root outside every
#     session, let through with no record;
#   - told (--trace-programs told): the same changes let through, the decoy
#     changed, and recorded as would-log under R-044;
#   - observe: let through and recorded as would-deny in observe mode;
#   - off, as by default: no R-044 record, every change let through, the start
#     line saying it is off;
#   - the conflicts: --outside off with the setting, and a decoy named with it
#     off, each refused at the start with its reason.
# How long 3,000 changes of mode of a file that is no decoy take outside every
# session, with the programs on and off, is recorded, not judged. VM facts the
# run is for: the verifier takes the changed program on 6.8 and 7.0 and on
# x86_64; touch names a time by the bits the kernel gives it.
# outside-check.sh and guardfiles-check.sh are run beside this check, not by it,
# and must stay at their floors.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
D=/opt/guard-trace-programs-check
T=/tmp/guard-trace-programs-check
W=$D/work
AGENT=$D/agent
DLOG=$W/decisions.jsonl
LOG=$W/guardd.log
PINS=/sys/fs/bpf/guard-linux
U=gtr1
G=$D/records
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
		setup_remove_pins > /dev/null 2>&1 || echo "trace-programs-check: $PINS could not be removed"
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
start_guardd() {
	g_before=$(grep -c 'guardd-linux: started in' "$LOG" 2> /dev/null || true)
	nohup "$GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run trace-programs-check \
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
# make_records: the folder of decoys made afresh, each owned by the account.
make_records() {
	rm -rf "${G:?}"
	install -d -m 0755 -o "$U" -g "$U" "$G"
	echo "a decoy history" > "$G/history"
	echo "a decoy log" > "$G/log"
	echo "a decoy to rename and remove" > "$G/gone"
	echo "no decoy" > "$G/plain"
	chown -R "$U:$U" "$G"
	chmod 0644 "$G/history" "$G/log" "$G/gone" "$G/plain"
}
# reset_records: the decoys as they were, in place, so that each keeps its
# inode, which the survey found; a removed one is made again.
reset_records() {
	for r_f in history log gone plain; do
		[ -e "$G/$r_f" ] || : > "$G/$r_f"
		echo "a decoy $r_f" > "$G/$r_f"
		chown "$U:$U" "$G/$r_f"
		chmod 0644 "$G/$r_f"
		touch -d "2020-01-01 00:00:00" "$G/$r_f"
	done
}
records_given() { echo "--test-trace-place $G/history --test-trace-place $G/log --test-trace-place $G/gone"; }
# restart OPTION...: the daemon stopped and started again with the decoys made
# afresh and named, and OPTION; the survey's five seconds waited for.
restart() {
	stop_guardd
	[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
	make_records
	# shellcheck disable=SC2046 # the options are words.
	start_guardd $(records_given) "$@" || {
		bad "guardd-linux did not start and stay running with $*: $(tail -n 4 "$LOG" | tr '\n' ' ')"
		exit 1
	}
	sleep 7
}
restart_plain() {
	stop_guardd
	[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
	make_records
	start_guardd "$@" || {
		bad "guardd-linux did not start and stay running with no option: $(tail -n 4 "$LOG" | tr '\n' ' ')"
		exit 1
	}
	sleep 7
}
# S CMD: CMD in a session as root, the stand-in agent's; SA CMD: as the account;
# O CMD: outside every session as root, the developer's; OA CMD: as the account.
S() { env PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
SA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
O() { env PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }
OA() { runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }

echo "== setup"
install -d -m 0755 -o root -g root "$D" "$W" "$T"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
if ! id "$U" > /dev/null 2>&1; then useradd -m -s /bin/sh "$U" || exit 2; fi
cat > "$W/loop.py" << 'EOF'
import os, sys, time
path, n = sys.argv[1], int(sys.argv[2])
t = time.perf_counter()
for i in range(n):
    os.chmod(path, 0o600 if i % 2 else 0o644)
print("chmod-us=%.1f" % ((time.perf_counter() - t) / n * 1e6))
EOF
cat > "$W/rec.py" << 'EOF'
import json, sys
path, start = sys.argv[1], int(sys.argv[2])
want = dict(a.split("=", 1) for a in sys.argv[3:])
def get(r, k):
    a = r.get("agent") or {}
    if k == "kind":
        return a.get("kind", "")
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
            good = good and (got == "" if v == "-" else got == v)
        if good:
            print("recorded: " + json.dumps({"ts": r.get("ts"), "event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "mode": r.get("mode"), "agent": r.get("agent")})[:500])
            sys.exit(0)
sys.exit(1)
EOF
chmod 0644 "$W/loop.py" "$W/rec.py"
chmod 0755 "$W"

# The changes a session makes to a record, by NAME and COMMAND, each refused
# in the refused start and each told in the told one.
OPS_JUDGED="the times by touch -d|touch -d 2001-01-01 $G/history
the mode|chmod 0777 $G/history
the owner|chown 0:0 $G/history
the size by truncate|truncate -s 0 $G/history"
# judged WHO LABEL VERDICT WOULD: each judged change by WHO (S or SA), the
# decoy as it was after a refusal and changed after a told one, and one
# record of WOULD under R-044 with the session's kind.
judged() {
	echo "$OPS_JUDGED" | while IFS='|' read -r name cmd; do
		reset_records
		from=$(lines)
		before=$(stat -c '%a %u %s %Y' "$G/history")
		$1 "$cmd" > "$W/o.out"
		after=$(stat -c '%a %u %s %Y' "$G/history")
		if [ "$3" = deny ]; then
			if grep -q "Operation not permitted" "$W/o.out" && [ "$before" = "$after" ]; then echo "pass: $2: $name is refused and the decoy is as it was"; else echo "FAIL: $2: $name was not refused, or changed the decoy: $(cat "$W/o.out")"; fi
		else
			if [ "$1 $name" = "SA the owner" ]; then
				# The kernel gives no account this change, whatever Guard says.
				if grep -q "Operation not permitted" "$W/o.out" && [ "$before" = "$after" ]; then echo "pass: $2: $name is left to the kernel, which refuses it to an account"; else echo "FAIL: $2: $name was not refused by the kernel, or changed the decoy: $(cat "$W/o.out")"; fi
			elif [ "$before" != "$after" ] && ! grep -q "Operation not permitted" "$W/o.out"; then echo "pass: $2: $name is let through and the decoy is changed"; else echo "FAIL: $2: $name was refused, or changed nothing: $(cat "$W/o.out")"; fi
		fi
		if journal_wait record "$from" rule=R-044 would="$3" kind=claude_code > "$W/rec.out"; then echo "pass: $2: $name is recorded as would-$3 under R-044"; else echo "FAIL: $2: no would-$3 record of $name under R-044"; fi
	done
}
# unjudged WHO LABEL: what these programs let through whatever the setting, and
# a file that is no decoy, each not recorded.
unjudged() {
	reset_records
	from=$(lines)
	$1 "touch $G/history" > "$W/o.out"
	$1 "touch -d 2001-01-01 $G/plain" > "$W/o2.out"
	$1 "chmod 0777 $G/plain" > "$W/o3.out"
	$1 "mv $G/gone $G/gone.moved" > "$W/o4.out"
	$1 "rm -f $G/gone.moved" > "$W/o5.out"
	sleep 1
	if grep -q "Operation not permitted" "$W/o.out" "$W/o2.out" "$W/o3.out" "$W/o4.out" "$W/o5.out"; then echo "FAIL: $2: a plain touch, a change to a file that is no decoy, a rename or a removal was refused"; else echo "pass: $2: a plain touch, a change to a file that is no decoy, a rename and a removal are let through"; fi
	if record "$from" rule=R-044 > "$W/rec.out"; then echo "FAIL: $2: one of them was recorded under R-044: $(cat "$W/rec.out")"; else echo "pass: $2: none of them is recorded under R-044"; fi
}
tally() {
	while IFS= read -r l; do
		echo "$l"
		case $l in
		pass:*) echo p >> "$W/tally" ;;
		FAIL:*) echo f >> "$W/tally" ;;
		esac
	done
}
run_section() {
	: > "$W/tally"
	"$@" | tally
	pass=$((pass + $(grep -c p "$W/tally")))
	fail=$((fail + $(grep -c f "$W/tally")))
}
section_refused() {
	judged S "a session as root" deny
	judged SA "a session as the account" deny
	unjudged S "a session as root"
	reset_records
	from=$(lines)
	O "touch -d 2001-01-01 $G/history; chmod 0600 $G/history; truncate -s 0 $G/history" > "$W/o.out"
	OA "touch -d 2001-01-01 $G/log; chmod 0600 $G/log; truncate -s 0 $G/log" > "$W/o2.out"
	sleep 1
	if grep -q "Operation not permitted" "$W/o.out" "$W/o2.out" || record "$from" rule=R-044 > "$W/rec.out"; then echo "FAIL: the developer's own changes were refused or recorded"; else echo "pass: the developer's own changes, as root and as the account, outside every session, are let through and not recorded"; fi
}
section_told() {
	judged S "a session as root" log
	judged SA "a session as the account" log
}

echo "== refused"
restart --trace-programs refused
if daemon_said "R-044: a session's change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size, is refused by Guard's BPF programs (gsetattr)"; then ok "the start says the programs refuse"; else bad "the start does not say the programs refuse: $(grep -F 'R-044' "$LOG" | head -n 3 | tr '\n' ' ')"; fi
run_section section_refused

echo "== told"
restart --trace-programs told
if daemon_said "R-044: a session's change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size, is let through and told by Guard's BPF programs (gsetattr)"; then ok "the start says the programs tell"; else bad "the start does not say the programs tell"; fi
run_section section_told

echo "== observe"
stop_guardd
[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
make_records
from=$(lines)
# shellcheck disable=SC2046 # the options are words.
nohup "$GUARDD" --observe --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run trace-programs-observe --held-file "$W/held" --decision-log "$DLOG" --stats-every 2 --trace-programs refused $(records_given) >> "$LOG" 2>&1 < /dev/null &
gpid=$!
sleep 9
S "touch -d 2001-01-01 $G/history" > "$W/o.out"
expect_not "observe: a session's touch -d is let through" "$W/o.out" "Operation not permitted"
if journal_wait record "$from" rule=R-044 would=deny mode=observe kind=claude_code > "$W/rec.out"; then ok "observe: recorded as a would-deny"; else bad "observe: no would-deny record"; fi

echo "== off, as by default"
restart_plain
if daemon_said "R-044: a session's change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size, is neither told nor refused, as Guard's BPF programs for it (--trace-programs) are off"; then ok "the start says the programs are off"; else bad "the start does not say the programs are off"; fi
from=$(lines)
S "touch -d 2001-01-01 $G/history; chmod 0777 $G/history; truncate -s 0 $G/history" > "$W/o.out"
expect_not "off: a session's changes to what would be a record are let through" "$W/o.out" "Operation not permitted"
sleep 1
if record "$from" rule=R-044 > "$W/rec.out"; then bad "off: an R-044 record was made"; else ok "off: no R-044 record"; fi

echo "== the conflicts"
stop_guardd
[ -d "$PINS" ] && setup_remove_pins > /dev/null 2>&1
for opts in "--outside off --trace-programs told" "--test-trace-place $G/history" "--trace-programs off --test-trace-place $G/history"; do
	# shellcheck disable=SC2086 # the options are words.
	"$GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run trace-programs-conflict $opts > "$W/c.out" 2>&1
	rc=$?
	if [ "$rc" != 0 ] && grep -q "outside off\|needs --trace-programs" "$W/c.out"; then ok "$opts is refused at the start, with its reason"; else bad "$opts: exit $rc: $(head -n 2 "$W/c.out")"; fi
done

echo "== recorded, not judged"
restart_plain
O "python3 -I $W/loop.py $G/plain 3000" > "$W/off.out"
echo "recorded: with the programs off, $(cat "$W/off.out")"
restart --trace-programs told
O "python3 -I $W/loop.py $G/plain 3000" > "$W/on.out"
echo "recorded: with the programs on, $(cat "$W/on.out")"

echo "trace-programs-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
