#!/bin/sh
# Whether Guard's two BPF programs for R-033, the attach program (attach, on
# security_ptrace_access_check) and the signal program (sigdump, on
# security_task_kill), take locks in an order the kernel's own lock checking
# accepts. Each runs under a lock the kernel holds around its hook: the
# target's task lock around the attach check, and for a signal to a group,
# tasklist_lock. Each finds a task's cgroup without css_set_lock, and the
# locks it still takes, of its maps and its ring buffer, are raw or resilient
# spinlocks, inside which the kernel takes neither of those two. That order is
# read from the kernel's source, and no kernel with lock checking has run these
# programs. This check loads both, refusing, and drives them from many
# processes at once with attach-mode calls, signals to one process, to a group
# and to every process, while other processes make and end sessions and exit,
# and passes only if the kernel's log holds no report of lock checking and lock
# checking is still on at the end.
#
# Not run by anything else: it needs a kernel built with
# lock checking (CONFIG_PROVE_LOCKING), which the VM linux-spike does not run
# and nothing here fetches. It refuses to start unless
# LOCKDEP_OWNER_OK=1 is set, and unless /proc/lockdep_stats says lock checking
# is on. Run as root, in a VM made for it, never on a physical machine; it
# makes a disposable account, glock, and its own stand-ins in
# /tmp/guard-lockdep-check, and removes them, its daemon and its pins at the
# end. Nothing is fetched, and nothing here has ever run: every case is a first
# run.
#
# LOCKDEP_SECONDS (300) is how long the load runs; LOCKDEP_JOBS (twice the
# processors) how many of each kind of process; SRC names the repository,
# default /home/admin/guard-src, with linux-client built in release.
# Each case prints "pass:" or "FAIL:"; the last line counts them, and the
# check fails if a loop made no call, so that a run that drove nothing does
# not pass.
# Usage, as root: LOCKDEP_OWNER_OK=1 lockdep-check.sh
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
SECONDS_RUN=${LOCKDEP_SECONDS:-300}
CPUS=$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 2)
JOBS=${LOCKDEP_JOBS:-$((CPUS * 2))}
D=/opt/guard-lockdep-check
T=/tmp/guard-lockdep-check
W=$D/work
AGENT=$D/agent
ACCOUNT=glock
PINS=/sys/fs/bpf/guard-linux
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
note() { printf 'note: %s\n' "$1"; }

[ "$(id -u)" = 0 ] || { echo "lockdep-check: run as root"; exit 2; }
[ "${LOCKDEP_OWNER_OK:-}" = 1 ] || { echo "lockdep-check: it needs a kernel built with lock checking, which the VM linux-spike does not run; set LOCKDEP_OWNER_OK=1 once one is in the VM made for it"; exit 2; }
[ -r /proc/lockdep_stats ] || { echo "lockdep-check: this kernel has no /proc/lockdep_stats, so it does not check locks (CONFIG_PROVE_LOCKING): $(uname -r)"; exit 2; }
grep -q 'debug_locks: *1' /proc/lockdep_stats || { echo "lockdep-check: lock checking is already off in this kernel: $(grep debug_locks /proc/lockdep_stats)"; exit 2; }
if pgrep -x guardd-linux > /dev/null; then
	echo "lockdep-check: a guardd-linux runs already; stop it first"
	exit 2
fi
if [ -e "$PINS" ]; then
	echo "lockdep-check: $PINS is here already, another's; this check removes only what it makes"
	exit 2
fi
[ -x "$GUARDD" ] || { echo "lockdep-check: build guardd-linux first: no $GUARDD"; exit 2; }
for t in useradd userdel runuser python3 dmesg timeout; do
	command -v "$t" > /dev/null || { echo "lockdep-check: $t is not here"; exit 2; }
done
"$GUARDD" --help 2>&1 | grep -q -- '--attach off|told|refused' || { echo "lockdep-check: $GUARDD knows no --attach: build this tree"; exit 2; }

# Only what this check makes is removed: refuse to start over another's.
[ ! -e "$D" ] && [ ! -e "$T" ] || { echo "lockdep-check: $D or $T is here already, another's"; exit 2; }
id "$ACCOUNT" > /dev/null 2>&1 && { echo "lockdep-check: $ACCOUNT is here already, another's"; exit 2; }

gpid=""
loops=""
uid=""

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
# guard-setup.sh's own removal of the pins, its text taken from the tree.
setup_remove_pins() {
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	)
}
cleanup() {
	for l in $loops; do
		kill -KILL "$l" 2> /dev/null
	done
	if id "$ACCOUNT" > /dev/null 2>&1; then
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
	fi
	stop_guardd
	if [ -d "$PINS" ]; then
		setup_remove_pins > /dev/null 2>&1 || echo "lockdep-check: $PINS could not be removed"
	fi
	if id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		sleep 0.5
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
		userdel -r "$ACCOUNT" 2> /dev/null || echo "lockdep-check: $ACCOUNT could not be removed"
	fi
	rm -rf "${T:?}" "${D:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== setup"
install -d -m 0755 -o root -g root "$D" "$W" "$T"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
for h in sigtarget.py; do
	install -m 0644 -o root -g root "$SRC/scripts/linux/$h" "$D/$h" || exit 2
done
# The attach family against PID, the same calls outside-check.sh makes: MODE
# mem, vmread, getfd or seize. Prints "reached" or "refused: ERROR".
cat > "$D/attach.py" << 'EOF'
import ctypes, os, sys
mode, pid = sys.argv[1], int(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
def err():
    e = ctypes.get_errno()
    print("refused: %s" % os.strerror(e))
    sys.exit(1)
try:
    with open("/proc/%d/maps" % pid) as m:
        start = int(m.readline().split("-")[0], 16)
except OSError as e:
    print("gone: %s" % e.strerror)
    sys.exit(2)
if mode == "mem":
    try:
        fd = os.open("/proc/%d/mem" % pid, os.O_RDONLY)
        os.pread(fd, 8, start)
    except OSError as e:
        print("refused: %s" % e.strerror)
        sys.exit(1)
elif mode == "vmread":
    class iovec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
    buf = ctypes.create_string_buffer(8)
    local, remote = iovec(ctypes.addressof(buf), 8), iovec(start, 8)
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    if libc.process_vm_readv(pid, ctypes.byref(local), ctypes.c_ulong(1), ctypes.byref(remote), ctypes.c_ulong(1), ctypes.c_ulong(0)) < 0:
        err()
elif mode == "getfd":
    pfd = libc.pidfd_open(pid, 0)
    if pfd < 0:
        err()
    fd = libc.pidfd_getfd(pfd, 0, 0)
    if fd < 0:
        err()
elif mode == "seize":
    if libc.ptrace(ctypes.c_long(0x4206), ctypes.c_long(pid), ctypes.c_void_p(0), ctypes.c_void_p(0)) != 0:
        err()
print("reached")
EOF
useradd -m -s /bin/bash "$ACCOUNT" || { echo "lockdep-check: cannot make $ACCOUNT"; exit 2; }
uid=$(id -u "$ACCOUNT")
install -d -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" "$T/acct"
S() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 "$AGENT" -c "$1" < /dev/null 2>&1; }
echo "recorded: kernel $(uname -r), $(grep -c . /proc/lockdep_stats) lines of lockdep_stats; $JOBS of each kind of process for $SECONDS_RUN s"

echo "== guardd-linux, both programs refusing"
before=$(dmesg --kernel 2> /dev/null | wc -l)
nohup "$GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run lockdep-check --held-file "$W/held" --stats-every 5 --signals refused --attach refused < /dev/null >> "$W/guardd.log" 2>&1 &
gpid=$!
i=0
while ! grep -q 'guardd-linux: started in' "$W/guardd.log" 2> /dev/null && [ $i -lt 300 ]; do
	sleep 0.1
	i=$((i + 1))
done
out=$(ls -A "$PINS" 2> /dev/null | tr '\n' ' ')
case $out in
*link-sigdump*link-attach* | *link-attach*link-sigdump*) pass "guardd-linux started with both programs pinned" ;;
*) fail "the programs are not both pinned: $out; $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')" ;;
esac
stamp() { dmesg --kernel 2> /dev/null | tail -n "+$((before + 1))"; }

echo "== load"
# The targets, outside every session: processes that catch the dumping
# signals, one to a job, in groups of their own so that a signal to a group
# has somewhere to go.
n=0
while [ $n -lt "$JOBS" ]; do
	: > "$T/acct/t$n.log"
	chown "$ACCOUNT" "$T/acct/t$n.log"
	# Its own session and group, so that its group is its number.
	nohup runuser -u "$ACCOUNT" -- env -i HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin setsid python3 -I "$D/sigtarget.py" "$T/acct/t$n.log" "$T/acct/t$n.pid" < /dev/null > /dev/null 2>&1 &
	loops="$loops $!"
	n=$((n + 1))
done
sleep 3
live=$(ls "$T"/acct/t*.pid 2> /dev/null | wc -l)
[ "$live" = "$JOBS" ] && pass "$JOBS targets started outside every session" || fail "only $live of $JOBS targets started"
# The programs run, before the load: a session's signal and attach to the
# first target are refused.
t0=$(cat "$T/acct/t0.pid" 2> /dev/null)
out=$(S "kill -SEGV $t0")
case $out in
*"Operation not permitted"*) pass "a session's SIGSEGV to a process outside it is refused, so the signal program runs" ;;
*) fail "the signal program refused nothing: $out" ;;
esac
out=$(S "python3 -I $D/attach.py mem $t0")
case $out in
*"refused: Operation not permitted"*) pass "a session's attach to it is refused, so the attach program runs" ;;
*) fail "the attach program refused nothing: $out" ;;
esac
# The loops. Each session is the stand-in agent, run as the account; each
# counts its calls in a file of its own, so that a loop that made none is
# seen. They end when $T/stop is made.
cat > "$D/loops.sh" << 'EOF'
# usage: loops.sh KIND N
# The signals a loop sends to every process the account runs are ignored by
# every loop, and by what they start.
trap '' QUIT SEGV ABRT ILL BUS FPE TRAP XCPU XFSZ SYS
kind=$1
n=$2
t=/tmp/guard-lockdep-check
d=/opt/guard-lockdep-check
calls=0
while [ ! -e "$t/stop" ]; do
	# a target other than this job's, so that the loops cross
	tp=$(cat "$t/acct/t$(( (n + calls) % ${JOBS:-2} )).pid" 2> /dev/null)
	[ -n "$tp" ] || { calls=$((calls + 1)); continue; }
	case $kind in
	attach)
		for m in mem vmread getfd seize; do python3 -I "$d/attach.py" "$m" "$tp" > /dev/null 2>&1; done
		cat "/proc/$tp/syscall" "/proc/$tp/stack" "/proc/$tp/personality" > /dev/null 2>&1
		;;
	signal)
		for s in 3 4 5 6 7 8 11 24 25 31 15 0; do kill -"$s" "$tp" 2> /dev/null; done
		;;
	group)
		kill -s QUIT -- "-$tp" 2> /dev/null
		kill -s SEGV -- "-$tp" 2> /dev/null
		;;
	all)
		# Every process the account may signal.
		kill -s SEGV -- -1 2> /dev/null
		sleep 0.2
		;;
	churn)
		# Sessions made and ended, and exits: a script's root moved into a
		# session of its own and out of the world again.
		i=0
		while [ $i -lt 20 ]; do
			npm_lifecycle_event=postinstall /bin/sh -c 'exit 0' &
			sh -c 'exit 0' &
			i=$((i + 1))
		done
		wait
		;;
	esac
	calls=$((calls + 1))
	echo "$calls" > "$t/acct/calls-$kind-$n"
done
EOF
chmod 0644 "$D/loops.sh"
rm -f "$T/stop"
for kind in attach signal group churn; do
	k=0
	while [ $k -lt "$JOBS" ]; do
		nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin JOBS="$JOBS" "$AGENT" "$D/loops.sh" "$kind" "$k" < /dev/null > /dev/null 2>&1 &
		loops="$loops $!"
		k=$((k + 1))
	done
done
# One job of the all-processes kind; each pass of it signals what the account
# runs, its own loops among them, which is why it ignores what it sends.
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin JOBS="$JOBS" "$AGENT" "$D/loops.sh" all 0 < /dev/null > /dev/null 2>&1 &
loops="$loops $!"
note "the load runs for $SECONDS_RUN s: attach-mode calls, signals to one process, to a group and to every process, and sessions made and ended"
elapsed=0
while [ "$elapsed" -lt "$SECONDS_RUN" ]; do
	sleep 5
	elapsed=$((elapsed + 5))
	if ! kill -0 "$gpid" 2> /dev/null; then
		fail "guardd-linux ended during the load, at $elapsed s: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"
		break
	fi
	if ! grep -q 'debug_locks: *1' /proc/lockdep_stats; then
		note "lock checking turned itself off at $elapsed s, which a report does"
		break
	fi
done
: > "$T/stop"
chmod 0644 "$T/stop"
sleep 5

echo "== what the kernel said"
for kind in attach signal group churn; do
	made=0
	for f in "$T"/acct/calls-$kind-*; do
		[ -f "$f" ] || continue
		made=$((made + $(cat "$f" 2> /dev/null || echo 0)))
	done
	if [ "$made" -gt 0 ]; then
		pass "the $kind loops made $made rounds"
	else
		fail "the $kind loops made no round, so nothing was driven"
	fi
done
report=$(stamp | grep -E -i 'possible circular locking dependency|possible recursive locking|inconsistent lock state|possible irq lock inversion|lock held when returning|bad unlock balance|BUG: |WARNING: .*lock|INFO: task .* blocked|soft lockup|hard LOCKUP|rcu.*stall' | head -n 8)
if [ -z "$report" ]; then
	pass "the kernel's log holds no report of lock checking, of a lockup or of a stall since the daemon started"
else
	fail "the kernel's log holds: $(printf '%s' "$report" | tr '\n' '|')"
	stamp > "$W/dmesg-after.txt"
	note "the whole log since the start is kept in $W/dmesg-after.txt until this check ends; copy it first"
fi
if grep -q 'debug_locks: *1' /proc/lockdep_stats; then
	pass "lock checking is still on, so it saw no inversion"
else
	fail "lock checking turned itself off: $(grep debug_locks /proc/lockdep_stats)"
fi
tainted=$(cat /proc/sys/kernel/tainted 2> /dev/null)
note "the kernel's taint is $tainted; bit 9 is a warning, bit 7 a kernel that died"
if kill -0 "$gpid" 2> /dev/null; then
	pass "guardd-linux ran through the whole load"
else
	fail "guardd-linux is not running at the end"
fi
refused=$(grep -c -E 'refused the (attach|signal)' "$W/guardd.log" 2> /dev/null)
if [ "${refused:-0}" -gt 0 ] || grep -q 'outside_held=[1-9]\|outside_dropped=[1-9]' "$W/guardd.log" 2> /dev/null; then
	pass "the programs refused calls during the load, so they were run: ${refused:-0} lines, the rest counted in the stats"
else
	fail "no refusal was told or counted, so the programs were not shown to run"
fi

echo "== lockdep-check: $passes pass, $fails FAIL"
[ "$fails" -eq 0 ]
