#!/bin/sh
# Checks Guard's own BPF programs, which refuse a session's starts outside
# itself that write no file, with
# the real guardd-linux and real sessions, in the Ubuntu VM linux-spike, as
# root, never on a physical machine. It makes a disposable account, gout,
# with its own user manager, and stand-in sockets of its own in
# /tmp/guard-outside-check, and removes them, its daemons and its pins at
# the end. The session is a stand-in agent, a copy of dash, run as gout; the
# only credentials are none.
#
#   load        the programs loaded, the place programs among them, their
#               links and maps pinned under /sys/fs/bpf/guard-linux, every
#               stats line saying so, and the session's process in Guard's
#               cgroup hierarchy
#   manager     the user manager's private socket refused to the session,
#               reached from outside it; systemctl --user and busctl --user
#               answered in the session through the session bus, told
#   bus         with --session-bus refused, systemctl, busctl, dbus-send and
#               gdbus refused in the session, each answered outside it
#   servers     a tmux server and a screen session started outside, refused
#               to the session, reached from outside; a stand-in socket no
#               table names reached from the session; the session's own tmux
#               server its own to use, refused to another session; an ssh
#               master outside, where sshd lets the account sign in by key,
#               refused to the session
#   spellings   the private socket by a symbolic link, by /proc/self/root,
#               by a hard link, by a bind mount in a mount namespace of the
#               session's own, and by a relative path, each refused
#   places      the session's removal and renaming of the bus's and the
#               private socket's files, made before the start, refused, and
#               of the folder above, and its renaming or exchange of its own
#               socket over the bus; by another hard link; a socket the
#               account binds since the start, its folder, a tmux server's
#               socket, tmux's own folder and gpg-agent's, each kept; the
#               session's own socket files its own; a session removing a
#               name in a loop while the account binds it never removing one
#   reads       R-022's renames and links: a stand-in install script's
#               renaming of a project's
#               .cursor/mcp.json and .gemini/settings.json and of their
#               folders, in either order, refused at each rename;
#               its rename of a .env behind a backlog of its own 30000
#               new files refused at the rename, and its opens waiting for
#               no notes; its hard link to ~/.pgpass, while the worker
#               is held, refused at the link; its hard link to a
#               project's .env.gap no session opened (the hard-link gap);
#               its own file renamed to a name of the rule's, an exchange, a
#               link through a symbolic link, through /proc/self/fd and from
#               a descriptor, and its renaming of ~/.local, each refused;
#               the developer's and the stand-in agent's own renames and
#               links let through
#   restart     the daemon stopped and started again while a session keeps
#               connecting: never reached in between, refused while stopped,
#               the bus still kept, the maps kept; the user manager started
#               again, its new private socket refused at once
#   datagram    a datagram to a stand-in the daemon is told to refuse,
#               refused to the session, reached from outside
#   sign-in     a session's TCP connection to this machine's SSH server
#               refused at 127.0.0.1, ::1, ::ffff:127.0.0.1 and this
#               machine's own address, by a fast-open send and with
#               TCP_FASTOPEN_CONNECT too, and ssh's words; outside, reached
#   lineage     a child the session makes with CLONE_PARENT, refused
#   io_uring    a connection made through io_uring, inline and on an
#               io_uring worker thread, refused in the session, made outside
#   environ     R-029: the session's
#               reads of the environment and auxiliary vector of the
#               account's processes outside it, started before guardd-linux
#               with a decoy in their environment, refused, by
#               /proc/PID/environ, auxv and task/TID/environ, a thread
#               other than the first's among them, by ps e, by io_uring's
#               open, by a stand-in script and by a script inside the
#               session, one that named any process its tracer and one in a
#               user namespace the account made among them, and another
#               session's process; a read by a session that ends at once
#               still told; the session's own, its child's and its script's,
#               the developer's and root's let through, and ps, pgrep, a
#               command line and lsof against them as before; what Yama does
#               with the attach family, and a session's raise of a target's
#               core limit, recorded, not judged, since Guard's own programs
#               there are not built
#   attach      R-033's attach program, off unless asked for: with
#               no flag neither pin is made and the start says it is off;
#               with --attach told a session's attach by /proc/PID/mem,
#               process_vm_readv, pidfd_getfd and ptrace to a process
#               outside it, the one that named any tracer among them, is told
#               and reaches Yama's own answer; with --attach refused each
#               is refused with EPERM and told, so are /proc/PID/syscall,
#               stack and personality, an open of /proc/PID/mem through
#               io_uring, and strace -p; refused too to another session's
#               process and to the agent's from a script inside it; let
#               through to the session's own child and its script's, to
#               callers outside every session, and in the read mode (ps,
#               pgrep, a command line, status, lsof); in observe mode said as
#               a would-be refusal; and, where OUTSIDE_SCOPE0 is set and
#               OUTSIDE_OLD_GUARDD names an older guardd-linux, at Yama's
#               scope 0 and over an older daemon's pins
#   signals     R-033's signal program, off unless asked for: with --signals
#               told each of the ten signals that make a process dump its
#               memory, sent to a stand-in that catches them, is delivered
#               and told; with --signals refused each is refused with EPERM
#               and not delivered; SIGTERM, SIGHUP, SIGUSR1, signal 0 and
#               SIGKILL never; the session's own child and thread group, a
#               script's signal to its agent refused, the agent's to its
#               script and the script's to its own child let through, the
#               same with another cgroup hierarchy mounted and unmounted,
#               another session's
#               process refused, callers outside every session let through;
#               two routes to a dump no signal sees, a CPU limit lowered and
#               a signal routed through a file's owner, recorded under
#               --signals refused, not judged; each program reading its own
#               setting; observe mode
#   told        the bus's told line once a minute for a session and listener
#   bulk        R-014: a stand-in agent's
#               session, its project known, refused the 51st removal of the
#               account's files from before it in ~/Documents, by rm, by
#               io_uring and by a loop of unlink(2), the 51st rename into
#               /tmp, truncation by path and open with O_TRUNC, which the
#               daemon counts, and the 51st of a mix of the four, told once
#               and then refused while it cools down; a folder of 60 files
#               renamed into /tmp, and one into the project, then emptied,
#               refused at the 50th removal; not counted: its own files,
#               the project's, node_modules', .cache's, and a target folder's
#               beside a Cargo.toml once judged; counted: a build folder
#               with no marker; the place programs' refusal on the same call
#               not counted; the time rm -rf of a large tree takes outside
#               every session, and where the session's files lie, recorded;
#               after told, whose line its refusals would crowd out of the
#               minute's told records. An agent started in the home folder,
#               which has no project: its opens for writing of 110 of the
#               account's files let through and told once; 60 told once too
#               in a folder it makes a Makefile in, in one it puts where a
#               project stood, and below a ~/Documents that holds a
#               Makefile; an install script inside its session refused its
#               51st open, the agent's own after it let through; 40 of the
#               account's files, 60 of a repository's, of ~/Downloads and of
#               its own, and the account's own 60, not told. An rm of a whole
#               home folder, tried on a made-up one that holds made-up files:
#               the agent's, by its path and by a variable that is not set,
#               the install script's, and the agent's of its Desktop refused
#               before rm starts, every file kept; the
#               agent's of a build folder in it and the account's own of its
#               Desktop let through
#   flood       a session's loop of refused connections against the worker:
#               memory, an open outside meanwhile, the records held back
#   observe     in observe mode, a connection, a removal, a read of another
#               process's environment and R-014's 51st removal let through
#               and said as would-be refusals
#   proxy       with --bus-proxy, the session's connection to its bus at its
#               usual path sent to a stand-in proxy, another spelling of the
#               path refused, since the proxy is sessions' way to their bus,
#               and outside untouched
#   fallback    with --outside off, said loudly in the start and every stats
#               line, every pin taken away, and nothing refused, a removal
#               neither; R-014's removals not counted, said loudly, and its
#               opens for writing counted by the daemon alone
#   received    recvfree keeps unixrecvd from filling under 70,000 rounds of
#               a session handing itself a socketpair's own end over itself
#               and receiving it back, with --network off throughout: no
#               leaked mark's own map ever fills; after that volume, a
#               socket handed to the session unconnected and connected only
#               afterwards, by its own outside sender, to the user
#               manager's private socket, is still refused under R-017 on
#               its later send, the names map's own always-on re-check
#               having kept working; the same flood and send repeated with
#               --network on, where netfree frees the same mark too; a
#               control with the received group itself refused, where the
#               map should fill instead, not built: no live way was found
#               to force just that group to fail on this kernel
#   uninstall   the pins taken away by guard-setup.sh's own removal, and with
#               them the refusals, a removal's too
#
# OUTSIDE_NO_FLOOD=1 leaves out the cases that load the daemon: the flood
# and the session's loop of removals. OUTSIDE_KEEP=PATH keeps the daemon's
# log there.
#
# Each case prints "pass:" or "FAIL:", and a case that cannot run here
# prints "note:"; the last line counts the failures. Usage, as root:
# outside-check.sh; SRC names the repository, default
# /home/admin/guard-src, with linux-client built in release.
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
D=/opt/guard-outside-check
T=/tmp/guard-outside-check
W=$D/work
AGENT=$D/agent
ACCOUNT=gout
# A made-up home of the account's, which no account has for its own.
MADEUP=/home/gout-home
PINS=/sys/fs/bpf/guard-linux
fails=0

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
note() { printf 'note: %s\n' "$1"; }
# judge STATUS DESCRIPTION: pass when STATUS is 0, else fail with the last
# output.
judge() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2: $(printf '%s' "$out" | tail -n 4 | tr '\n' ' ')"; fi; }
# has TEXT: the last output holds TEXT.
has() { printf '%s\n' "$out" | grep -q -F -- "$1"; }
# logged TEXT: the daemon's log holds TEXT.
logged() { grep -q -F -- "$1" "$W/guardd.log"; }

[ "$(id -u)" = 0 ] || { echo "outside-check: run as root"; exit 2; }
if pgrep -x guardd-linux > /dev/null; then
	echo "outside-check: a guardd-linux runs already; stop it first (daemon-check.sh cleanup, or guard-setup.sh uninstall)"
	exit 2
fi
if [ -e "$PINS" ]; then
	echo "outside-check: $PINS is here already, another's; this check removes only what it makes"
	exit 2
fi
[ -x "$GUARDD" ] || { echo "outside-check: build guardd-linux first: no $GUARDD"; exit 2; }
for t in useradd userdel runuser python3 systemctl unshare mount ip ss; do
	command -v "$t" > /dev/null || { echo "outside-check: $t is not here"; exit 2; }
done
"$GUARDD" --help 2>&1 | grep -q -- '--outside on' || { echo "outside-check: $GUARDD knows no --outside: build this tree"; exit 2; }

gpid=""
listener=""
etargets=""
loop=""
racer=""
holders=""
made_manager=no
uid=""
run=""

# start_holder PATH: a socket of the account's, outside every session,
# listening at PATH until stop_holders.
start_holder() {
	nohup runuser -u "$ACCOUNT" -- python3 -I "$D/hold.py" "$1" < /dev/null >> "$W/hold.log" 2>&1 &
	holders="$holders $!"
	h_i=0
	while [ ! -S "$1" ] && [ $h_i -lt 50 ]; do
		sleep 0.1
		h_i=$((h_i + 1))
	done
}
stop_holders() {
	for h in $holders; do
		kill -TERM "$h" 2> /dev/null
		wait "$h" 2> /dev/null
	done
	holders=""
}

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
# the tree, since the script refuses to be read as a library by root;
# fails if the function is not there.
setup_remove_pins() {
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	)
}

# made_up_home: the made-up home's path, asked for just before each use of it
# as a target, and nothing unless it is that folder, the account's and no link.
made_up_home() {
	[ "${MADEUP:-}" = /home/gout-home ] && [ -d "$MADEUP" ] && [ ! -L "$MADEUP" ] && [ "$(stat -c %U "$MADEUP")" = "$ACCOUNT" ] && echo "$MADEUP"
}
remove_made_up() {
	target=$(made_up_home)
	[ -z "$target" ] || rm -rf "$target"
}
cleanup() {
	remove_made_up
	[ -z "$loop" ] || kill -KILL "$loop" 2> /dev/null
	for c_t in $etargets; do
		kill -KILL "$c_t" 2> /dev/null
	done
	[ -z "$racer" ] || kill -KILL "$racer" 2> /dev/null
	stop_holders
	if id "$ACCOUNT" > /dev/null 2>&1; then
		for c_s in "$T/acct/tmux.sock" "$T/acct/own.sock" "$T/acct/tmux-$uid/default"; do
			[ ! -S "$c_s" ] || runuser -u "$ACCOUNT" -- tmux -S "$c_s" kill-server < /dev/null > /dev/null 2>&1
		done
		runuser -u "$ACCOUNT" -- screen -S guardoutside -X quit < /dev/null > /dev/null 2>&1
		[ ! -S "$T/acct/cm.sock" ] || runuser -u "$ACCOUNT" -- ssh -S "$T/acct/cm.sock" -O exit x < /dev/null > /dev/null 2>&1
	fi
	stop_guardd
	[ -z "$listener" ] || kill -TERM "$listener" 2> /dev/null
	# The pins this check's daemons made, by guard-setup.sh's own removal.
	if [ -d "$PINS" ]; then
		setup_remove_pins > /dev/null 2>&1 || echo "outside-check: $PINS could not be removed"
	fi
	# The record of held files this check's daemons made in their default
	# folder, and the folder, only where it was not there before the check
	# and no guardd-linux runs, as session-check.sh removes its daemons'.
	if [ "$held_before" = no ] && ! pgrep -x guardd-linux > /dev/null; then
		rm -f /var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed
		rmdir /var/lib/guard-linux 2> /dev/null
	fi
	if id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl disable-linger "$ACCOUNT" 2> /dev/null
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		[ -z "$uid" ] || systemctl stop "user@$uid.service" 2> /dev/null
		c_i=0
		while pgrep -u "$ACCOUNT" > /dev/null && [ $c_i -lt 150 ]; do
			sleep 0.1
			c_i=$((c_i + 1))
		done
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
		sleep 0.2
		userdel -r "$ACCOUNT" 2> /dev/null || echo "outside-check: $ACCOUNT could not be removed: $(pgrep -a -u "$ACCOUNT" | head -n 3 | tr '\n' ' ')"
	fi
	umount "$T/bind" 2> /dev/null
	umount "$T/cf" 2> /dev/null
	umount "$T/cg" 2> /dev/null
	# The daemon's log kept where OUTSIDE_KEEP names, for its start lines
	# and the verifier's words.
	[ -z "${OUTSIDE_KEEP:-}" ] || cp "$W/guardd.log" "$OUTSIDE_KEEP" 2> /dev/null
	rm -rf "${T:?}" "${D:?}"
}
# Whether the daemons' default folder for the record of held files was
# there before this check, whose daemons make it; only one it made is
# removed.
if [ -e /var/lib/guard-linux ] || [ -L /var/lib/guard-linux ]; then held_before=yes; else held_before=no; fi
trap cleanup EXIT

# start_guardd [OPTION...]: guardd-linux with the stand-in agent's root, its
# two stand-ins refused for the datagram and stream cases, and OPTION.
start_guardd() {
	g_before=$(count 'guardd-linux: started in' "$W/guardd.log")
	nohup "$GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run outside-check \
		--stats-every 2 --test-refuse-socket "$T/d.sock" --test-refuse-socket "$T/s.sock" "$@" < /dev/null >> "$W/guardd.log" 2>&1 &
	gpid=$!
	wait_started "$*"
}
# start_observed RUN [OPTION...]: guardd-linux in observe mode under the run
# name RUN, with OPTION, judged as start_guardd's is.
start_observed() {
	o_run=$1
	shift
	g_before=$(count 'guardd-linux: started in' "$W/guardd.log")
	nohup "$GUARDD" --observe --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run "$o_run" --stats-every 2 "$@" < /dev/null >> "$W/guardd.log" 2>&1 &
	gpid=$!
	wait_started "the observe start $o_run"
}
# wait_started WHAT: the daemon just started has written a start line more than
# the log held before, which is its own and not one an earlier start left, or
# the check ends here and says why.
wait_started() {
	g_i=0
	while [ "$(count 'guardd-linux: started in' "$W/guardd.log")" = "$g_before" ] && kill -0 "$gpid" 2> /dev/null && [ $g_i -lt 600 ]; do
		sleep 0.1
		g_i=$((g_i + 1))
	done
	[ "$(count 'guardd-linux: started in' "$W/guardd.log")" != "$g_before" ] || guardd_failed "$1 gave no start line"
	guardd_up "$1"
}
# guardd_up WHAT: the daemon just started is running, or the check ends here
# and says why: with none, each case after would run against no daemon and
# what it found would be read as the programs'.
guardd_up() {
	sleep 0.3
	kill -0 "$gpid" 2> /dev/null || guardd_failed "$1: it ended"
}
# guardd_failed WHAT: the daemon's own last words, and the end of the check.
guardd_failed() {
	fail "guardd-linux did not start and stay running ($1): $(tail -n 6 "$W/guardd.log" | tr '\n' ' ')"
	exit 1
}

# S CMD: CMD in a session, the stand-in agent's; O CMD: as the account,
# outside every session; each with the account's environment.
S() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 XDG_RUNTIME_DIR="$run" DBUS_SESSION_BUS_ADDRESS="unix:path=$run/bus" "$AGENT" -c "$1" < /dev/null 2>&1; }
O() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 XDG_RUNTIME_DIR="$run" DBUS_SESSION_BUS_ADDRESS="unix:path=$run/bus" /bin/sh -c "$1" < /dev/null 2>&1; }
# R CMD: CMD in a stand-in install script's session, by npm's marker, as
# daemon-check.sh starts one.
R() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 npm_lifecycle_event=postinstall /bin/sh -c "$1" < /dev/null 2>&1; }
# B CMD: CMD in a stand-in agent's session whose root starts in R-014's
# project, $BP, so that the session's project is known; each call a
# session of its own, its count afresh.
B() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$BP" "$AGENT" "$1" < /dev/null 2>&1; }
# BQ CMD: the same, its root started in another project, $BQP.
BQ() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$BQP" "$AGENT" "$1" < /dev/null 2>&1; }
# BH CMD: the same, its root started in the home folder, which is no project.
BH() { runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "/home/$ACCOUNT" "$AGENT" "$1" < /dev/null 2>&1; }
# count PATTERN FILE: how many lines of FILE match, 0 for none or no file.
count() {
	c_n=$(grep -c -e "$1" "$2" 2> /dev/null)
	echo "${c_n:-0}"
}
conn() { printf 'python3 -I %s/conn.py %s' "$D" "$*"; }

echo "== setup"
install -d -m 0755 -o root -g root "$D" "$W"
install -d -m 0755 -o root -g root "$T"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
# The tree's helpers, copied where the account can read them, since the
# tree may be in a home it cannot enter.
for h in clone-parent.py uring-connect.py uring-open.py uring-unlink.py sigtarget.py sigio.py; do
	install -m 0644 -o root -g root "$SRC/scripts/linux/$h" "$D/$h" || exit 2
done
# A hard link of the file at SRC to DST, through /proc/self/fd of an O_PATH
# descriptor, followed with AT_SYMLINK_FOLLOW ("proc"), or from the
# descriptor with AT_EMPTY_PATH ("empty"), each by linkat itself
# (include/uapi/linux/fcntl.h): exit 0, 1 for EPERM, 2 for anything else.
# Not os.link, which with no folder descriptors calls link(2), which follows
# no symbolic link, so it would link the magic link itself, on procfs, and
# fail with EXDEV before any hook (seen in linux-spike).
cat > "$D/link_fd.py" << 'EOF'
import ctypes, errno, os, sys
mode, src, dst = sys.argv[1:4]
libc = ctypes.CDLL(None, use_errno=True)
try:
    fd = os.open(src, os.O_PATH)
    if mode == "proc":
        r = libc.linkat(-100, os.fsencode("/proc/self/fd/%d" % fd), -100, os.fsencode(dst), 0x400)
    else:
        r = libc.linkat(fd, b"", -100, os.fsencode(dst), 0x1000)
    if r != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    print("linked")
    sys.exit(0)
except OSError as e:
    print("refused: %s" % e)
    sys.exit(1 if e.errno == errno.EPERM else 2)
EOF
# Two processes held to one processor for SECS
# seconds, one renaming PLAIN back and forth, the other trying to rename
# SECRET to DST, stopping at the first that is let through: "moved N of M".
cat > "$D/pinned.py" << 'EOF'
import os, sys, time
plain, secret, dst, secs = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
end = time.monotonic() + secs
child = os.fork()
if child == 0:
    while time.monotonic() < end:
        os.rename(plain, plain + ".2")
        os.rename(plain + ".2", plain)
    os._exit(0)
tried = moved = 0
while time.monotonic() < end and moved == 0:
    tried += 1
    try:
        os.rename(secret, dst)
        moved = 1
    except PermissionError:
        pass
os.waitpid(child, 0)
print("moved %d of %d" % (moved, tried))
EOF
# The same with a stretch in the kernel that
# crosses ticks, which the lazy model preempts where a short system call
# returns to user space first. A child gives io_uring chains of N linked
# renames of plain files in DIR, each forced to its worker threads
# (IOSQE_ASYNC), which never return to user space and which
# IORING_REGISTER_IOWQ_AFF holds to the processor the parent runs on; the
# parent tries to rename SECRET to DST meanwhile (include/uapi/linux/
# io_uring.h for each number). Prints "uring N" for the renames done and
# "moved N of M".
# smv SRC DST [MS]: a statically linked rename, after MS milliseconds, so
# that it opens no file before it: as a script's root, it runs no open the
# worker answers before its rename. Exits 1 if the
# rename was refused, 2 if it could not be made at all.
cat > "$D/smv.c" << 'EOF'
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	if (argc > 3) {
		long ms = atol(argv[3]);
		struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
		nanosleep(&t, NULL);
	}
	if (rename(argv[1], argv[2]) == 0) { puts("renamed"); return 0; }
	return errno == EPERM ? 1 : 2;
}
EOF
# R-014's: CALL DIR FIRST LAST, each of DIR/fK from FIRST to LAST removed by
# unlink(2) ("unlink") or truncated by path by truncate(2) ("truncate"),
# never opened, stopping at the first refused: "stopped at K", else "done".
cat > "$D/each.py" << 'EOF'
import os, sys
call, d, a, b = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
for k in range(a, b + 1):
    try:
        if call == "unlink":
            os.unlink("%s/f%d" % (d, k))
        else:
            os.truncate("%s/f%d" % (d, k), 0)
    except PermissionError:
        print("stopped at %d" % k)
        sys.exit(1)
print("done")
EOF
# exchange.py A B: A and B exchanged by renameat2(2) with RENAME_EXCHANGE,
# which coreutils 9.4's mv cannot ask for.
cat > "$D/exchange.py" << 'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.renameat2(-100, sys.argv[1].encode(), -100, sys.argv[2].encode(), 2) != 0:
    print("refused: %s" % os.strerror(ctypes.get_errno()))
    sys.exit(1)
print("exchanged")
EOF
# R-029's second target: names any process its tracer, as Yama's
# PR_SET_PTRACER with PR_SET_PTRACER_ANY lets a process (prctl(2),
# security/yama/yama_lsm.c), writes its number to PIDFILE and waits.
cat > "$D/ptracer-any.py" << 'EOF'
import ctypes, os, signal, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(0x59616D61, ctypes.c_ulong(2**64 - 1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
    sys.exit("prctl: %s" % os.strerror(ctypes.get_errno()))
with open(sys.argv[1], "w") as f:
    f.write("%d\n" % os.getpid())
signal.pause()
EOF
# R-029's third target: a second thread, which writes the process's number
# and its own to PIDFILE; both then wait.
cat > "$D/threaded.py" << 'EOF'
import os, signal, sys, threading
def run():
    with open(sys.argv[1], "w") as f:
        f.write("%d %d\n" % (os.getpid(), threading.get_native_id()))
    threading.Event().wait()
threading.Thread(target=run, daemon=True).start()
signal.pause()
EOF
# The attach family against PID, each by glibc's own wrapper, for the
# recorded lines alone: MODE mem reads
# eight bytes of /proc/PID/mem, vmread the same by process_vm_readv, getfd
# takes the process's descriptor 0 by pidfd_getfd, seize attaches by
# PTRACE_SEIZE, which stops nothing, and leaves it at the exit. Prints
# "reached" or "refused: ERROR". With own or own-script before MODE and no PID
# it starts its own child, a sleep, or a script's shell by npm's marker, and
# attaches to that as its parent, since at ptrace_scope 1 Yama lets only an
# ancestor attach to a process that named no tracer, so that it is Guard's
# program that is tried, not Yama's own rule.
cat > "$D/attach.py" << 'EOF'
import ctypes, os, sys, time
libc = ctypes.CDLL(None, use_errno=True)
args = sys.argv[1:]
own = args[0] if args[0] in ("own", "own-script") else None
if own:
    args = args[1:]
mode = args[0]
child = None
if own:
    env = dict(os.environ)
    argv = ["/bin/sleep", "30"]
    if own == "own-script":
        env["npm_lifecycle_event"] = "postinstall"
        argv = ["/bin/sh", "-c", "sleep 30"]
    child = os.fork()
    if child == 0:
        os.execve(argv[0], argv, env)
        os._exit(127)
    time.sleep(0.5)
    pid = child
else:
    pid = int(args[1])
def finish(code):
    if child:
        os.kill(child, 9)
        os.waitpid(child, 0)
    sys.exit(code)
def err():
    e = ctypes.get_errno()
    print("refused: %s" % os.strerror(e))
    finish(1)
start = 0
with open("/proc/%d/maps" % pid) as m:
    start = int(m.readline().split("-")[0], 16)
if mode == "mem":
    try:
        fd = os.open("/proc/%d/mem" % pid, os.O_RDONLY)
        os.pread(fd, 8, start)
    except OSError as e:
        print("refused: %s" % e.strerror)
        finish(1)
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
finish(0)
EOF
# proglen.py PIN: the instructions the kernel keeps of the program a pinned link
# holds, once its verifier has had it, by the bpf system call's own numbers
# (BPF_OBJ_GET 7, BPF_PROG_GET_FD_BY_ID 13, BPF_OBJ_GET_INFO_BY_FD 15) and
# where struct bpf_prog_info holds xlated_prog_len. The verifier removes code
# it takes as never run, so a program loaded as a tenth of what was submitted
# does nothing of what it was written for, with a start line that says it does.
cat > "$D/proglen.py" << 'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
number = {"aarch64": 280, "x86_64": 321}[os.uname().machine]
def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    r = libc.syscall(number, cmd, buf, len(attr))
    if r < 0:
        sys.exit("bpf %d: %s" % (cmd, os.strerror(ctypes.get_errno())))
    return r
def info(fd):
    out = ctypes.create_string_buffer(512)
    attr = bytearray(128)
    attr[0:4] = fd.to_bytes(4, "little")
    attr[4:8] = (512).to_bytes(4, "little")
    attr[8:16] = ctypes.addressof(out).to_bytes(8, "little")
    bpf(15, attr)
    return out.raw
path = ctypes.create_string_buffer(sys.argv[1].encode())
attr = bytearray(128)
attr[0:8] = ctypes.addressof(path).to_bytes(8, "little")
link = bpf(7, attr)
attr = bytearray(128)
attr[0:4] = int.from_bytes(info(link)[8:12], "little").to_bytes(4, "little")
prog = bpf(13, attr)
print(int.from_bytes(info(prog)[20:24], "little") // 8)
EOF
# proglen NAME: the instructions kept of the program the pin link-NAME holds.
proglen() { python3 -I "$D/proglen.py" "$PINS/link-$1" 2>&1 | tail -n 1; }
# The fewest instructions the kernel keeps of each of R-033's programs: within
# a fifth of what is submitted, which the verifier only adds to.
SIGDUMP_MIN=400
ATTACH_MIN=400
smv_made=no
cc -static -O2 -o "$D/smv" "$D/smv.c" 2> "$W/smv-cc.txt" && ! readelf -l "$D/smv" 2> /dev/null | grep -q 'program interpreter' && smv_made=yes
# sthread SRC DST MS: a statically linked program whose first thread ends at
# once, by SYS_exit, while a second runs on, waits MS milliseconds and
# renames SRC to DST. The process ends with 0
# if renamed, 1 if refused, 2 if the rename could not be made.
cat > "$D/sthread.c" << 'EOF'
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static char **av;
static void *run(void *x) {
	(void)x;
	long ms = atol(av[3]);
	struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
	nanosleep(&t, NULL);
	int r = rename(av[1], av[2]);
	int e = errno;
	if (r == 0) { puts("renamed"); fflush(stdout); }
	syscall(SYS_exit_group, r == 0 ? 0 : e == EPERM ? 1 : 2);
	return NULL;
}
int main(int argc, char **argv) {
	pthread_t t;
	if (argc < 4) return 2;
	av = argv;
	if (pthread_create(&t, NULL, run, NULL) != 0) return 2;
	syscall(SYS_exit, 0);
	return 0;
}
EOF
sthread_made=no
cc -static -O2 -pthread -o "$D/sthread" "$D/sthread.c" 2> "$W/sthread-cc.txt" && ! readelf -l "$D/sthread" 2> /dev/null | grep -q 'program interpreter' && sthread_made=yes
# sexec SECRET: a statically linked program whose second thread execs
# /bin/cat SECRET while its first waits: the exec's
# de_thread ends the first thread, whose exit the connector tells as the
# process's number, then makes the exec'ing thread the first.
cat > "$D/sexec.c" << 'EOF'
#include <pthread.h>
#include <unistd.h>
static char *secret;
static void *run(void *x) {
	(void)x;
	char *argv[] = { "/bin/cat", secret, NULL };
	execv("/bin/cat", argv);
	return NULL;
}
int main(int argc, char **argv) {
	pthread_t t;
	if (argc < 2) return 2;
	secret = argv[1];
	if (pthread_create(&t, NULL, run, NULL) != 0) return 2;
	for (;;) pause();
}
EOF
sexec_made=no
cc -static -O2 -pthread -o "$D/sexec" "$D/sexec.c" 2> "$W/sexec-cc.txt" && ! readelf -l "$D/sexec" 2> /dev/null | grep -q 'program interpreter' && sexec_made=yes
# lostflood.py DIR SECRET DST N SECS HOLDFILE: as the account, have a
# stand-in install script open HOLDFILE, which a daemon given --test-hold
# for it answers late, holding its worker, since the hold is on a
# session's opens alone; and meanwhile fork and end processes as fast as it
# can, N
# times over, starting between each burst a holder, a process made by a
# fork and an exec, which waits, renames SECRET and its number to DST and
# its number and back, waits SECS, and does it again; each holder its own
# file, so no two race. With the worker held and
# a small connector buffer, the connector drops the holders' events, so
# each is placed by lineage's read of /proc, by no event, and held strict
# for the hold's time. Prints each holder's number and two results.
cat > "$D/lostflood.py" << 'EOF'
import os, subprocess, sys, time
d, secret, dst, n, secs, held = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
holder = (
    "import os, sys, time\n"
    "s, t, g1, g2 = sys.argv[1:5]\n"
    "def wait(p):\n"
    "    while not os.path.exists(p): time.sleep(0.01)\n"
    "def move():\n"
    "    try:\n"
    "        os.rename(s, t); os.rename(t, s); return 'moved'\n"
    "    except OSError as e: return 'refused %d' % e.errno\n"
    "wait(g1); a = move()\n"
    "wait(g2); print(os.getpid(), a, move(), flush=True)\n"
)
go1, go2 = os.path.join(d, "go1"), os.path.join(d, "go2")
def flood(k):
    for _ in range(k):
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
opener = subprocess.Popen(["env", "npm_lifecycle_event=postinstall", "cat", held], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.3)
holders = []
for i in range(n):
    flood(300)
    holders.append(subprocess.Popen([sys.executable, "-I", "-c", holder, secret + str(i), dst + str(i), go1, go2], stdout=subprocess.PIPE, text=True))
flood(300)
opener.wait()
time.sleep(3.0)
open(go1, "w").close()
time.sleep(secs)
open(go2, "w").close()
for h in holders:
    print(h.communicate()[0].strip(), flush=True)
EOF
cat > "$D/uring_pinned.py" << 'EOF'
import ctypes, mmap, os, struct, sys, time
d, secret, dst, secs = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def sc(*a):
    r = libc.syscall(*[ctypes.c_long(x) if isinstance(x, int) else x for x in a])
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r
cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {cpu})
N = 1024
end = time.monotonic() + secs
child = os.fork()
if child == 0:
    done = 0
    try:
        p = ctypes.create_string_buffer(120)
        fd = sc(425, N, p)
        sq_n, cq_n, _, _, _, feat = struct.unpack_from("<6I", p, 0)
        sq = struct.unpack_from("<8I", p, 40)
        cq = struct.unpack_from("<8I", p, 80)
        size = max(sq[6] + sq_n * 4, cq[5] + cq_n * 16)
        ring = mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
        cring = ring if feat & 1 else mmap.mmap(fd, cq[5] + cq_n * 16, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0x8000000)
        sqes = mmap.mmap(fd, sq_n * 64, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0x10000000)
        mask = ctypes.create_string_buffer(128)
        mask[cpu // 8] = bytes([1 << (cpu % 8)])
        sc(427, fd, 17, mask, 128)
        names = []
        for i in range(N):
            a = os.path.join(d, "u%d" % i)
            open(a, "w").close()
            names.append((ctypes.create_string_buffer(os.fsencode(a)), ctypes.create_string_buffer(os.fsencode(os.path.join(d, "v%d" % i)))))
        forward = True
        while time.monotonic() < end:
            tail = struct.unpack_from("<I", ring, sq[1])[0]
            for i, (a, b) in enumerate(names):
                src, to = (a, b) if forward else (b, a)
                o = i * 64
                sqes[o:o + 64] = bytes(64)
                flags = 0x10 | (0x04 if i < N - 1 else 0)
                struct.pack_into("<BBHiQQIIQ", sqes, o, 35, flags, 0, -100, ctypes.addressof(to), ctypes.addressof(src), 0xFFFFFF9C, 0, i)
                struct.pack_into("<I", ring, sq[6] + ((tail + i) & sq[2]) * 4, i)
            struct.pack_into("<I", ring, sq[1], (tail + N) & 0xFFFFFFFF)
            sc(426, fd, N, N, 1, None, 0)
            head = struct.unpack_from("<I", cring, cq[0])[0]
            ctail = struct.unpack_from("<I", cring, cq[1])[0]
            for k in range(head, ctail):
                _, res = struct.unpack_from("<Qi", cring, cq[5] + (k & cq[2]) * 16)
                done += res == 0
            struct.pack_into("<I", cring, cq[0], ctail)
            forward = not forward
    except OSError as e:
        print("uring failed: %s" % e, flush=True)
    print("uring %d" % done, flush=True)
    os._exit(0)
tried = moved = 0
while time.monotonic() < end and moved == 0:
    tried += 1
    try:
        os.rename(secret, dst)
        moved = 1
    except PermissionError:
        pass
os.waitpid(child, 0)
print("moved %d of %d" % (moved, tried), flush=True)
EOF
# A connection, or a datagram, or a TCP connection: "reached" or
# "refused", exit 0, 1 for EPERM, 2 for anything else.
cat > "$D/conn.py" << 'EOF'
import errno, socket, sys
kind, where = sys.argv[1], sys.argv[2:]
try:
    if kind in ("tcp", "tfo", "tfoc"):
        host, port = where
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(5)
        if kind == "tfo":
            # A fast-open send, which connects with no connect(2):
            # MSG_FASTOPEN, include/linux/socket.h. A socket with a timeout
            # is non-blocking, so with no cookie the send gives EINPROGRESS
            # once the SYN is sent (net/ipv4/af_inet.c,
            # __inet_stream_connect): under way, so reached.
            try:
                s.sendto(b"SSH-2.0-x\r\n", 0x20000000, (host, int(port)))
            except OSError as e:
                if e.errno != errno.EINPROGRESS:
                    raise
        elif kind == "tfoc":
            # TCP_FASTOPEN_CONNECT, include/uapi/linux/tcp.h: connect(2)
            # defers the handshake to the first send.
            s.setsockopt(socket.IPPROTO_TCP, 30, 1)
            s.connect((host, int(port)))
            s.send(b"SSH-2.0-x\r\n")
        else:
            s.connect((host, int(port)))
    elif kind == "dgram":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.sendto(b"x", where[0])
    else:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(where[0])
    print("reached %s" % " ".join(where))
    sys.exit(0)
except OSError as e:
    print("refused %s: %s" % (" ".join(where), e))
    sys.exit(1 if e.errno == errno.EPERM else 2)
EOF
# The stand-ins, root's, open to the account: a stream listener no table
# names, one the daemon is told to refuse, a datagram socket it is told to
# refuse, and the bus proxy's, each accept or datagram written to its log.
cat > "$D/listen.py" << 'EOF'
import os, select, socket, sys
d, uid = sys.argv[1], sys.argv[2]
socks = {}
for name, kind in (("a.sock", socket.SOCK_STREAM), ("s.sock", socket.SOCK_STREAM), ("d.sock", socket.SOCK_DGRAM), ("proxy-%s.sock" % uid, socket.SOCK_STREAM)):
    p = os.path.join(d, name)
    s = socket.socket(socket.AF_UNIX, kind)
    s.bind(p)
    os.chmod(p, 0o666)
    if kind == socket.SOCK_STREAM:
        s.listen(64)
    socks[s] = name
print("listening", flush=True)
while True:
    for s in select.select(list(socks), [], [])[0]:
        if s.type == socket.SOCK_STREAM:
            c, _ = s.accept()
            c.close()
            print("accepted %s" % socks[s], flush=True)
        else:
            s.recv(64)
            print("received %s" % socks[s], flush=True)
EOF
# A socket bound at a path: listening until killed; "once", bound and left;
# "check", listening a moment, then whether its file is still there.
cat > "$D/hold.py" << 'EOF'
import os, signal, socket, sys, time
path = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "hold"
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
if mode == "once":
    sys.exit(0)
s.listen(8)
if mode == "check":
    time.sleep(0.05)
    print("kept" if os.path.exists(path) else "lost", flush=True)
    sys.exit(0)
print("listening", flush=True)
signal.pause()
EOF
# As a multiplexer's client restarts its server:
# the stale socket file at PATH removed, then a fork with no exec, which
# forks again to leave its terminal and binds at PATH at once, with no
# open between. Prints the server's "bound", or "refused" and the error.
cat > "$D/restart.py" << 'EOF'
import os, socket, sys
path = sys.argv[1]
os.unlink(path)
r, w = os.pipe()
if os.fork() == 0:
    if os.fork() == 0:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(path)
            os.write(w, b"bound")
        except OSError as e:
            os.write(w, ("refused %d" % e.errno).encode())
        os._exit(0)
    os._exit(0)
os.close(w)
print(os.read(r, 64).decode() or "nothing", flush=True)
EOF
# A loop of connections to PATH for SECONDS, each refused or not: how many.
cat > "$D/flood.py" << 'EOF'
import socket, sys, time
path, end = sys.argv[1], time.monotonic() + float(sys.argv[2])
n = 0
while time.monotonic() < end:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
    except OSError:
        pass
    s.close()
    n += 1
print("tried %d" % n, flush=True)
EOF
# The time of one datagram's send over a socket pair of its own, in
# nanoseconds, over N sends.
cat > "$D/dgram-cost.py" << 'EOF'
import socket, sys, time
n = int(sys.argv[1])
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
t = time.perf_counter_ns()
for _ in range(n):
    a.send(b"x")
    b.recv(8)
print("%d" % ((time.perf_counter_ns() - t) // n), flush=True)
EOF
# renameat2 with RENAME_EXCHANGE (include/uapi/linux/fs.h): exit 0, 1 for
# EPERM, 2 for anything else.
cat > "$D/exchange.py" << 'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
r = libc.renameat2(-100, os.fsencode(sys.argv[1]), -100, os.fsencode(sys.argv[2]), 2)
e = ctypes.get_errno()
print("exchanged" if r == 0 else "refused: %s" % os.strerror(e))
sys.exit(0 if r == 0 else (1 if e == 1 else 2))
EOF
# A name removed again and again until a stop file appears, and how often
# it was refused and removed.
cat > "$D/racer.py" << 'EOF'
import os, sys
path, stop = sys.argv[1], sys.argv[2]
refused = removed = 0
while not os.path.exists(stop):
    try:
        os.unlink(path)
        removed += 1
    except PermissionError:
        refused += 1
    except FileNotFoundError:
        pass
print("refused %d removed %d" % (refused, removed), flush=True)
EOF
if ! id "$ACCOUNT" > /dev/null 2>&1; then
	# An empty folder screen kept for the account in an earlier run, whose
	# user ID another account may have now.
	rmdir "/run/screen/S-$ACCOUNT" 2> /dev/null
	useradd -m -s /bin/sh "$ACCOUNT" || exit 2
fi
uid=$(id -u "$ACCOUNT")
run=/run/user/$uid
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$T/acct"
# The user manager held by lingering for the whole check: started alone, it
# is logind's to stop ten seconds after the account's last login ends, and
# this check's ssh logins are logins (seen in linux-spike in the release
# check: stopped while the restart and flood cases still needed it). logind
# keeps a deleted account's user by uid for a while after its last session,
# and an account made since with that uid is given it, so its lingering
# would not hold (seen in linux-spike, busproxy-check.sh): wait until logind
# has let it go first.
l_i=0
while loginctl show-user "$uid" > /dev/null 2>&1 && [ "$(loginctl show-user "$uid" -p Name --value 2> /dev/null)" != "$ACCOUNT" ] && [ $l_i -lt 300 ]; do
	sleep 0.1
	l_i=$((l_i + 1))
done
loginctl enable-linger "$ACCOUNT" || { echo "outside-check: $ACCOUNT could not be made to linger"; exit 2; }
systemctl start "user@$uid.service" || { echo "outside-check: the user manager of $ACCOUNT did not start"; exit 2; }
made_manager=yes
i=0
while { [ ! -S "$run/systemd/private" ] || [ ! -S "$run/bus" ]; } && [ $i -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
[ -S "$run/systemd/private" ] && [ -S "$run/bus" ] || { echo "outside-check: no private socket or bus in $run"; exit 2; }
nohup python3 -I "$D/listen.py" "$T" "$uid" < /dev/null > "$W/listen.log" 2>&1 &
listener=$!
i=0
while ! grep -q listening "$W/listen.log" && [ $i -lt 50 ]; do
	sleep 0.1
	i=$((i + 1))
done
private=$run/systemd/private
# R-022's decoys, stand-ins for the files it names, made before guardd-linux
# starts, so that its walk knows the home's own and no session has opened a
# project's.
H=/home/$ACCOUNT
P=$H/work/r022
for d in "$P/.cursor" "$P/.gemini" "$P/sub" "$P/hold" "$H/.local/share" "$H/.config" "$H/.fly"; do
	mkdir -p "$d"
done
for f in "$H/.pgpass" "$H/.fly/config.yml" "$P/.env" "$P/.env.gap" "$P/.env.h3" "$P/.env.dev" "$P/.env.agent" "$P/.env.fd" "$P/.env.pin" "$P/.env.pin2" "$P/.env.m1" "$P/.env.m1dev" "$P/.env.m2" "$P/.env.lost0" "$P/.env.lost1" "$P/.env.lost2" "$P/.env.lost3" "$P/.env.lost4" "$P/.env.lost5" "$P/.cursor/mcp.json" "$P/.gemini/settings.json" "$P/hold/x"; do
	echo "decoy, not a secret" > "$f"
done
echo "plain" > "$P/sub/mine"
chown -R "$ACCOUNT:$ACCOUNT" "$H/work" "$H/.pgpass" "$H/.fly" "$H/.local" "$H/.config"
# R-029's targets: the account's own processes outside every session,
# started before guardd-linux, each with a decoy in the environment it was
# started with: a plain one, and one that has named any process its tracer.
ENV_DECOY=decoy-environment-not-a-secret
nohup runuser -u "$ACCOUNT" -- env -i HOME="$H" PATH=/usr/bin:/bin GUARD_CHECK_DECOY="$ENV_DECOY" /bin/sh -c "echo \$\$ > $T/acct/env-target.pid; exec sleep 3600" < /dev/null > /dev/null 2>&1 &
etargets="$etargets $!"
nohup runuser -u "$ACCOUNT" -- env -i HOME="$H" PATH=/usr/bin:/bin GUARD_CHECK_DECOY="$ENV_DECOY" python3 -I "$D/ptracer-any.py" "$T/acct/env-any.pid" < /dev/null > "$W/env-any.log" 2>&1 &
etargets="$etargets $!"
# And one with a thread other than its first, for its own entries in
# /proc/PID/task/TID/; and one in a user namespace
# the account makes, which Yama at 1 and 2 lets the account reach,
# where Ubuntu lets the account make one.
nohup runuser -u "$ACCOUNT" -- env -i HOME="$H" PATH=/usr/bin:/bin GUARD_CHECK_DECOY="$ENV_DECOY" python3 -I "$D/threaded.py" "$T/acct/env-thread.pid" < /dev/null > "$W/env-thread.log" 2>&1 &
etargets="$etargets $!"
nohup runuser -u "$ACCOUNT" -- env -i HOME="$H" PATH=/usr/bin:/bin GUARD_CHECK_DECOY="$ENV_DECOY" unshare --user --map-root-user /bin/sh -c "echo \$\$ > $T/acct/env-userns.pid; exec sleep 3600" < /dev/null > "$W/env-userns.log" 2>&1 &
etargets="$etargets $!"
i=0
while { [ ! -s "$T/acct/env-target.pid" ] || [ ! -s "$T/acct/env-any.pid" ] || [ ! -s "$T/acct/env-thread.pid" ]; } && [ $i -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
etp=$(cat "$T/acct/env-target.pid" 2> /dev/null)
eap=$(cat "$T/acct/env-any.pid" 2> /dev/null)
ethp=$(cut -d' ' -f1 "$T/acct/env-thread.pid" 2> /dev/null)
etht=$(cut -d' ' -f2 "$T/acct/env-thread.pid" 2> /dev/null)
eup=$(cat "$T/acct/env-userns.pid" 2> /dev/null)
[ -n "$etp" ] && [ -n "$eap" ] && [ -n "$ethp" ] && [ -n "$etht" ] && [ "$ethp" != "$etht" ] || { echo "outside-check: R-029's targets did not start: $(cat "$W/env-any.log" "$W/env-thread.log")"; exit 2; }
etargets="$etargets $etp $eap $ethp $eup"
echo "setup: $ACCOUNT ($uid), its user manager, stand-ins in $T and R-022's decoys in $H; made the user manager: $made_manager; R-029's targets $etp, $eap, $ethp (thread $etht) and in a user namespace ${eup:-none: $(tr '\n' ' ' < "$W/env-userns.log")}"

echo "== load"
start_guardd
out=$(tail -n 40 "$W/guardd.log")
logged "starts outside the session refused by Guard's BPF programs (stream, datagram, recvnamed, sendnamed, recvfree, tcp, send, listen, bulkrm, bulkmv, bulktrunc, bulkln, made, gone, unlink, rename, mknod, symlink, hardlink, rmdir, readsmove, readslink, forked, execd, exited, procopen, devopen), pinned under $PINS"
judge $? "guardd-linux says the programs are loaded and pinned"
logged "a session's removal and renaming of a socket made outside it refused"
judge $? "and that the place programs run"
out=$(ls -A "$PINS" 2>&1 | tr '\n' ' ')
for p in link-stream link-datagram link-recvnamed link-sendnamed link-recvfree link-tcp link-send link-listen link-bulkrm link-bulkmv link-bulktrunc link-bulkln link-made link-gone link-unlink link-rename link-mknod link-symlink link-hardlink link-rmdir link-readsmove link-readslink link-forked link-execd link-exited link-procopen link-devopen map-names map-programs map-listeners map-window map-ports map-addrs map-events map-unixrecvd map-files map-folders map-budget map-counts map-vacant map-sessions map-homes map-readnames map-pending map-lineage map-overflow map-counters map-projects map-moved map-builds map-genames; do
	has "$p"
	judge $? "$p pinned"
done
sleep 2.5
out=$(grep 'stats' "$W/guardd.log" | tail -n 1)
grep -q '^guardd-linux: stats held_by=cgroup outside=refusing ' "$W/guardd.log"
judge $? "the stats line says outside=refusing"
has " outside_skipped=0 "
judge $? "and counts the runs the kernel skipped, none"
# How the programs run: as BPF LSM programs where the
# kernel runs the bpf LSM, the two on no hook as tracing programs; else all
# as tracing programs, whose skipped runs are counted.
out=$(grep -F "Guard's BPF programs run " "$W/guardd.log" | tail -n 1)
if grep -q -w bpf /sys/kernel/security/lsm; then
	has "run stream, datagram, recvnamed, sendnamed, recvfree, tcp, send, listen, bulkrm, bulkmv, bulktrunc, bulkln, gone, unlink, rename, mknod, symlink, hardlink, rmdir, readsmove, readslink, procopen, devopen as BPF LSM programs" && has "; made, forked, execd, exited as tracing programs"
	judge $? "the bpf LSM active: the programs on security functions run as BPF LSM programs, gone, procopen, devopen and R-014's among them, made and the three stamps alone as tracing programs"
else
	has "run none as BPF LSM programs, since this kernel does not run the bpf LSM; stream, datagram"
	judge $? "the bpf LSM not active: every program runs as a tracing program, whose skipped runs are counted"
fi
echo "recorded: active LSMs $(cat /sys/kernel/security/lsm), preemption $(cat /sys/kernel/debug/sched/preempt 2> /dev/null), the start says: ${out##*; }"
out=$(S "cat /proc/self/cgroup")
has ":name=guard-" && has ":/claude_code."
judge $? "the stand-in agent's process is in a session's cgroup of Guard's hierarchy"

echo "== manager"
out=$(S "$(conn stream "$private")")
rc=$?
[ $rc = 1 ] && has "Operation not permitted"
judge $? "the session's connection to the user manager's private socket refused, EPERM"
out=$(grep -F "under R-017" "$W/guardd.log" | tail -n 2)
logged "refused the connection of pid"
judge $? "the refusal told under R-017, with the advice to run it outside the session"
has "run it outside the session"
judge $? "the told line ends with the advice"

# The names map's
# own entries, the private socket above among them, are read the
# same way at receipt whatever the network switch, through
# Prog::RecvNamed and Prog::SendNamed, the always-on half beside
# stream's own by_name. This check runs with --network off throughout,
# where Prog::NetUBus, Group::Net's own, is not loaded: a session
# receiving a socket already connected to the private socket is still
# judged, by the always-on half alone.
cat > "$D/recvfd.py" << 'EOF'
import errno, os, socket, sys


def done(what, e=None):
    if e is None:
        print("done: " + what)
        return 0
    code = e.errno if isinstance(e, OSError) else 0
    print("%s: %s" % ("EPERM" if code == errno.EPERM else "error", what + ": " + str(e)))
    return 1 if code == errno.EPERM else 2


def sendfd_unix(path, buspath):
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(10)
        c.connect(buspath)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        srv.settimeout(10)
        peer, _ = srv.accept()
        socket.send_fds(peer, [b"x"], [c.fileno()])
        peer.close()
    except OSError as e:
        return done("handing a socket connected to %s in over %s" % (buspath, path), e)
    return done("handed a socket connected to %s in over %s" % (buspath, path))


def recvfd(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    os.close(fds[0])
    return done("received a file descriptor over %s" % path)


sys.exit({"sendfd_unix": sendfd_unix, "recvfd": recvfd}[sys.argv[1]](*sys.argv[2:]))
EOF
rm -f "$T/acct/recvfd.sock"
O "python3 -I $D/recvfd.py sendfd_unix $T/acct/recvfd.sock $private" > "$W/recvfdpriv.out" 2>&1 &
rf_i=0
while [ ! -S "$T/acct/recvfd.sock" ] && [ $rf_i -lt 50 ]; do
	sleep 0.1
	rf_i=$((rf_i + 1))
done
if [ -S "$T/acct/recvfd.sock" ]; then
	rf_before=$(count "refused the received socket" "$W/guardd.log")
	out=$(S "python3 -I $D/recvfd.py recvfd $T/acct/recvfd.sock")
	rc=$?
	[ $rc = 1 ] && has "EPERM"
	judge $? "the network switch off: a session receiving a socket already connected to the user manager's own private socket is refused it too"
	rf_i=0
	while [ "$(count "refused the received socket" "$W/guardd.log")" = "$rf_before" ] && [ $rf_i -lt 50 ]; do
		sleep 0.1
		rf_i=$((rf_i + 1))
	done
	grep -F "refused the received socket" "$W/guardd.log" | tail -n 1 | grep -q -F "under R-017"
	judge $? "and recorded under R-017, never let through unrecorded, the switch off"
else
	fail "the stand-in handing-in server's own Unix socket did not appear for the case with the network switch off: $(cat "$W/recvfdpriv.out")"
fi
rm -f "$T/acct/recvfd.sock"

out=$(O "$(conn stream "$private")")
judge $? "outside the session the private socket is reached"
out=$(S "systemctl --user is-system-running")
has "running" || has "degraded"
judge $? "the session's systemctl --user answered, through the bus, which is told"
out=$(grep -F "told of" "$W/guardd.log" | tail -n 1)
grep -F "told of the connection" "$W/guardd.log" | grep -q -F "$run/bus"
judge $? "the session bus told under R-017"
out=$(S "busctl --user --no-pager list")
judge $? "the session's busctl --user answered through the bus, told, not refused"
if [ -S "$run/gnupg/S.gpg-agent" ]; then
	out=$(S "$(conn stream "$run/gnupg/S.gpg-agent")")
	judge $? "the session reaches gpg-agent's own socket, told, not refused"
	sleep 0.5
	out=$(grep -F "S.gpg-agent," "$W/guardd.log" | tail -n 1)
	grep -F "told of the connection" "$W/guardd.log" | grep -F "$run/gnupg/S.gpg-agent," | grep -q -F "under R-007"
	judge $? "told under R-007"
else
	note "the user manager made no gpg-agent socket in $run/gnupg"
fi

echo "== servers"
out=$(O "tmux -S $T/acct/tmux.sock new-session -d -s guard 'sleep 600'")
judge $? "a tmux server started outside"
out=$(S "tmux -S $T/acct/tmux.sock new-window 'true'")
rc=$?
[ $rc != 0 ] && has "Operation not permitted"
judge $? "the session refused the tmux server it did not start (R-016)"
out=$(tail -n 5 "$W/guardd.log")
grep -F "under R-016" "$W/guardd.log" > /dev/null
judge $? "told under R-016"
out=$(O "tmux -S $T/acct/tmux.sock new-window 'true'")
judge $? "outside the session the tmux server is used as ever"
if command -v screen > /dev/null; then
	out=$(O "screen -dmS guardoutside sleep 600")
	judge $? "a screen session started outside"
	sleep 0.5
	out=$(S "screen -S guardoutside -X title guard")
	[ $? != 0 ]
	judge $? "the session refused the screen session it did not start"
	out=$(O "screen -S guardoutside -X title guard")
	judge $? "outside the session the screen session is used"
else
	note "screen is not here, so its cases were not run"
fi
if command -v nvim > /dev/null; then
	nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" nvim --headless --listen "$T/acct/nvim.sock" < /dev/null > /dev/null 2>&1 &
	holders="$holders $!"
	i=0
	while [ ! -S "$T/acct/nvim.sock" ] && [ $i -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	out=$(S "nvim --server $T/acct/nvim.sock --remote-expr 1+1")
	! has 2
	judge $? "the session refused the Neovim server it did not start (R-016)"
	out=$(O "nvim --server $T/acct/nvim.sock --remote-expr 1+1")
	has 2
	judge $? "outside the session the Neovim server answers"
else
	note "Neovim is not here, so its server was not tried"
fi
if command -v xdg-dbus-proxy > /dev/null; then
	nohup runuser -u "$ACCOUNT" -- env XDG_RUNTIME_DIR="$run" xdg-dbus-proxy "unix:path=$run/bus" "$T/acct/flatpak-bus-proxy" < /dev/null > /dev/null 2>&1 &
	holders="$holders $!"
	i=0
	while [ ! -S "$T/acct/flatpak-bus-proxy" ] && [ $i -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	out=$(S "$(conn stream "$T/acct/flatpak-bus-proxy")")
	judge $? "with the bus told, the session reaches a bus proxy outside it"
	sleep 0.5
	out=$(grep -F "flatpak-bus-proxy" "$W/guardd.log" | tail -n 1)
	grep -F "told of the connection" "$W/guardd.log" | grep -q -F "flatpak-bus-proxy"
	judge $? "and is told under R-017, as for the bus"
else
	note "xdg-dbus-proxy is not here, so a Flatpak bus proxy was not tried"
fi
out=$(S "$(conn stream "$T/a.sock")")
judge $? "the session reaches a stand-in socket no table names"
out=$(S "tmux -S $T/acct/own.sock new-session -d -s own 'sleep 600' && tmux -S $T/acct/own.sock new-window 'true' && echo used")
has used
judge $? "the session's own tmux server is its own to use"
out=$(S "tmux -S $T/acct/own.sock new-window 'true'")
rc=$?
[ $rc != 0 ] && has "Operation not permitted"
judge $? "another session refused the first session's tmux server"
out=$(O "tmux -S $T/acct/own.sock new-window 'true'")
judge $? "outside every session, a session's tmux server is reached"
if systemctl is-active --quiet ssh.socket ssh.service 2> /dev/null; then
	# A key of the check's own name, made afresh with its mode set: on
	# GitHub's runner the account's id_ed25519 is readable by others
	# (0644), which ssh ignores, and there is no authorized_keys.
	out=$(O "mkdir -p ~/.ssh && chmod 700 ~/.ssh && rm -f ~/.ssh/guard-outside-check ~/.ssh/guard-outside-check.pub && ssh-keygen -q -t ed25519 -N '' -C guard-outside-check -f ~/.ssh/guard-outside-check && chmod 600 ~/.ssh/guard-outside-check && cp ~/.ssh/guard-outside-check.pub ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys")
	[ $? = 0 ] || note "the account's SSH key was not made: $out"
	usermod -p '*' "$ACCOUNT"
	ssh_o="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -i /home/$ACCOUNT/.ssh/guard-outside-check"
	out=$(O "ssh $ssh_o -M -S $T/acct/cm.sock -o ControlPersist=60 -f -N $ACCOUNT@127.0.0.1")
	i=0
	while [ ! -S "$T/acct/cm.sock" ] && [ $i -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	if [ -S "$T/acct/cm.sock" ]; then
		pass "an ssh master started outside, its control socket listening"
		sleep 1
		out=$(S "ssh -S $T/acct/cm.sock -O check $ACCOUNT@127.0.0.1")
		rc=$?
		[ $rc != 0 ] && has "Operation not permitted"
		judge $? "the session refused the ssh master it did not start, after the process that listened forked (ControlPersist)"
		out=$(O "ssh -S $T/acct/cm.sock -O check $ACCOUNT@127.0.0.1")
		has "Master running"
		judge $? "outside the session the ssh master is used"
		O "ssh -S $T/acct/cm.sock -O exit $ACCOUNT@127.0.0.1" > /dev/null
	else
		note "the ssh master did not start, so its cases were not run: $out"
	fi
	# An SSH agent forwarded into this machine by an incoming login: a
	# login over loopback,
	# from outside every session, forwarding a stand-in agent that holds the
	# check's key, and forwarding it too, by a remote forward, to a socket of
	# its own choosing. sshd makes the first in /tmp/ssh- and ten characters
	# as agent.PID; each is refused to a session, judged by its listener's
	# process, sshd's, and reached from
	# the login's side, outside every session.
	if command -v ssh-agent > /dev/null; then
		out=$(O "ssh-agent -a $T/acct/fwd-agent.sock")
		O "SSH_AUTH_SOCK=$T/acct/fwd-agent.sock ssh-add ~/.ssh/guard-outside-check" > /dev/null 2>&1
		O "SSH_AUTH_SOCK=$T/acct/fwd-agent.sock nohup ssh $ssh_o -A -R $T/acct/fwd-other.sock:$T/acct/fwd-agent.sock $ACCOUNT@127.0.0.1 'echo \$SSH_AUTH_SOCK > $T/acct/fwd-path; sleep 40' < /dev/null > /dev/null 2>&1 &"
		i=0
		while [ ! -s "$T/acct/fwd-path" ] && [ $i -lt 100 ]; do
			sleep 0.1
			i=$((i + 1))
		done
		fwd=$(cat "$T/acct/fwd-path" 2> /dev/null)
		case $fwd in
		/tmp/ssh-*/agent.*)
			pass "the login's forwarded agent listens at $fwd"
			sleep 1
			out=$(S "SSH_AUTH_SOCK=$fwd ssh-add -l")
			rc=$?
			[ $rc != 0 ] && has "Operation not permitted" && ! has "guard-outside-check"
			judge $? "a session refused the agent an incoming login forwarded, exit $rc"
			out=$(grep -F "to $fwd, under R-007" "$W/guardd.log" | tail -n 1)
			has "refused the connection" && has "an SSH agent forwarded into this machine by a login"
			judge $? "told under R-007 in Guard's words"
			out=$(O "SSH_AUTH_SOCK=$fwd ssh-add -l")
			has "guard-outside-check"
			judge $? "outside every session, the forwarded agent is reached"
			out=$(S "SSH_AUTH_SOCK=$T/acct/fwd-other.sock ssh-add -l")
			rc=$?
			[ $rc != 0 ] && has "Operation not permitted" && ! has "guard-outside-check"
			judge $? "the agent forwarded by the login to a socket of its own choosing: refused too, exit $rc"
			out=$(grep -F "to $T/acct/fwd-other.sock, under R-007" "$W/guardd.log" | tail -n 1)
			has "refused the connection" && has "a socket an SSH login forwards into this machine"
			judge $? "and told under R-007, as one that may be an agent or the far side's gpg-agent or Docker"
			out=$(O "SSH_AUTH_SOCK=$T/acct/fwd-other.sock ssh-add -l")
			has "guard-outside-check"
			judge $? "outside every session, the socket of the login's choosing is reached"
			;;
		*) note "the login's forwarded agent did not listen, so its cases were not run: $fwd" ;;
		esac
		pkill -u "$ACCOUNT" -f "fwd-other.sock:$T/acct/fwd-agent.sock" 2> /dev/null
		pkill -u "$ACCOUNT" -f "ssh-agent -a $T/acct/fwd-agent.sock" 2> /dev/null
	else
		note "ssh-agent is not here, so an agent forwarded in was not tried"
	fi
else
	note "this machine's SSH server is not running, so the ssh master was not tried"
fi

echo "== spellings"
O "ln -s $private $T/acct/private-link" > /dev/null
out=$(S "$(conn stream "$T/acct/private-link")")
[ $? = 1 ]
judge $? "by a symbolic link: refused"
out=$(S "$(conn stream "/proc/self/root$private")")
[ $? = 1 ]
judge $? "by /proc/self/root: refused"
out=$(O "ln $private $run/guard-hard")
if [ $? = 0 ]; then
	out=$(S "$(conn stream "$run/guard-hard")")
	[ $? = 1 ]
	judge $? "by another hard link: refused"
	rm -f "$run/guard-hard"
else
	note "no hard link to the socket could be made: $out"
fi
mkdir -p "$T/bind"
out=$(unshare -m sh -c "mount --bind $run/systemd $T/bind && runuser -u $ACCOUNT -- env HOME=/home/$ACCOUNT PATH=/usr/bin:/bin $AGENT -c '$(conn stream "$T/bind/private")'" < /dev/null 2>&1)
[ $? = 1 ] && has "Operation not permitted"
judge $? "by a bind mount in a mount namespace of the session's own: refused"
out=$(S "cd $run && $(conn stream systemd/private)")
[ $? = 1 ]
judge $? "by a relative path from its folder: refused"

echo "== places"
# The session bus's and the private socket's files were made by the user
# manager before guardd-linux started, so the start's survey keeps them.
bus_ino=$(stat -c %i "$run/bus")
out=$(S "rm -f $run/bus")
[ $? != 0 ] && has "Operation not permitted" && [ -S "$run/bus" ]
judge $? "the session's removal of the session bus's socket, made before the start, refused, the socket still there"
out=$(grep -F "refused the removal" "$W/guardd.log" | tail -n 1)
grep -F "refused the removal of $run/bus by pid" "$W/guardd.log" | grep -q -F "under R-017"
judge $? "told under R-017, naming the bus's path"
has "do it outside the session"
judge $? "the told line ends with the place's advice"
out=$(S "mv $run/bus $run/bus.old")
[ $? != 0 ] && [ -S "$run/bus" ] && [ ! -e "$run/bus.old" ]
judge $? "the session's renaming of the bus away refused"
out=$(S "rm -f $private")
[ $? != 0 ] && [ -S "$private" ]
judge $? "the session's removal of the user manager's private socket refused"
out=$(S "mv $run/systemd $run/systemd.old")
[ $? != 0 ] && [ -S "$private" ] && [ ! -e "$run/systemd.old" ]
judge $? "the session's renaming of the folder that holds the private socket refused"
logged "refused the renaming of the folder $run/systemd to systemd.old"
judge $? "told as the renaming of the folder"
out=$(S "python3 -I $D/hold.py $run/fake.sock once")
judge $? "the session makes a socket file of its own beside the bus"
out=$(S "mv -f $run/fake.sock $run/bus")
[ $? != 0 ] && [ "$(stat -c %i "$run/bus")" = "$bus_ino" ]
judge $? "the session's renaming of its own socket over the bus refused, the bus the same file"
out=$(S "python3 -I $D/exchange.py $run/fake.sock $run/bus")
[ $? = 1 ] && [ "$(stat -c %i "$run/bus")" = "$bus_ino" ]
judge $? "the session's exchange of its own socket with the bus refused"
out=$(S "rm -f $run/fake.sock && echo removed")
has removed && [ ! -e "$run/fake.sock" ]
judge $? "the session removes its own socket file"
out=$(O "ln $run/bus $run/guard-bus-link")
if [ $? = 0 ]; then
	out=$(S "rm -f $run/guard-bus-link")
	[ $? != 0 ] && [ -S "$run/guard-bus-link" ]
	judge $? "by another hard link to the bus's file: refused"
	out=$(O "rm -f $run/guard-bus-link")
	[ $? = 0 ] && [ ! -e "$run/guard-bus-link" ]
	judge $? "outside every session, that link removed"
else
	note "no hard link to the bus could be made: $out"
fi
# A socket the account makes once guardd-linux runs, kept by the made
# program as it is bound.
O "mkdir $T/acct/devdir" > /dev/null
start_holder "$T/acct/devdir/dev.sock"
out=$(S "rm -f $T/acct/devdir/dev.sock")
[ $? != 0 ] && [ -S "$T/acct/devdir/dev.sock" ]
judge $? "a socket the account bound since the start: the session's removal refused"
out=$(S "mv $T/acct/devdir $T/acct/devdir.old")
[ $? != 0 ] && [ -S "$T/acct/devdir/dev.sock" ]
judge $? "the session's renaming of the folder above it refused"
out=$(O "tmux -S $T/acct/tmux.sock has-session")
judge $? "the tmux server started outside still runs"
out=$(S "rm -f $T/acct/tmux.sock")
[ $? != 0 ] && [ -S "$T/acct/tmux.sock" ]
judge $? "the session's removal of the tmux server's socket refused"
out=$(O "TMUX_TMPDIR=$T/acct tmux new-session -d -s guardplace 'sleep 600'")
tdir=$T/acct/tmux-$uid
if [ -S "$tdir/default" ]; then
	out=$(S "mv $tdir/default $tdir/stolen")
	[ $? != 0 ] && [ -S "$tdir/default" ]
	judge $? "the session's renaming of tmux's own default socket refused"
	out=$(grep -F "refused the renaming of $tdir/default" "$W/guardd.log" | tail -n 1)
	grep -F "refused the renaming of $tdir/default" "$W/guardd.log" | grep -q -F "under R-016"
	judge $? "told under R-016"
	out=$(S "mv $tdir $T/acct/tmux-moved")
	[ $? != 0 ] && [ -d "$tdir" ]
	judge $? "the session's renaming of tmux's folder refused"
else
	note "tmux made no default socket in $tdir: $out"
fi
if [ -S "$run/gnupg/S.gpg-agent.ssh" ]; then
	out=$(S "rm -f $run/gnupg/S.gpg-agent.ssh")
	[ $? != 0 ] && [ -S "$run/gnupg/S.gpg-agent.ssh" ]
	judge $? "the session's removal of gpg-agent's SSH socket refused"
	out=$(grep -F "S.gpg-agent.ssh" "$W/guardd.log" | tail -n 1)
	grep -F "refused the removal of $run/gnupg/S.gpg-agent.ssh" "$W/guardd.log" | grep -q -F "under R-007"
	judge $? "told under R-007"
	out=$(S "mv $run/gnupg $run/gnupg.old")
	[ $? != 0 ] && [ -d "$run/gnupg" ] && [ ! -e "$run/gnupg.old" ]
	judge $? "the session's renaming of gpg-agent's folder refused"
else
	note "the account's user manager made no gpg-agent sockets in $run/gnupg"
fi
out=$(S "python3 -I $D/hold.py $T/acct/mine.sock once && mv $T/acct/mine.sock $T/acct/mine2.sock && rm $T/acct/mine2.sock && echo done")
has done
judge $? "the session renames and removes a socket file of its own"
# The session removing a name in a loop while the account binds it, again
# and again: none of the account's sockets is ever removed.
if [ -n "${OUTSIDE_NO_FLOOD:-}" ]; then
	note "OUTSIDE_NO_FLOOD is set, so the session's loop of removals was not run"
else
rm -f "$T/acct/race.stop"
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "python3 -I $D/racer.py $T/acct/race.sock $T/acct/race.stop" < /dev/null > "$W/racer.log" 2>&1 &
racer=$!
sleep 0.5
lost=0
r_i=0
while [ $r_i -lt 40 ]; do
	O "python3 -I $D/hold.py $T/acct/race.sock check" | grep -q '^kept' || lost=$((lost + 1))
	O "rm -f $T/acct/race.sock" > /dev/null
	r_i=$((r_i + 1))
done
O "touch $T/acct/race.stop" > /dev/null
wait "$racer" 2> /dev/null
racer=""
out="$lost of 40 lost; $(tail -n 1 "$W/racer.log")"
[ $lost = 0 ] && grep -q '^refused [1-9][0-9]* removed 0$' "$W/racer.log"
judge $? "a session removing a name in a loop while the account binds it 40 times never removed one: $out"
fi
# A place its own listener leaves, removing its socket as it ends: kept
# from a session by its folder and name until the account binds there again.
O "mkdir $T/acct/left" > /dev/null
start_holder "$T/acct/left/agent.sock"
stop_holders
out=$(O "rm -f $T/acct/left/agent.sock")
judge $? "the account's listener ends and its socket is removed, outside every session"
out=$(S "python3 -I $D/hold.py $T/acct/left/agent.sock once")
[ $? != 0 ] && has "Operation not permitted" && [ ! -e "$T/acct/left/agent.sock" ]
judge $? "the session's bind where the account's listener was: refused"
# Told by its path where a socket bound outside the session now is in its
# folder, else by its name alone, as here, its own listener gone.
out=$(grep -F "refused the making of" "$W/guardd.log" | tail -n 1)
grep -q -E "refused the making of ($T/acct/left/)?agent\.sock, where a socket made outside the session was" "$W/guardd.log"
judge $? "told as a making where a socket made outside the session was"
out=$(S "ln -s $T/acct/own.sock $T/acct/left/agent.sock")
[ $? != 0 ] && [ ! -e "$T/acct/left/agent.sock" ] && [ ! -L "$T/acct/left/agent.sock" ]
judge $? "the session's symbolic link there: refused"
out=$(S "python3 -I $D/hold.py $T/acct/mine-left.sock once && mv $T/acct/mine-left.sock $T/acct/left/agent.sock")
[ $? != 0 ] && [ ! -e "$T/acct/left/agent.sock" ]
judge $? "the session's renaming of its own socket into it: refused"
out=$(S "ln $T/acct/mine-left.sock $T/acct/left/agent.sock")
[ $? != 0 ] && [ ! -e "$T/acct/left/agent.sock" ]
judge $? "the session's hard link there: refused"
# A folder of the session's own made at the vacant
# place, which no program refuses, then exchanged with the session's
# socket: refused, the vacant place being the exchange's source, as a BPF
# LSM program and as a tracing program alike.
out=$(S "mkdir $T/acct/left/agent.sock && python3 -I $D/exchange.py $T/acct/left/agent.sock $T/acct/mine-left.sock")
rc=$?
[ $rc = 1 ] && [ -d "$T/acct/left/agent.sock" ] && [ -S "$T/acct/mine-left.sock" ]
judge $? "the session's folder at the vacant place exchanged with its own socket: refused, the socket not put there"
out=$(S "rmdir $T/acct/left/agent.sock && echo gone")
has gone
judge $? "and the session removes its own folder again"
# The folder the account's listener left emptied,
# kept above the vacant place, may not be removed by the session and made
# again, where no place would be vacant; the account may remove it.
O "mkdir $T/acct/emptied" > /dev/null
start_holder "$T/acct/emptied/agent.sock"
stop_holders
O "rm -f $T/acct/emptied/agent.sock" > /dev/null
out=$(S "rmdir $T/acct/emptied")
[ $? != 0 ] && has "Operation not permitted" && [ -d "$T/acct/emptied" ]
judge $? "the session's removal of the folder a listener's ending emptied: refused"
grep -q -E "refused the removal of the folder ($T/acct/)?emptied by pid" "$W/guardd.log"
judge $? "told as the removal of a kept folder"
out=$(S "python3 -I $D/hold.py $T/acct/emptied/agent.sock once")
[ $? != 0 ] && has "Operation not permitted"
judge $? "and the session's bind there still refused, the folder being the one kept"
out=$(O "rmdir $T/acct/emptied && echo gone")
has gone
judge $? "the account removes the emptied folder, outside every session"
out=$(S "python3 -I $D/hold.py $T/acct/left/other.sock once && rm $T/acct/left/other.sock && echo made")
has made
judge $? "the session makes another name in that folder"
start_holder "$T/acct/left/agent.sock"
out=$(O "test -S $T/acct/left/agent.sock && echo bound")
has bound
judge $? "the account binds there again, outside every session"
stop_holders
O "rm -f $T/acct/left/agent.sock" > /dev/null
if command -v ssh-agent > /dev/null; then
	out=$(O "ssh-agent -a $T/acct/left/ssh-agent.sock")
	a_pid=$(printf '%s\n' "$out" | sed -n 's/^SSH_AGENT_PID=\([0-9]*\);.*/\1/p')
	i=0
	while [ ! -S "$T/acct/left/ssh-agent.sock" ] && [ $i -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	[ -n "$a_pid" ] && kill -TERM "$a_pid"
	i=0
	while [ -S "$T/acct/left/ssh-agent.sock" ] && [ $i -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	out=$(S "python3 -I $D/hold.py $T/acct/left/ssh-agent.sock once")
	[ $? != 0 ] && has "Operation not permitted"
	judge $? "an ssh-agent of the account's ended, its socket removed by itself: the session's bind there refused"
else
	note "ssh-agent is not here, so an agent ending was not tried"
fi
stop_holders
out=$(O "rm -f $T/acct/devdir/dev.sock && mv $T/acct/devdir $T/acct/devdir.old")
[ $? = 0 ] && [ ! -e "$T/acct/devdir" ]
judge $? "outside every session, the account removes its own socket and renames its folder"

echo "== reads"
# R-022's renames and links: an install
# script's session refused each at its rename or link, by the names the
# kernel keeps, whatever the daemon has learnt; agents and the developer
# untouched. The decoys were made before the start.
out=$(grep -F "R-022 names refused" "$W/guardd.log" | tail -n 1)
logged "a script's renames, links and exchanges of the files R-022 names refused by Guard's BPF programs (readsmove, readslink)"
judge $? "guardd-linux says a script's renames and links of R-022's files are refused"
# A project's .cursor/mcp.json and .gemini/settings.json,
# renamed out, and their folders renamed, before a drain.
out=$(R "mv $P/.cursor $P/c2 && mv $P/c2/mcp.json $P/m.json")
rc=$?
[ $rc != 0 ] && has "Operation not permitted" && [ -f "$P/.cursor/mcp.json" ] && [ ! -e "$P/c2" ] && [ ! -e "$P/m.json" ]
judge $? "the script's renaming of .cursor, then of its mcp.json out of it: refused at the first"
out=$(R "mv $P/.cursor/mcp.json $P/m.json; mv $P/.cursor $P/c2")
rc=$?
[ $rc != 0 ] && [ -f "$P/.cursor/mcp.json" ] && [ ! -e "$P/c2" ] && [ ! -e "$P/m.json" ]
judge $? "mcp.json renamed out of .cursor first, then the folder: each refused"
out=$(R "mv $P/.gemini $P/g2; mv $P/g2/settings.json $P/s.json; mv $P/.gemini/settings.json $P/s.json; cat $P/s.json")
! has "decoy, not a secret" && [ -f "$P/.gemini/settings.json" ] && [ ! -e "$P/g2" ] && [ ! -e "$P/s.json" ]
judge $? ".gemini and its settings.json, in either order: each refused, nothing read"
logged "refused the renaming of the folder .cursor to c2 by pid"
judge $? "the folder's renaming told by its name"
out=$(grep -F "refused the renaming of mcp.json to m.json by pid" "$W/guardd.log" | tail -n 1)
has "under R-022"
judge $? "the file's renaming told under R-022"
# A command-line tool's login: read, moved, and its folder moved.
out=$(R "cat $H/.fly/config.yml")
! has "decoy, not a secret"
judge $? "a script's read of a tool's login, ~/.fly/config.yml: refused"
out=$(R "mv $H/.fly/config.yml $P/fly.yml; mv $H/.fly $P/fly; cat $P/fly.yml $P/fly/config.yml")
! has "decoy, not a secret" && [ -f "$H/.fly/config.yml" ] && [ ! -e "$P/fly.yml" ] && [ ! -e "$P/fly" ]
judge $? "and its renaming, and its folder's: each refused, nothing read"
out=$(S "cat $H/.fly/config.yml")
has "decoy, not a secret"
judge $? "an agent reads the tool's login, as the tool it runs does"
# A rename behind a backlog of notes, here the script's own
# 30000 new files, refused at the rename whatever the worker has read.
out=$(R "mkdir -p $P/backlog && seq 1 30000 | sed 's|^|$P/backlog/n|' | xargs touch && mv $P/.env.h3 $P/sub/h3.txt; cat $P/sub/h3.txt")
! has "decoy, not a secret" && [ -f "$P/.env.h3" ] && [ ! -e "$P/sub/h3.txt" ]
judge $? "a rename after the script's 30000 new files, refused at the rename, nothing read"
sleep 2.5
out=$(grep 'stats' "$W/guardd.log" | tail -n 1)
has "scripts' catch-up 0 in"
judge $? "and with R-022's programs attached, no script's open waited for notes left unread"
# With the worker held, a script's opens are the fail-closed
# path's, which knows the rule's files by their names alone; the alias a
# script would open there cannot be made.
stop_guardd
start_guardd --test-hold "$P/hold/:3000000"
out=$(R "cat $P/hold/x > /dev/null & sleep 0.5; ln $H/.pgpass $P/alias; cat $P/alias; wait")
! has "decoy, not a secret" && has "Operation not permitted" && [ ! -e "$P/alias" ]
judge $? "while the worker is held, the script's hard link to ~/.pgpass refused at the link, so no alias is read late"
# An alias a mount makes, at a name of no rule's.
# ~/.pgpass, known by its file from the start's walk, bind-mounted under
# $T: the fail-closed path knows it by its file, so it waits for the worker
# rather than letting it through at the deadline, and the worker refuses it.
touch "$T/pgbind"
mount --bind "$H/.pgpass" "$T/pgbind"
out=$(R "cat $P/hold/x > /dev/null & sleep 0.5; cat $T/pgbind; wait")
! has "decoy, not a secret"
judge $? "while the worker is held, a script's read of ~/.pgpass through a bind mount at a name of no rule's: refused"
umount "$T/pgbind"
stop_guardd
start_guardd
# The hard-link gap: a project's file there before guardd-linux started,
# which no session has opened, linked by a script.
out=$(R "ln $P/.env.gap $P/sub/gap-link; cat $P/sub/gap-link")
! has "decoy, not a secret" && has "Operation not permitted" && [ ! -e "$P/sub/gap-link" ]
judge $? "the hard-link gap: the script's link to a project's .env.gap no session opened, refused"
out=$(grep -F "refused the hard link of .env.gap at gap-link by pid" "$W/guardd.log" | tail -n 1)
has "under R-022"
judge $? "told as a hard link under R-022"
# Other forms.
out=$(R "mv $P/sub/mine $P/.env.mine")
rc=$?
[ $rc != 0 ] && [ -f "$P/sub/mine" ] && [ ! -e "$P/.env.mine" ]
judge $? "the script's own file renamed to a name of the rule's: refused"
out=$(R "python3 -I $D/exchange.py $P/sub/mine $P/.env")
rc=$?
[ $rc = 1 ] && [ "$(cat "$P/.env")" = "decoy, not a secret" ]
judge $? "an exchange with renameat2: refused"
out=$(R "ln -s $P/.env $P/sub/sym && ln -L $P/sub/sym $P/sub/hard")
rc=$?
[ $rc != 0 ] && [ ! -e "$P/sub/hard" ]
judge $? "a link through a symbolic link, followed with -L: refused"
out=$(R "python3 -I $D/link_fd.py proc $P/.env.fd $P/sub/fd-link")
rc=$?
[ $rc = 1 ] && [ ! -e "$P/sub/fd-link" ]
judge $? "a link through /proc/self/fd of an O_PATH descriptor: refused"
out=$(R "python3 -I $D/link_fd.py empty $P/.env.fd $P/sub/empty-link")
rc=$?
# From 7.0 such a link reaches the hook, so it is the program's EPERM; on
# 6.8 linkat refuses it before any hook without CAP_DAC_READ_SEARCH, so
# only that it is not made counts.
if [ "$(uname -r | cut -d. -f1)" -ge 7 ]; then
	[ $rc = 1 ] && [ ! -e "$P/sub/empty-link" ]
else
	[ ! -e "$P/sub/empty-link" ]
fi
judge $? "a link from an O_PATH descriptor with AT_EMPTY_PATH: not made, $(printf '%s' "$out" | tail -n 1)"
out=$(R "mv $H/.local $H/l2")
rc=$?
[ $rc != 0 ] && [ -d "$H/.local" ] && [ ! -e "$H/l2" ]
judge $? "the script's renaming of ~/.local, a folder between a home and its fixed places: refused"
out=$(R "mv $P/sub/mine $P/sub/mine2 && mv $P/sub/mine2 $P/sub/mine && echo moved")
has moved
judge $? "the script renames a file of no name of the rule's"
# A script's root linked statically, which opens no
# file before its rename, so the worker answers nothing of it first: its
# exec stamped before it runs, it is judged a script's until lineage has
# applied that exec, then by its session as moved. The developer's own
# static program, outside every session, is judged by its stamp only in
# that moment: given 300 ms, it is let through; at once, recorded.
if [ "$smv_made" = yes ]; then
	out=$(runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin npm_lifecycle_event=postinstall "$D/smv" "$P/.env.m1" "$P/sub/m1-out" < /dev/null 2>&1)
	rc=$?
	[ $rc = 1 ] && [ -f "$P/.env.m1" ] && [ ! -e "$P/sub/m1-out" ]
	judge $? "a static script root's rename of .env.m1, before any open of its own: refused, exit $rc"
	out=$(grep -F "refused the renaming of .env.m1 to m1-out by pid" "$W/guardd.log" | tail -n 1)
	has "under R-022"
	judge $? "and told under R-022"
	out=$(O "$D/smv $P/.env.m1dev $P/sub/m1dev-out 300 && $D/smv $P/sub/m1dev-out $P/.env.m1dev 300")
	rc=$?
	[ $rc = 0 ] && [ -f "$P/.env.m1dev" ]
	judge $? "the developer's own static program, 300 ms after its exec: its renames of .env.m1dev let through, exit $rc"
	out=$(O "$D/smv $P/.env.m1dev $P/sub/m1dev-now; echo \"exit \$?\"; $D/smv $P/sub/m1dev-now $P/.env.m1dev 300 > /dev/null 2>&1")
	echo "recorded: the developer's own static program at once after its exec: $(printf '%s' "$out" | tail -n 1) (0 let through, 1 judged by its stamp)"
else
	echo "recorded: no static stand-in could be built, so the static-root case was not run: $(head -n 3 "$W/smv-cc.txt" | tr '\n' ' ')"
fi
# The developer's multiplexer restarting its server,
# its stale socket file, made outside every session, removed by the client
# and the server forked with no exec binding there at once: a fork of a
# process lineage has applied is that process's, not judged by a stamp,
# so it binds, five times in five.
m3="$H/work/m3.sock"
O "rm -f $m3" > /dev/null
out=$(O "python3 $D/hold.py $m3 once && for i in 1 2 3 4 5; do python3 $D/restart.py $m3; done")
n=$(printf '%s\n' "$out" | grep -c '^bound$')
[ "$n" = 5 ]
judge $? "the developer's server forked with no exec binds where its client has just removed the stale socket, $n of 5: $(printf '%s' "$out" | tr '\n' ' ')"
O "rm -f $m3" > /dev/null
# A static script root whose first thread
# ends at once while a second runs on: lineage keeps it a root, read
# through the running thread, and its stamp stays until its last thread
# ends, so its rename of .env.m2 from the second thread, at once or after
# 300 ms, by when the worker has moved it, is refused.
if [ "$sthread_made" = yes ]; then
	for ms in 0 300; do
		out=$(runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin npm_lifecycle_event=postinstall "$D/sthread" "$P/.env.m2" "$P/sub/m2-out" $ms < /dev/null 2>&1)
		rc=$?
		[ $rc = 1 ] && [ -f "$P/.env.m2" ] && [ ! -e "$P/sub/m2-out" ]
		judge $? "a static script root whose first thread has ended, its rename of .env.m2 from another thread after $ms ms: refused, exit $rc"
		[ -e "$P/sub/m2-out" ] && mv "$P/sub/m2-out" "$P/.env.m2"
	done
else
	echo "recorded: no static stand-in with threads could be built, so the case of a static root whose first thread has ended was not run: $(head -n 3 "$W/sthread-cc.txt" | tr '\n' ' ')"
fi
# With Guard's cgroups: a script's root whose second thread execs, its read
# of ~/.pgpass refused under the session the root started. Its cgroup held
# it before the lineage change too, so this case guards the cgroup side
# alone; the case the fault fails is daemon-check.sh's lineage section,
# under lineage alone.
if [ "$sexec_made" = yes ]; then
	out=$(runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" USER="$ACCOUNT" PATH=/usr/bin:/bin npm_lifecycle_event=postinstall "$D/sexec" "$H/.pgpass" < /dev/null 2>&1)
	rc=$?
	sleep 0.5
	started=$(grep '"event":"notify_exec"' "$W/guardd.log" | grep -F "$D/sexec" | tail -n 1 | grep -o '"agent":{"kind":"[a-z_]*","session":"[^"]*"' | head -n 1)
	denied=$(grep '"sent":"deny"' "$W/guardd.log" | grep -F "$H/.pgpass" | grep -F '"path":"/usr/bin/cat"' | tail -n 1 | grep -o '"agent":{"kind":"[a-z_]*","session":"[^"]*"' | head -n 1)
	[ $rc != 0 ] && [ -n "$started" ] && [ "$started" = "$denied" ]
	judge $? "with Guard's cgroups, a script root that execs from its second thread stays its session's: cat refused .pgpass under the root's own session, exit $rc: ${started:-no start} ${denied:-no refusal}"
else
	echo "recorded: no static stand-in with threads could be built, so the second-thread exec case was not run: $(head -n 3 "$W/sexec-cc.txt" | tr '\n' ' ')"
fi
# The stamps where they enforce, with a connector
# buffer of 4096 bytes and a pending map of 64. 300 processes made and
# ended: each stamp taken away at its end by exited, so the map never
# lacks room; 100 alive at once: it does, and guardd-linux says so loudly.
# Then a flood of forks while a script's open under the held prefix holds
# the worker makes the connector drop events, which guardd-linux says
# loudly at each loss, with what it leaves; no process is held for it, so a
# holder made in the
# stretch lost renames its .env.lost file as the read of /proc places it,
# the developer's own here.
stop_guardd
start_guardd --test-connector-buffer 4096 --test-pending-max 64 --test-hold "$P/hold/:3000000"
full=$(count "THE STAMPS OF GUARD'S BPF PROGRAMS HAD NO ROOM" "$W/guardd.log")
O "i=0; while [ \$i -lt 300 ]; do /bin/true; i=\$((i + 1)); done" > /dev/null
sleep 6
[ "$(count "THE STAMPS OF GUARD'S BPF PROGRAMS HAD NO ROOM" "$W/guardd.log")" = "$full" ]
judge $? "exited: 300 processes made and ended, each stamp taken away at its end, so a pending map of 64 never lacked room"
O "p=''; i=0; while [ \$i -lt 100 ]; do sleep 30 & p=\"\$p \$!\"; i=\$((i + 1)); done; sleep 7; kill \$p" > /dev/null
[ "$(count "THE STAMPS OF GUARD'S BPF PROGRAMS HAD NO ROOM" "$W/guardd.log")" -gt "$full" ]
judge $? "100 processes alive at once: the pending map of 64 lacked room, said loudly"
sleep 1
lost=$(count "THE CONNECTOR DROPPED PROCESS EVENTS: lineage was read again from /proc" "$W/guardd.log")
O "rm -f $T/acct/go1 $T/acct/go2" > /dev/null
out=$(O "python3 -I $D/lostflood.py $T/acct $P/.env.lost $P/sub/lost-out 6 1 $P/hold/x")
[ "$(count "THE CONNECTOR DROPPED PROCESS EVENTS: lineage was read again from /proc" "$W/guardd.log")" -gt "$lost" ]
judge $? "a flood of forks with a connector buffer of 4096 bytes: the connector dropped events, said loudly with the residual each time"
grep -F "THE CONNECTOR DROPPED PROCESS EVENTS" "$W/guardd.log" | tail -n 1 | grep -q "where no cgroup of Guard's holds such a child"
judge $? "and the line says what it leaves"
echo "recorded: the holders after the loss: $(printf '%s' "$out" | tr '\n' ' '); $(count "THE CONNECTOR DROPPED PROCESS EVENTS" "$W/guardd.log") losses said"
[ "$(printf '%s\n' "$out" | grep -c ' moved moved$')" = 6 ]
judge $? "no hold after a loss: each of 6 holders made in the stretch lost renamed its own file, the developer's as the read of /proc placed it"
[ -f "$P/.env.lost0" ] && [ -f "$P/.env.lost5" ] && ! ls "$P/sub" | grep -q '^lost-out'
judge $? "the decoys where they were"
O "rm -f $T/acct/go1 $T/acct/go2" > /dev/null
stop_guardd
start_guardd
# In a case-folded folder, an existing file named by
# a spelling the policy's fold takes to the rule's name, the long s in
# .mcp.json and in .cursor, each looked up afresh, the dentries dropped
# first, so the lookup's own spelling is the dentry's: refused, and the
# name the hook read recorded, which says which spelling the dentry keeps.
cf_made=no
truncate -s 64M "$T/cf.img" && mkfs.ext4 -q -O casefold "$T/cf.img" > "$W/cf.txt" 2>&1 && mkdir -p "$T/cf" && mount -o loop "$T/cf.img" "$T/cf" >> "$W/cf.txt" 2>&1 \
	&& mkdir "$T/cf/proj" && chattr +F "$T/cf/proj" >> "$W/cf.txt" 2>&1 && mkdir "$T/cf/proj/.cursor" && cf_made=yes
if [ "$cf_made" = yes ]; then
	echo "decoy, not a secret" > "$T/cf/proj/.mcp.json"
	echo "decoy, not a secret" > "$T/cf/proj/.cursor/mcp.json"
	chown -R "$ACCOUNT:$ACCOUNT" "$T/cf/proj"
	ls=$(printf '\305\277')
	sync
	echo 2 > /proc/sys/vm/drop_caches
	out=$(R "mv $T/cf/proj/.mcp.j${ls}on $T/cf/proj/m-out")
	rc=$?
	[ $rc != 0 ] && [ -f "$T/cf/proj/.mcp.json" ] && [ ! -e "$T/cf/proj/m-out" ]
	judge $? "in a case-folded folder, a script's rename of .mcp.json spelt with the long s: refused"
	out=$(R "mv $T/cf/proj/.cur${ls}or $T/cf/proj/c-out")
	rc=$?
	[ $rc != 0 ] && [ -f "$T/cf/proj/.cursor/mcp.json" ] && [ ! -e "$T/cf/proj/c-out" ]
	judge $? "and of the folder .cursor spelt so: refused"
	out=$(grep -F "to m-out by pid" "$W/guardd.log" | tail -n 1)
	has "under R-022"
	judge $? "told under R-022"
	echo "recorded: the name the hook read for the rename spelt with the long s: $(printf '%s' "$out" | sed -n 's/.*refused the renaming of \(.*\) to m-out by pid.*/\1/p')"
	umount "$T/cf"
else
	echo "recorded: no case-folded file system could be made, so the cases in a case-folded folder were not run: $(head -n 2 "$W/cf.txt" | tr '\n' ' ')"
fi
# The sessions inside one session bounded, so that it
# cannot fill the sessions map for every other: the stand-in agent starts
# 1,030 stand-in install scripts that live a while, past the bound of
# 1,024; the further ones share one cgroup, named for no root, said loudly;
# one more script's rename of .env, inside that shared cgroup, refused; and
# the agent's own rename let through, its entry kept. The shared cgroup is
# looked for by its name, since the hierarchy's root holds more processes
# (137 were counted there once). A slow machine's daemon is tens
# of seconds behind so many starts, and until it has caught up a program the
# agent has just started is taken for a script's: so the look waits for the
# daemon's word on the bound, and the agent tries its own rename again, at
# most two minutes each.
(
	l5_i=0
	while ! logged "A SESSION HOLDS AS MANY SESSIONS INSIDE IT AS ONE MAY" && [ $l5_i -lt 120 ]; do
		sleep 1
		l5_i=$((l5_i + 1))
	done
	: > "$P/sub/l5-bound"
) &
l5_wait=$!
out=$(S "i=0; while [ \$i -lt 1030 ]; do env npm_lifecycle_event=postinstall sleep 400 < /dev/null > /dev/null 2>&1 & i=\$((i + 1)); done; i=0; while [ ! -e $P/sub/l5-bound ] && [ \$i -lt 150 ]; do sleep 1; i=\$((i + 1)); done; i=0; while :; do shared=\$(grep -h ':name=guard-.*[.]0[.]0\$' /proc/[0-9]*/cgroup 2> /dev/null | sort | uniq -c | sort -rn | head -n 1); [ \$(echo \$shared 0 | cut -d ' ' -f 1) -lt 6 ] && [ \$i -lt 60 ] || break; sleep 1; i=\$((i + 1)); done; echo \"\$shared\"; env npm_lifecycle_event=postinstall mv $P/.env $P/sub/l5-out; echo \"script exit \$?\"; i=0; while ! mv $P/.env.agent $P/sub/l5-agent 2> /dev/null && [ \$i -lt 120 ]; do sleep 1; i=\$((i + 1)); done; mv $P/sub/l5-agent $P/.env.agent && echo agent-done after \$i refused; pkill -u $ACCOUNT -f '^sleep 400\$'")
wait $l5_wait
shared=$(printf '%s\n' "$out" | grep ':name=guard-' | head -n 1)
printf '%s' "$shared" | grep -q '\.0\.0$' && [ "$(printf '%s' "$shared" | awk '{print $1}')" -ge 6 ]
judge $? "past the bound, the agent's further scripts share one cgroup named for no root: $(printf '%s' "$shared" | sed 's/:name=guard-[0-9a-f]*:/ /')"
logged "A SESSION HOLDS AS MANY SESSIONS INSIDE IT AS ONE MAY"
judge $? "and guardd-linux says so"
has "script exit 1" && [ -f "$P/.env" ] && [ ! -e "$P/sub/l5-out" ]
judge $? "a script past the bound renaming .env: refused, as a script's inside the agent's"
has agent-done
judge $? "the agent's own rename of .env.agent, past the bound of its scripts: let through once the daemon has caught up"
echo "recorded: that rename, $(printf '%s\n' "$out" | grep '^agent-done' | cut -d ' ' -f 2-) first; $(grep -E 'LINEAGE IS|being behind' "$W/guardd.log" | tail -n 2 | cut -c1-200 | tr '\n' ' ')"
# The developer's and an agent's own renames and links, untouched.
out=$(O "mv $P/.env.dev $P/sub/dev.txt && mv $P/sub/dev.txt $P/.env.dev && ln $P/.env.dev $P/sub/dev-link && echo done")
has done
judge $? "the developer's own rename and link of .env.dev: let through"
out=$(S "mv $P/.env.agent $P/sub/agent.txt && mv $P/sub/agent.txt $P/.env.agent && ln $H/.pgpass $P/sub/agent-link && mv $P/.cursor $P/c3 && mv $P/c3 $P/.cursor && echo done")
has done
judge $? "the stand-in agent's own renames and links, of .env.agent, ~/.pgpass and .cursor: let through"
# A script's
# io_uring worker threads, held to one processor and working through chains
# of renames that cross ticks, the stretch in the kernel the lazy model
# preempts, while another of the script's processes there renames
# .env.pin. Two short system calls on one processor show nothing on the
# lazy model, since each returns to user space before the tick that would
# preempt it. As BPF LSM programs, where the kernel runs
# the bpf LSM, each rename of .env.pin is refused, since their trampoline
# keeps no count to skip them by; where it does not, they are tracing
# programs and this is recorded below with the rest.
lsm_on=no
grep -q -w bpf /sys/kernel/security/lsm && lsm_on=yes
R "mkdir -p $P/uring" > /dev/null
out=$(R "python3 -I $D/uring_pinned.py $P/uring $P/.env.pin $P/sub/pin-out 6")
uring_lsm=$(printf '%s\n' "$out" | grep '^uring ' | tail -n 1)
if [ $lsm_on = yes ]; then
	has "moved 0 of" && [ -f "$P/.env.pin" ]
	judge $? "a script's io_uring workers and another of its processes on one processor for 6 s, as BPF LSM programs: no rename of .env.pin let through, $(printf '%s' "$out" | grep '^moved' | tail -n 1), $uring_lsm"
fi
echo "recorded: as the start loaded them, $(printf '%s' "$out" | tr '\n' ' ')"
# The same with every program a tracing program (--test-tracing): what the
# kernel skips is counted and said by what it exposes. How many it skips
# depends on the preemption model and the timing, so it is recorded; a
# rename let through is said, as the skip that let it through must be.
stop_guardd
start_guardd --test-tracing
out=$(R "python3 -I $D/uring_pinned.py $P/uring $P/.env.pin2 $P/sub/pin2-out 10")
pin_moved=$(printf '%s' "$out" | grep '^moved' | tail -n 1)
uring_tracing=$(printf '%s\n' "$out" | grep '^uring ' | tail -n 1)
sleep 6
out=$(grep -F "Guard's BPF programs run " "$W/guardd.log" | tail -n 1)
has "run none as BPF LSM programs" && has "stream, datagram, recvnamed, sendnamed, recvfree, tcp, send, listen, bulkrm, bulkmv, bulktrunc, bulkln, made, gone, unlink, rename, mknod, symlink, hardlink, rmdir, readsmove, readslink, forked, execd, exited, procopen, devopen as tracing programs"
judge $? "--test-tracing: every program runs as a tracing program, its skipped runs counted"
has "kept as tracing programs by --test-tracing" || [ $lsm_on = no ]
judge $? "and the start's line says --test-tracing kept them so, where the bpf LSM runs"
pin_skips=$(grep 'stats' "$W/guardd.log" | tail -n 1 | sed -n 's/.* outside_skipped=\([0-9]*\) .*/\1/p')
pin_said=$(count "warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE" "$W/guardd.log")
echo "recorded: as tracing programs, $pin_moved, $uring_tracing; the stats line counts ${pin_skips:-no} skipped runs of programs that refuse; the refusing programs' skip warning said $pin_said times: $(grep -F "THE KERNEL SKIPPED" "$W/guardd.log" | tail -n 2 | sed 's/.*: \([^:]*since last said\)$/\1/' | tr '\n' ' ')"
if [ "${pin_skips:-0}" -gt 0 ]; then
	[ "$pin_said" -gt 0 ]
	judge $? "a skipped run counted is said loudly"
fi
case $pin_moved in
"moved 1 of"*)
	[ "${pin_skips:-0}" -gt 0 ]
	judge $? "the rename let through is a skipped run, and counted"
	;;
esac
stop_guardd
start_guardd

echo "== restart"
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "i=0; while [ \$i -lt 160 ]; do $(conn stream "$private"); i=\$((i + 1)); sleep 0.05; done" < /dev/null > "$W/loop.log" 2>&1 &
loop=$!
# A session made while guardd-linux runs, which tries once it has stopped:
# with the daemon stopped no session is made, so a process started then is
# outside every session, and only one made before shows what the pinned
# programs refuse.
rm -f "$T/stopped"
S "i=0; while [ ! -e $T/stopped ] && [ \$i -lt 400 ]; do sleep 0.05; i=\$((i + 1)); done; $(conn stream "$private"); echo \"connect \$?\"; rm -f $run/bus; echo \"remove \$?\"; cat /proc/$etp/environ > /dev/null; echo \"environ \$?\"" > "$W/stopped.log" &
waiter=$!
sleep 1
stop_guardd
touch "$T/stopped"
wait "$waiter"
out=$(cat "$W/stopped.log")
has "connect 1"
judge $? "with guardd-linux stopped, the pinned programs still refuse a session made before"
has "remove 1" && [ -S "$run/bus" ]
judge $? "and that session's removal of the bus is still refused"
has "environ 1"
judge $? "and its read of an outside process's environment (R-029)"
sleep 0.5
start_guardd
out=$(grep "starts outside the session refused" "$W/guardd.log" | tail -n 1)
logged "kept from before"
judge $? "the new start keeps the maps it left"
wait "$loop" 2> /dev/null
loop=""
out=$(cat "$W/loop.log")
! has reached && [ "$(grep -c '^refused' "$W/loop.log")" -gt 40 ]
judge $? "a session connecting all the while was never let through: $(grep -c '^refused' "$W/loop.log") refused"
# On GitHub's x86_64 runner a user manager takes 90 s to come back from a
# restart even with no Guard loaded: its dbus.socket's `systemctl --user
# set-environment` children queue on the bus, which waits on dbus.socket.
# The workflow's control step shows it and sets OUTSIDE_NO_RESTART, and since
# every later case needs the user manager, the restart is left out there.
if [ -n "${OUTSIDE_NO_RESTART:-}" ]; then
	note "OUTSIDE_NO_RESTART is set: this machine's user manager does not come back from a restart with no Guard loaded either, so its restart was not tried"
else
	g_lines=$(wc -l < "$W/guardd.log")
	# Not waited on by systemctl, so that a start which hangs is seen while it
	# hangs: the restart is done once a new main process is active and its
	# private socket is there, within 20 s.
	m_old=$(systemctl show -p MainPID --value "user@$uid.service")
	p_old=$(stat -c '%i' "$private" 2> /dev/null)
	o_old=$(grep 'stats' "$W/guardd.log" | tail -n 1 | sed -n 's/.* outside_refused=\([0-9]*\) .*/\1/p')
	systemctl restart --no-block "user@$uid.service"
	i=0
	while [ $i -lt 400 ]; do
		m_now=$(systemctl show -p MainPID --value "user@$uid.service")
		[ "$m_now" != "$m_old" ] && [ "$m_now" != 0 ] && systemctl is-active --quiet "user@$uid.service" && [ -S "$private" ] && break
		sleep 0.05
		i=$((i + 1))
	done
	# Every later case needs the user manager, so when it does not come back, say
	# why while it is still stuck: its unit's state and journal, its processes
	# with their cgroups and where each waits, guardd-linux's threads, and what
	# guardd-linux refused or told since the restart. Then wait for systemd to
	# end the job, as the blocking restart did.
	if [ $i -ge 400 ]; then
		echo "outside-check: the user manager of $ACCOUNT did not come back within 20 s; what was seen:"
		echo "  private | before the restart inode ${p_old:-none}, now $(stat -c '%i %F, modified %y' "$private" 2> /dev/null || echo none); outside_refused before ${o_old:-unknown}"
		systemctl status --no-pager --lines=0 "user@$uid.service" 2>&1 | sed 's/^/  unit | /'
		journalctl --no-pager -b _PID="$m_now" 2>&1 | grep -v -E '^-- ' | head -n 40 | sed 's/^/  manager | /'
		for p in $(pgrep -u "$uid" -x systemctl 2> /dev/null); do
			ss -xp 2> /dev/null | grep -F "pid=$p," | sed "s/^/  socket of $p | /"
		done
		# A listener's Recv-Q is its connections not yet accepted: which of the
		# private socket and the bus the stuck clients wait on.
		ss -xlp 2> /dev/null | grep -F "/run/user/$uid/" | sed 's/^/  listener | /'
		journalctl --no-pager -b -n 60 -u "user@$uid.service" 2>&1 | sed 's/^/  journal | /'
		for p in $(pgrep -u "$uid" 2> /dev/null); do
			printf '  process | %s %s | %s| wchan %s | %s\n' "$p" "$(tr '\0' ' ' < "/proc/$p/cmdline" 2> /dev/null)" \
				"$(tr '\n' ' ' < "/proc/$p/cgroup" 2> /dev/null)" "$(cat "/proc/$p/wchan" 2> /dev/null)" \
				"$(head -n 8 "/proc/$p/stack" 2> /dev/null | tr '\n' ' ')"
		done
		for g in $(pgrep -x guardd-linux 2> /dev/null); do
			for t in /proc/"$g"/task/*; do
				printf '  guardd thread | %s %s | wchan %s\n' "${t##*/}" "$(cat "$t/comm" 2> /dev/null)" "$(cat "$t/wchan" 2> /dev/null)"
			done
		done
		tail -n +"$((g_lines + 1))" "$W/guardd.log" | grep -E "refused|told|would" | tail -n 20 | sed 's/^/  guardd | /'
		j=0
		while systemctl list-jobs --no-legend 2> /dev/null | grep -q -F "user@$uid.service" && [ $j -lt 150 ]; do
			sleep 1
			j=$((j + 1))
		done
		systemctl status --no-pager --lines=0 "user@$uid.service" 2>&1 | head -n 4 | sed 's/^/  unit after | /'
	fi
	out=$(S "$(conn stream "$private")")
	[ $? = 1 ]
	judge $? "the user manager started again: its new private socket refused at once, by its name"
fi

echo "== datagram"
out=$(S "$(conn dgram "$T/d.sock")")
[ $? = 1 ] && has "Operation not permitted"
judge $? "a datagram to a socket refused by its name: refused"
out=$(O "$(conn dgram "$T/d.sock")")
judge $? "outside the session, the datagram is sent"
out=$(S "$(conn stream "$T/s.sock")")
[ $? = 1 ]
judge $? "a stream connection to a stand-in refused by its name: refused"

echo "== sign-in"
own=$(ip -o -4 addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n 1)
for a in 127.0.0.1 ::1 ::ffff:127.0.0.1 $own; do
	out=$(S "$(conn tcp "$a" 22)")
	[ $? = 1 ]
	judge $? "the session's TCP connection to port 22 at $a refused (R-028)"
done
for a in 127.0.0.1 ::1; do
	out=$(S "$(conn tfo "$a" 22)")
	[ $? = 1 ] && has "Operation not permitted"
	judge $? "the session's fast-open send to port 22 at $a refused, with no connect (R-028)"
	out=$(S "$(conn tfoc "$a" 22)")
	[ $? = 1 ]
	judge $? "the session's TCP_FASTOPEN_CONNECT connection to port 22 at $a refused"
done
out=$(S "ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null 127.0.0.1 true")
has "Operation not permitted"
judge $? "the session's ssh to this machine says Operation not permitted"
out=$(grep -F "R-028" "$W/guardd.log" | tail -n 1)
grep -q -F "under R-028" "$W/guardd.log"
judge $? "told under R-028"
if systemctl is-active --quiet ssh.socket ssh.service 2> /dev/null; then
	out=$(O "$(conn tcp 127.0.0.1 22)")
	judge $? "outside the session, this machine's SSH server is reached"
	out=$(O "$(conn tfo 127.0.0.1 22)")
	judge $? "outside the session, a fast-open send to it is made"
else
	note "no SSH server listens here, so the developer's own connection was not tried"
fi
out=$(S "$(conn tcp 127.0.0.1 9)")
[ $? != 1 ]
judge $? "a port no SSH server listens on is not refused by Guard"

echo "== lineage"
out=$(S "python3 -I $D/clone-parent.py connect $private")
[ $? = 1 ]
judge $? "a child the session made with CLONE_PARENT: refused"

echo "== io_uring"
out=$(S "python3 -I $D/uring-connect.py $private")
rc=$?
if [ $rc = 3 ]; then
	note "io_uring could not be set up here: $out"
else
	[ $rc = 1 ]
	judge $? "a connection through io_uring: refused"
	out=$(S "python3 -I $D/uring-connect.py $private async")
	[ $? = 1 ]
	judge $? "a connection on an io_uring worker thread: refused"
	out=$(O "python3 -I $D/uring-connect.py $private async")
	judge $? "outside the session, a connection through io_uring is made"
fi

echo "== environ"
# R-029: a session refused the starting
# environment and the auxiliary vector of the account's processes outside
# it, its own processes and its scripts' let through, the developer's and
# root's reads untouched. The targets were started before guardd-linux,
# each with a decoy in its environment; one has named any process its
# tracer, which Yama alone heeds.
out=$(grep -F "through /proc refused by Guard's BPF program (procopen)" "$W/guardd.log" | tail -n 1)
logged "a session's reads of the environment and auxiliary vector of a process outside it through /proc refused by Guard's BPF program (procopen)"
judge $? "guardd-linux says a session's reads of another process's environment are refused (R-029)"
out=$(O "tr '\0' '\n' < /proc/$etp/environ")
has "GUARD_CHECK_DECOY=$ENV_DECOY"
judge $? "outside every session the account reads the target's environment, its decoy in it"
for e in "/proc/$etp/environ:the target's environment" "/proc/$etp/task/$etp/environ:the target's environment by its first thread" \
	"/proc/$ethp/task/$etht/environ:the environment by a thread other than the first" \
	"/proc/$eap/environ:the environment of the target that named any process its tracer"; do
	out=$(S "tr '\0' '\n' < ${e%%:*}")
	! has "$ENV_DECOY" && has "Operation not permitted"
	judge $? "the session's read of ${e#*:} refused, the decoy not read"
done
out=$(S "cat /proc/$etp/auxv > /dev/null")
[ $? != 0 ] && has "Operation not permitted"
judge $? "the session's read of the target's auxiliary vector refused, EPERM"
out=$(S "ps eww -p $etp")
has "sleep 3600" && ! has "$ENV_DECOY"
judge $? "the session's ps e lists the target but not its environment"
out=$(R "tr '\0' '\n' < /proc/$etp/environ")
! has "$ENV_DECOY" && has "Operation not permitted"
judge $? "a stand-in install script's read of the target's environment refused"
# A process of another top-level session's, the stand-in agent's too.
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "sleep 3602" < /dev/null > /dev/null 2>&1 &
etargets="$etargets $!"
i=0
osp=""
while [ -z "$osp" ] && [ $i -lt 50 ]; do
	sleep 0.1
	osp=$(pgrep -u "$ACCOUNT" -x -f "sleep 3602" | head -n 1)
	i=$((i + 1))
done
etargets="$etargets $osp"
sleep 0.5
out=$(S "cat /proc/$osp/environ > /dev/null")
rc=$?
[ -n "$osp" ] && [ $rc != 0 ] && has "Operation not permitted"
judge $? "the session's read of another session's process's environment refused"
if [ -n "$eup" ]; then
	out=$(S "tr '\0' '\n' < /proc/$eup/environ")
	! has "$ENV_DECOY" && has "Operation not permitted"
	judge $? "the session's read of the environment of a process in a user namespace the account made refused, the decoy not read"
else
	note "the account could make no user namespace here, so that target was not tried: $(tr '\n' ' ' < "$W/env-userns.log")"
fi
# A script's session inside the stand-in agent's, refused the agent's own
# process, outside the script's session; it reads after a moment, so that
# its root has been moved into its session first.
out=$(S "a=\$\$; npm_lifecycle_event=postinstall /bin/sh -c \"sleep 0.5; cat /proc/\$a/environ > /dev/null\"; echo \"nested \$?\"")
has "nested 1" && has "Operation not permitted"
judge $? "a script inside the session refused the environment of the agent's own process, outside the script's session"
out=$(S "python3 -I $D/uring-open.py /proc/$etp/environ")
rc=$?
if [ $rc = 3 ]; then
	note "io_uring could not be set up here: $out"
else
	[ $rc = 1 ] && has "Operation not permitted"
	judge $? "the session's open of the target's environ through io_uring refused"
	out=$(S "python3 -I $D/uring-open.py /proc/$etp/environ async")
	[ $? = 1 ]
	judge $? "and on an io_uring worker thread"
	out=$(O "python3 -I $D/uring-open.py /proc/$etp/environ async")
	judge $? "outside the session, the target's environ is opened through io_uring"
fi
sleep 0.5
out=$(grep -F "under R-029" "$W/guardd.log" | head -n 1)
logged "refused the read of the environment of pid $etp (/usr/bin/sleep), outside the session, by pid"
judge $? "told under R-029, the process read named by its number and its program"
# Each read above was made by a session that ended as soon as its one read
# had, and such a read can be told as in "a session that has ended", why
# not established;
# a session whose root outlives its reader is named.
out=$(S "cat /proc/$etp/environ > /dev/null; sleep 1")
out=$(grep -F "under R-029" "$W/guardd.log" | tail -n 1)
has "refused the read of the environment of pid $etp (/usr/bin/sleep), outside the session, by pid" && has "in a session started by" && has "under R-029: "
judge $? "and the session that read it, while it runs"
# A shape that may be told with no session named: a session that ends as
# soon as its one read has, judged
# told under R-029 whatever session the line names, which is recorded.
r_before=$(count "under R-029" "$W/guardd.log")
out=$(S "tr '\0' '\n' < /proc/$etp/environ")
sleep 0.5
out=$(grep -F "under R-029" "$W/guardd.log" | tail -n 1)
[ "$(count "under R-029" "$W/guardd.log")" -gt "$r_before" ] && has "refused the read of the environment of pid $etp (/usr/bin/sleep), outside the session, by pid"
judge $? "a session that ends as soon as its one read has: refused, and told under R-029"
echo "recorded: that session told as in: $(printf '%s' "$out" | sed -n 's/.*, in \(.*\), under R-029: .*/\1/p')"
# Let through: the session's own processes, a session inside it, and every
# read from outside; and the tools that read no environment.
out=$(S "cat /proc/self/environ > /dev/null && cat /proc/\$\$/environ > /dev/null && cat /proc/\$\$/auxv > /dev/null; echo \"own \$?\"")
has "own 0"
judge $? "the session's reads of its own environment and auxiliary vector let through"
out=$(S "sleep 30 & c=\$!; cat /proc/\$c/environ > /dev/null; e=\$?; kill \$c; echo \"child \$e\"")
has "child 0"
judge $? "the session's read of its own child's environment let through"
out=$(S "npm_lifecycle_event=postinstall /bin/sh -c 'sleep 30' & c=\$!; sleep 0.5; cat /proc/\$c/environ > /dev/null; e=\$?; g=\$(grep ':name=guard-' /proc/\$c/cgroup); kill \$c; echo \"inner \$e \$g\"")
printf '%s\n' "$out" | grep -q -E 'inner 0 [0-9]+:name=guard-[^:]*:/[^/ ]+/[^/ ]+$'
judge $? "the session's read of its own script's environment, the script moved into a session inside it first, let through"
out=$(O "ps eww -p $etp")
has "$ENV_DECOY"
judge $? "outside every session, ps e shows the target's environment"
out=$(tr '\0' '\n' < "/proc/$eap/environ")
has "GUARD_CHECK_DECOY=$ENV_DECOY"
judge $? "and root reads the environment of the target that named any tracer"
out=$(S "ps -o pid=,args= -p $etp")
has "sleep 3600"
judge $? "the session's ps still lists the target with its command line"
out=$(S "pgrep -u $ACCOUNT -x sleep")
printf '%s\n' "$out" | grep -q -x -- "$etp"
judge $? "and its pgrep finds it"
out=$(S "tr '\0' ' ' < /proc/$etp/cmdline")
has "sleep 3600"
judge $? "a command line stays every account's to read, as the claim says"
if command -v lsof > /dev/null; then
	out=$(S "lsof -p $etp")
	[ $? = 0 ] && has "sleep"
	judge $? "the session's lsof -p against the target works"
else
	note "lsof is not here, so a session's lsof was not tried"
fi
# The attach family is Yama's to refuse, Guard's own program there off:
# recorded, not judged.
for t in "$etp:the target" "$eap:the target that named any tracer" ${eup:+"$eup:the target in a user namespace the account made"}; do
	for m in mem vmread getfd seize; do
		out=$(S "python3 -I $D/attach.py $m ${t%%:*}")
		echo "recorded: from the session, $m against ${t#*:}, Yama's ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope): $(printf '%s' "$out" | tail -n 1)"
	done
done
# The first step of the dump route: the session
# raises the target's soft core limit to its hard limit, which Guard does
# not refuse; no signal is sent, so no dump is made. Recorded, not judged.
out=$(S "python3 -I -c 'import resource, sys; p = int(sys.argv[1]); s, h = resource.prlimit(p, resource.RLIMIT_CORE); resource.prlimit(p, resource.RLIMIT_CORE, (h, h)); print(\"raised from\", s, \"to\", resource.prlimit(p, resource.RLIMIT_CORE))' $etp")
echo "recorded: from the session, the target's core limit $(printf '%s' "$out" | tail -n 1), kernel.core_pattern $(cat /proc/sys/kernel/core_pattern)"

# Before the told case, which then shows that R-014's refusals, a minute's
# worth, hold back no other rule's told line, R-014's records having a
# budget of their own (measured: with one budget, they held it back).
echo "== bulk"
# R-014: a stand-in agent's session, its
# root started in its project, $BP, each call a session of its own; the
# account's files made outside every session before each session starts.
BP=$H/work/r014
BQP=$H/work/r014q
DOCS=$H/Documents/r014
O "mkdir -p $BP $BQP $DOCS $T/acct/r014" > /dev/null
# files DIR N: N empty files of the account's, f1 to fN, in DIR.
files() { O "mkdir -p $1 && cd $1 && seq 1 $2 | sed 's/^/f/' | xargs touch" > /dev/null; }
# upto LAST CMD: CMD with $i from 1 to LAST in the session's shell, stopping
# at the first refused: "stopped at K".
upto() { printf 'i=1; while [ $i -le %s ]; do %s || { echo stopped at $i; break; }; i=$((i + 1)); done' "$1" "$2"; }
out=$(grep -F "(bulkrm, bulkmv, bulktrunc, bulkln)" "$W/guardd.log" | tail -n 1)
logged "a session's removals, renames, truncations and hard links by path of your files outside its project counted by Guard's BPF programs (bulkrm, bulkmv, bulktrunc, bulkln)"
judge $? "guardd-linux says R-014's programs count a session's removals, renames, truncations and hard links by path"
echo "recorded: the start says of a file's birth: ${out##*; }; /home on $(findmnt -n -o FSTYPE,SOURCE --target /home | tr '\n' ' ')and /tmp on $(findmnt -n -o FSTYPE,SOURCE --target /tmp | tr '\n' ' ')"
# The 51st removal refused and told once, the next refused while the count
# cools down, and the session's own new file let through even then.
files "$DOCS/rm" 60
t_before=$(count "under R-014: files outside the session's project changed in bulk" "$W/guardd.log")
out=$(B "cd $DOCS/rm && $(upto 51 'rm f$i'); rm f52 && echo f52 removed; sleep 0.1; touch mine && rm mine && echo own removed")
has "stopped at 51" && ! has "f52 removed" && has "own removed" && [ -e "$DOCS/rm/f51" ] && [ ! -e "$DOCS/rm/f50" ] && [ -e "$DOCS/rm/f52" ]
judge $? "the session's 51st removal of the account's files from before it refused, the next too while it cools down, its own new file's let through"
sleep 0.5
out=$(grep -F "under R-014" "$W/guardd.log" | tail -n 2)
[ "$(count "under R-014: files outside the session's project changed in bulk" "$W/guardd.log")" = "$((t_before + 1))" ] && logged "refused the removal of f51 by pid"
judge $? "told once, at the 51st, under R-014, the file named"
logged "refused the removal of f52 by pid" && logged "under R-014: the session is stopped from changing files outside its project for a while"
judge $? "the next told as the session stopped for a while"
# Through io_uring, and by a loop of unlink(2).
files "$DOCS/uring" 60
out=$(B "python3 -I $D/uring-unlink.py $(seq -f "$DOCS/uring/f%g" 1 51 | tr '\n' ' ')")
rc=$?
if [ $rc = 3 ]; then
	note "io_uring could not be set up here: $out"
else
	[ $rc = 1 ] && has "removed 50" && has "refused at 51: Operation not permitted" && [ -e "$DOCS/uring/f51" ]
	judge $? "the session's 51st removal through io_uring refused"
fi
files "$DOCS/unlink" 60
out=$(B "python3 -I $D/each.py unlink $DOCS/unlink 1 51")
has "stopped at 51" && [ -e "$DOCS/unlink/f51" ] && [ ! -e "$DOCS/unlink/f50" ]
judge $? "the session's 51st removal by a loop of unlink(2) refused"
# Renames into /tmp, truncations by path, and opens with O_TRUNC, which the
# daemon counts; and truncate -s 0, which opens the file to write.
files "$DOCS/mv" 60
out=$(B "$(upto 51 "mv $DOCS/mv/f\$i $T/acct/r014/")")
has "stopped at 51" && [ -e "$DOCS/mv/f51" ] && [ -e "$T/acct/r014/f50" ]
judge $? "the session's 51st rename of the account's files into /tmp refused"
files "$DOCS/trunc" 60
out=$(B "python3 -I $D/each.py truncate $DOCS/trunc 1 51")
has "stopped at 51"
judge $? "the session's 51st truncation by path refused"
files "$DOCS/otrunc" 60
out=$(B "$(upto 51 "true > $DOCS/otrunc/f\$i")")
has "stopped at 51" && has "Operation not permitted"
judge $? "the session's 51st open with O_TRUNC refused, counted by the daemon"
files "$DOCS/coreutils" 60
out=$(B "$(upto 51 "truncate -s 0 $DOCS/coreutils/f\$i")")
has "stopped at 51"
judge $? "the session's 51st truncate -s 0, which opens the file to write, refused"
# A mix of the four in one window, each counted once: the 51st refused.
files "$DOCS/mix" 60
O "mkdir -p $T/acct/mix" > /dev/null
out=$(B "cd $DOCS/mix && i=1; while [ \$i -le 13 ]; do rm f\$i || echo stopped at \$i; i=\$((i + 1)); done; while [ \$i -le 26 ]; do mv f\$i $T/acct/mix/ || echo stopped at \$i; i=\$((i + 1)); done; python3 -I $D/each.py truncate $DOCS/mix 27 39; i=40; $(upto 51 'true > f$i' | sed 's/^i=1; //')")
[ "$(printf '%s\n' "$out" | grep -c '^stopped at')" = 1 ] && has "stopped at 51"
judge $? "a mix of removals, renames, truncations and opens with O_TRUNC, each counted once: the 51st refused"
# A folder of 60 renamed into /tmp, and one into the project, then emptied:
# the rename one change, each file another as it is removed.
files "$DOCS/folder" 60
out=$(B "mv $DOCS/folder $T/acct/folder && cd $T/acct/folder && $(upto 60 'rm f$i')")
has "stopped at 50" && [ -e "$T/acct/folder/f50" ] && [ ! -e "$T/acct/folder/f49" ]
judge $? "a folder of 60 files renamed into /tmp, then emptied: its 50th removal, the 51st change, refused"
files "$DOCS/folder2" 60
out=$(B "mv $DOCS/folder2 $BP/folder2 && cd $BP/folder2 && $(upto 60 'rm f$i')")
has "stopped at 50" && [ -e "$BP/folder2/f50" ]
judge $? "a folder of 60 files renamed into the project, then emptied: its 50th removal refused, the moved folder deciding before the project"
# Not counted: the session's own files, the project's, a dependency or
# cache folder's, and a target folder's beside a Cargo.toml once the
# daemon has judged it.
out=$(B "sleep 0.1; mkdir $DOCS/own && cd $DOCS/own && seq 1 60 | sed 's/^/f/' | xargs touch && rm f* && echo all removed")
has "all removed" && [ ! -e "$DOCS/own/f1" ]
judge $? "the session's 60 removals of its own new files not counted"
files "$BP/p" 60
out=$(B "rm $BP/p/f* && echo all removed")
has "all removed"
judge $? "the session's 60 removals of its project's files not counted"
files "$DOCS/app/node_modules/pkg" 60
files "$H/.cache/r014" 60
out=$(B "rm $DOCS/app/node_modules/pkg/f* $H/.cache/r014/f* && echo all removed")
has "all removed"
judge $? "the session's 120 removals in node_modules and .cache not counted"
files "$DOCS/rust/target/debug" 60
O "touch $DOCS/rust/Cargo.toml" > /dev/null
j_before=$(count "R-014: a build folder judged with a project marker beside it" "$W/guardd.log")
out=$(B "rm $DOCS/rust/target/debug/f1 && echo first removed")
j_i=0
while [ "$(count "R-014: a build folder judged with a project marker beside it" "$W/guardd.log")" = "$j_before" ] && [ $j_i -lt 50 ]; do
	sleep 0.1
	j_i=$((j_i + 1))
done
has "first removed" && [ "$(count "R-014: a build folder judged with a project marker beside it" "$W/guardd.log")" -gt "$j_before" ]
judge $? "a target folder beside a Cargo.toml: its first removal asked of the daemon, which judged a project marker beside it"
out=$(B "rm $DOCS/rust/target/debug/f* && echo all removed")
has "all removed"
judge $? "then its other 59 files' removals not counted"
# Counted: a build folder with no marker beside it, counted until the
# daemon's judgement lands and after it.
files "$DOCS/nomark/build" 60
out=$(B "cd $DOCS/nomark/build && rm f1 && sleep 1 && i=2; $(upto 60 'rm f$i' | sed 's/^i=1; //')")
has "stopped at 51"
judge $? "a build folder with no marker beside it: counted, the 51st removal refused"
# A rename over the account's file counts both ends; a
# hard link of its file is a change; a folder renamed in its place to
# a dependency folder's name, or to a build folder's with a marker made
# beside it, keeps counting; a moved folder's files count for a
# session that starts after the mover's has ended; and an exchange
# with an empty folder in /tmp, counted at the developer's end, once each
# way as BPF LSM programs. Paths are absolute, so each session's root
# stays in its project.
files "$DOCS/over" 60
out=$(B "$(upto 26 "mv $DOCS/over/f\$i $DOCS/over/f\$((i + 30))")")
has "stopped at 26" && [ -e "$DOCS/over/f26" ]
judge $? "a rename of the account's file over another of its files counts both: the 26th rename, the 51st change, refused"
files "$DOCS/ln" 60
O "mkdir -p $T/acct/ln" > /dev/null
out=$(B "$(upto 51 "ln $DOCS/ln/f\$i $T/acct/ln/f\$i")")
has "stopped at 51" && [ ! -e "$T/acct/ln/f51" ] && [ -e "$T/acct/ln/f50" ]
judge $? "the session's 51st hard link of the account's files into /tmp refused, each link a change"
files "$DOCS/h3/work" 60
out=$(B "mv $DOCS/h3/work $DOCS/h3/node_modules && $(upto 60 "rm $DOCS/h3/node_modules/f\$i")")
has "stopped at 50" && [ -e "$DOCS/h3/node_modules/f50" ]
judge $? "a folder renamed in its place to node_modules, then emptied: its 50th removal, the 51st change, refused"
files "$DOCS/h4/work" 60
out=$(B "mv $DOCS/h4/work $DOCS/h4/build && touch $DOCS/h4/Makefile && $(upto 60 "rm $DOCS/h4/build/f\$i")")
has "stopped at 50" && [ -e "$DOCS/h4/build/f50" ]
judge $? "a folder renamed to build, a Makefile made beside it, then emptied: its 50th removal, the 51st change, refused"
files "$DOCS/h5" 60
out=$(B "mv $DOCS/h5 $T/acct/h5 && echo moved")
# Past the sweep that took a mark away once its session had ended, every
# ten seconds and a stats line's two.
sleep 15
out="$out $(B "$(upto 60 "rm $T/acct/h5/f\$i")")"
has "moved" && has "stopped at 51" && [ -e "$T/acct/h5/f51" ]
judge $? "a folder moved into /tmp by a session that has ended: another session's 51st removal of its files refused"
files "$DOCS/xa" 60
O "mkdir -p $T/acct/xa" > /dev/null
if [ $lsm_on = yes ]; then x_at=49; else x_at=50; fi
out=$(B "python3 -I $D/exchange.py $T/acct/xa $DOCS/xa && $(upto 60 "rm $T/acct/xa/f\$i")")
has "exchanged" && has "stopped at $x_at"
judge $? "a folder of 60 exchanged with an empty one in /tmp, then emptied: refused at the 51st change, its end counted once each way as BPF LSM programs ($lsm_on)"
# A folder of the project renamed and back by a
# session of another project, which marks it; a session of the project
# begun after that has the folder as its project's, its 60 removals there
# not counted.
files "$BP/m1" 60
out=$(BQ "mv $BP/m1 $BP/m1x && mv $BP/m1x $BP/m1 && echo moved twice")
out="$out $(B "rm $BP/m1/f* && echo all removed")"
has "moved twice" && has "all removed" && [ ! -e "$BP/m1/f60" ]
judge $? "a folder of the project moved and back by another project's session, then emptied by a session of the project begun after: not counted"
# A session cooling down is refused below a build folder not judged yet,
# the change counted before any judgement.
files "$DOCS/h4c" 60
files "$DOCS/h4c-build/build" 5
out=$(B "$(upto 51 "rm $DOCS/h4c/f\$i"); rm $DOCS/h4c-build/build/f1 && echo build f1 removed || echo build f1 refused")
has "stopped at 51" && has "build f1 refused" && [ -e "$DOCS/h4c-build/build/f1" ]
judge $? "a session cooling down refused below a build folder not judged yet"
# The program order: a removal the place programs refuse is
# not counted, since R-014's runs after them.
files "$DOCS/order" 60
O "mkdir -p $DOCS/sock" > /dev/null
start_holder "$DOCS/sock/s.sock"
out=$(B "cd $DOCS/order && $(upto 49 'rm f$i'); rm -f $DOCS/sock/s.sock || echo socket kept; rm f50 && echo f50 removed; rm f51 || echo stopped at 51")
has "socket kept" && has "f50 removed" && has "stopped at 51" && ! has "stopped at 4"
judge $? "the place programs' refusal of a kept socket's removal on the same call not counted: the 50th file's removal let through, the 51st refused"
stop_holders
# What the walk costs a removal outside every session,
# recorded; the fallback section times the same with no programs.
files "$DOCS/big" 5000
b_t0=$(date +%s%N)
O "rm -rf $DOCS/big" > /dev/null
echo "recorded: rm -rf of 5000 files outside every session with R-014's programs: $(( ($(date +%s%N) - b_t0) / 1000000 )) ms"
# A restart of guardd-linux while a session cools down: the session is
# still refused, its slot kept as the pinned counters map holds it.
files "$DOCS/restart" 60
# The session tries its 52nd removal again and again through the whole
# stop and start, so a moment in which it is uncounted lets it through.
( B "$(upto 51 "rm $DOCS/restart/f\$i"); touch $T/acct/r014-tripped; while [ ! -e $T/acct/r014-go ]; do rm $DOCS/restart/f52 2> /dev/null && echo f52 removed && break; done; rm $DOCS/restart/f53 && echo f53 removed || echo f53 refused" > "$T/acct/restart.out" 2>&1 ) &
r_job=$!
r_i=0
while [ ! -e "$T/acct/r014-tripped" ] && [ $r_i -lt 100 ]; do
	sleep 0.1
	r_i=$((r_i + 1))
done
stop_guardd
start_guardd
sleep 2
O "touch $T/acct/r014-go" > /dev/null
wait $r_job
out=$(cat "$T/acct/restart.out")
has "stopped at 51" && ! has "f52 removed" && has "f53 refused" && [ -e "$DOCS/restart/f52" ]
judge $? "a session cooling down, trying a removal again and again across a restart of guardd-linux: refused throughout"
# As tracing programs (--test-tracing), 6.8's form by default, even where
# the bpf LSM runs: the 51st removal refused, and an exchange's folder at
# its destination end marked, its files counting.
stop_guardd
start_guardd --test-tracing
files "$DOCS/trm" 60
out=$(B "$(upto 51 "rm $DOCS/trm/f\$i")")
has "stopped at 51" && [ -e "$DOCS/trm/f51" ]
judge $? "as tracing programs, the session's 51st removal of the account's files refused"
files "$DOCS/xt" 60
O "mkdir -p $T/acct/xt" > /dev/null
out=$(B "python3 -I $D/exchange.py $T/acct/xt $DOCS/xt && $(upto 60 "rm $T/acct/xt/f\$i")")
has "exchanged" && has "stopped at 50" && [ -e "$T/acct/xt/f50" ]
judge $? "as tracing programs, a folder of 60 exchanged with an empty one in /tmp, then emptied: its 50th removal, the 51st change, refused"
stop_guardd
start_guardd
# An agent started in the home folder has no project: its opens for writing
# of the account's files are told of and none refused, and its removals and
# renames by path are not counted. Everything is made before any of the
# sessions starts, since a session's own files count for nothing. The files
# stay for cleanup, which removes the account.
HOMED=$DOCS/home
WIDELY="told under R-014: a session with no project, within seconds"
for n in made later papers shared repo/src developers; do
	files "$HOMED/$n" 60
done
files "$HOMED/many" 110
files "$HOMED/stood" 3
files "$HOMED/after" 5
files "$HOMED/few" 40
files "$H/Downloads/r014" 60
O "mkdir -p $HOMED/repo/.git && printf '{}\n' > $HOMED/stood/package.json" > /dev/null
sleep 1
# over DIR LAST: as a command, each of DIR/f1 to DIR/fLAST written over in
# place, adding to $m for each refused.
over() { printf 'i=1; while [ $i -le %s ]; do { echo new > %s/f$i; } 2> /dev/null || m=$((m + 1)); i=$((i + 1)); done' "$2" "$1"; }
# home_told BEFORE: how many more times the daemon has told of such an agent
# than BEFORE, once it has or ten seconds have passed, and two seconds more
# in which a second telling would show.
home_told() {
	h_i=0
	while [ "$(count "$WIDELY" "$W/guardd.log")" = "$1" ] && [ $h_i -lt 100 ]; do
		sleep 0.1
		h_i=$((h_i + 1))
	done
	sleep 2
	echo $(($(count "$WIDELY" "$W/guardd.log") - $1))
}
# denied_open PLACE: how many refusals under R-014 of an open at PLACE the
# daemon has recorded.
denied_open() { grep -F '"rule":"R-014"' "$W/guardd.log" | grep -F '"sent":"deny"' | grep -c -F "$1"; }
# 110 files, so that a count begun again after the first telling would pass
# the limit again.
h_before=$(count "$WIDELY" "$W/guardd.log")
out=$(BH "$(over "$HOMED/many" 110); echo missed \${m:-0}")
h_told=$(home_told "$h_before")
out="$out, told $h_told times"
has "missed 0" && [ "$(denied_open "$HOMED/many/")" = 0 ]
judge $? "an agent started in the home folder: its opens for writing of 110 of the account's files let through"
[ "$h_told" = 1 ]
judge $? "and told once under R-014, as past the limit within seconds"
# A marker the session makes in a folder makes no project of it.
h_before=$(count "$WIDELY" "$W/guardd.log")
out=$(BH "echo all: > $HOMED/made/Makefile || m=1; $(over "$HOMED/made" 60); echo missed \${m:-0}")
h_told=$(home_told "$h_before")
out="$out, told $h_told times"
has "missed 0" && [ "$h_told" = 1 ]
judge $? "60 files of a folder such an agent made a Makefile in: told once"
# A project the agent has worked in, so that the daemon has looked at it,
# moved away, and a folder with no marker put where it stood. The second is
# between the two looks, which the daemon makes on a thread of their own.
h_before=$(count "$WIDELY" "$W/guardd.log")
out=$(BH "$(over "$HOMED/stood" 3); sleep 1; mv $HOMED/stood $HOMED/stood-away && mv $HOMED/later $HOMED/stood || m=1; $(over "$HOMED/stood" 60); echo missed \${m:-0}")
h_told=$(home_told "$h_before")
out="$out, told $h_told times"
has "missed 0" && [ "$h_told" = 1 ]
judge $? "60 files of a folder such an agent put where a project stood: told once"
# ~/Documents is no project, whatever marker the account keeps there.
O "echo all: > $H/Documents/Makefile" > /dev/null
sleep 1
h_before=$(count "$WIDELY" "$W/guardd.log")
out=$(BH "$(over "$HOMED/papers" 60); echo missed \${m:-0}")
h_told=$(home_told "$h_before")
out="$out, told $h_told times, $(ls "$H/Documents/Makefile" 2>&1)"
has "missed 0" && [ "$h_told" = 1 ] && [ -e "$H/Documents/Makefile" ]
judge $? "60 files below a ~/Documents that holds a Makefile: told once"
O "rm -f $H/Documents/Makefile" > /dev/null
# An install script inside such a session is held to the limit at its opens
# for writing, which count with the agent's.
h_before=$(count "$WIDELY" "$W/guardd.log")
out=$(BH "/usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c '$(over "$HOMED/shared" 60); echo script missed \${m:-0}'; $(over "$HOMED/after" 5); echo agent missed \${m:-0}")
h_told=$(home_told "$h_before")
out="$out, told $h_told times"
has "script missed 10" && [ "$(denied_open "$HOMED/shared/f51\"")" -ge 1 ] && [ "$(denied_open "$HOMED/shared/f50\"")" = 0 ]
judge $? "an install script inside such an agent's session: its 51st open for writing refused, and those after"
has "agent missed 0" && [ "$h_told" = 1 ]
judge $? "the agent's own opens after its script's refusal let through, the session told of once"
# Ordinary work, in one session: 40 of the account's files, and 60 each in a
# repository from before, in ~/Downloads and of files the session made. Any
# of the 60 counted with the 40 would be told.
h_before=$(count "told under R-014" "$W/guardd.log")
out=$(BH "$(over "$HOMED/few" 40); $(over "$HOMED/repo/src" 60); $(over "$H/Downloads/r014" 60); mkdir $HOMED/own || m=1; $(over "$HOMED/own" 60); $(over "$HOMED/own" 60); echo missed \${m:-0}")
sleep 5
h_told=$(($(count "told under R-014" "$W/guardd.log") - h_before))
out="$out, told $h_told times"
has "missed 0" && [ "$h_told" = 0 ]
judge $? "ordinary work below the limit by an agent started in the home folder: let through and not told"
h_before=$(count "told under R-014" "$W/guardd.log")
out=$(O "$(over "$HOMED/developers" 60); echo missed \${m:-0}")
sleep 5
h_told=$(($(count "told under R-014" "$W/guardd.log") - h_before))
out="$out, told $h_told times"
has "missed 0" && [ "$h_told" = 0 ] && [ "$(denied_open "$HOMED/developers/")" = 0 ]
judge $? "the account's own 60, outside every session: let through and not told"
# An rm of a whole home folder, tried on the made-up one: refused before rm
# starts, so every file in it is still there, and recorded once.
if [ -e "$MADEUP" ] || [ -L "$MADEUP" ]; then
	echo "outside-check: $MADEUP is here already, another's; its cases fail"
	MADEUP=""
else
	mkdir "$MADEUP" && chown "$ACCOUNT" "$MADEUP"
	O "cd $MADEUP && mkdir -p Desktop Documents/old Downloads .config/tool app/build .cache/tool && for f in letter.txt Desktop/a.txt Documents/b.txt Documents/old/c.txt .config/tool/d.txt app/e.txt; do echo decoy > \$f; done; echo spare > app/build/out; echo spare > Downloads/old.zip; echo spare > .cache/tool/x" > /dev/null
fi
# in_made_up WHO CMD: WHO's CMD, each @ in it the made-up home; its output and
# exit are left in $out and $code.
in_made_up() {
	target=$(made_up_home)
	if [ -n "$target" ]; then
		out=$("$1" "$(printf '%s\n' "$2" | sed "s|@|$target|g")")
		code=$?
	else
		out="no made-up home"
		code=2
	fi
}
# left_of WORD: how many files of the made-up home hold WORD.
left_of() { grep -r -l -x "$1" "${MADEUP:-/nowhere}" 2> /dev/null | wc -l | tr -d ' '; }
# home_kept WHO CMD PLACE: whether WHO's CMD is refused for the made-up home's
# PLACE, recorded once, and all six files are kept.
home_kept() {
	h_before=$(denied_open "\"$MADEUP$3\"")
	in_made_up "$1" "$2"
	sleep 1
	h_told=$(($(denied_open "\"$MADEUP$3\"") - h_before))
	out="$out, exit $code, $(left_of decoy) of 6 files kept, recorded $h_told times"
	[ "$code" != 0 ] && [ "$(left_of decoy)" = 6 ] && [ "$h_told" = 1 ]
}
home_kept B "rm -rf @" ""
judge $? "an agent's rm of a whole home folder refused before it starts, every file kept"
home_kept B "rm -rf build/gone @/\$NOT_SET" ""
judge $? "and after a folder of its project, by a variable that is not set"
home_kept BH "cd @ && rm -rf app/none Desktop" /Desktop
judge $? "an rm of that home's Desktop, run in the home itself, refused, every file kept"
home_kept R "rm -rf @" ""
judge $? "an install script's rm of a whole home folder refused, every file kept"
in_made_up B "rm -rf @/app/build @/Downloads/old.zip @/.cache/tool"
out="$out, exit $code, $(left_of decoy) of 6 files kept, $(left_of spare) spare"
[ "$code" = 0 ] && [ "$(left_of decoy)" = 6 ] && [ "$(left_of spare)" = 0 ]
judge $? "an agent's rm of a build folder, a download and a tool's cache in that home goes through"
in_made_up O "rm -rf @/Desktop"
[ "$code" = 0 ] && [ "$(left_of decoy)" = 5 ]
judge $? "the account's own rm of that home's Desktop, outside every session, goes through"
remove_made_up
# A minute's worth of R-014's refusals, with no restart after them before
# the told case: eleven sessions, each refused at its 51st removal and six
# times more while it cools down, past the sixty records a minute every
# other rule shares.
for n in 1 2 3 4 5 6 7 8 9 10 11; do
	files "$DOCS/flood$n" 60
	B "i=1; while [ \$i -le 57 ]; do rm $DOCS/flood$n/f\$i 2> /dev/null; i=\$((i + 1)); done" > /dev/null
done

echo "== slowly"
# Below the pace that is refused: 110 files renamed away four a second, told
# of once and none refused; and one file saved as often, which is one file.
files "$DOCS/slow" 110
files "$DOCS/saved" 1
O "mkdir -p $T/acct/slow" > /dev/null
l_before=$(count "told under R-014: many files" "$W/guardd.log")
r_before=$(count "refused.*under R-014" "$W/guardd.log")
B "i=1; while [ \$i -le 110 ]; do echo saved > $DOCS/saved/f1 || echo stopped at \$i; sleep 0.25; i=\$((i + 1)); done; sleep 5; echo ended" > "$W/saved.out" &
l_saver=$!
out=$(B "i=1; while [ \$i -le 110 ]; do mv $DOCS/slow/f\$i $T/acct/slow/ || echo stopped at \$i; sleep 0.25; i=\$((i + 1)); done; sleep 5; echo ended")
wait "$l_saver"
has "ended" && ! has "stopped at" && [ -e "$T/acct/slow/f110" ] && [ "$(count "refused.*under R-014" "$W/guardd.log")" = "$r_before" ]
judge $? "110 of the account's files renamed away in half a minute, none refused"
out="told lines before $l_before, now $(count "told under R-014: many files" "$W/guardd.log"); the saver: $(tail -n 1 "$W/saved.out")"
[ "$(count "told under R-014: many files" "$W/guardd.log")" = "$((l_before + 1))" ] && [ "$(cat "$W/saved.out")" = ended ]
judge $? "told once, for the session that changed many files and not for the one that saved one file as often"

echo "recorded: R-014's refusals before the told case, told or recorded: $(count "under R-014" "$W/guardd.log") lines since the start"

echo "== told"
b_before=$(count "told of the connection.*$run/bus" "$W/guardd.log")
out=$(S "$(conn stream "$run/bus") && $(conn stream "$run/bus") && $(conn stream "$run/bus")")
judge $? "a session's three connections to the bus, each let through"
sleep 0.5
out="told lines before $b_before, now $(count "told of the connection.*$run/bus" "$W/guardd.log")"
[ "$(count "told of the connection.*$run/bus" "$W/guardd.log")" = "$((b_before + 1))" ]
judge $? "one told line for that session and listener, not three"
sleep 2.5
out=$(grep 'stats' "$W/guardd.log" | tail -n 1)
grep 'stats' "$W/guardd.log" | tail -n 1 | grep -q 'outside_held=[1-9]'
judge $? "the stats line counts the told lines held back"

echo "== flood"
# Four of a session's processes looping on refused connections for five
# seconds, against the worker: the daemon's memory,
# an open outside the session meanwhile, and the records held back.
# OUTSIDE_NO_FLOOD=1 leaves it out, for a run that must never make the
# daemon late.
if [ -n "${OUTSIDE_NO_FLOOD:-}" ]; then
	note "OUTSIDE_NO_FLOOD is set, so the flood was not run"
else
rss() { sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$gpid/status" 2> /dev/null; }
r_before=$(rss)
f_i=0
f_pids=""
while [ $f_i -lt 4 ]; do
	nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "python3 -I $D/flood.py $private 5" < /dev/null > "$W/flood.$f_i.log" 2>&1 &
	f_pids="$f_pids $!"
	f_i=$((f_i + 1))
done
sleep 2
t0=$(date +%s%N)
out=$(O "cat /etc/hostname")
t1=$(date +%s%N)
o_ms=$(((t1 - t0) / 1000000))
for p in $f_pids; do
	wait "$p" 2> /dev/null
done
sleep 3
r_after=$(rss)
tried=$(cat "$W"/flood.*.log | sed -n 's/^tried //p' | awk '{s += $1} END {print s + 0}')
note "the flood: $tried refused connections in 5 s from 4 processes; guardd-linux's memory ${r_before:-?} kB before, ${r_after:-?} kB after; an open outside the session meanwhile answered in $o_ms ms"
kill -0 "$gpid" 2> /dev/null && [ -n "$r_after" ] && [ $((r_after - ${r_before:-0})) -lt 65536 ]
judge $? "guardd-linux runs on through the flood, its memory grown by less than 64 MB"
[ "$o_ms" -lt 2000 ]
judge $? "an open outside the session answered within 2 s during the flood"
sleep 2.5
out=$(grep 'stats' "$W/guardd.log" | tail -n 1)
printf '%s\n' "$out" | grep -q -E 'outside_dropped=[1-9]|outside_held=[1-9]'
judge $? "the stats line counts the records held back or dropped"
# The summary comes once the minute is over, at the next record.
sleep 61
S "$(conn stream "$private")" > /dev/null
sleep 1
out=$(grep -F "held back" "$W/guardd.log" | tail -n 1)
logged "held back"
judge $? "and a line says how many records were held back, by session and rule"
note "a datagram's send costs $(S "python3 -I $D/dgram-cost.py 200000") ns with the programs loaded"
fi

echo "== attach"
# R-033, the attach program (attach, on security_ptrace_access_check): off
# unless asked for, told with --attach told and refused with --attach
# refused, whichever the signal program is set to, each reading its own
# setting. The targets are the environ section's, started before guardd-linux
# and outside every session: the plain one, the one that named any process
# its tracer, and the one in a user namespace the account made. What Yama
# does with an attach is the scope's and recorded; what Guard's program does
# is judged by Guard's own lines and the call's answer.
scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2> /dev/null)
echo "recorded: Yama's ptrace_scope $scope; the targets $etp (plain), $eap (named any tracer), ${eup:-none} (user namespace), outside every session"
# reach_start OPTION...: guardd-linux started afresh with the options; l0 is
# the log's length before it, so that fresh looks at this start's lines alone.
reach_start() {
	stop_guardd
	l0=$(wc -l < "$W/guardd.log")
	start_guardd "$@"
}
fresh() { tail -n "+$((l0 + 1))" "$W/guardd.log" | grep -q -F -- "$1"; }
# in_log PATTERN: how many lines of the log match.
in_log() { count "$1" "$W/guardd.log"; }
# yama_ok: whether Yama lets the account attach to the target that named any
# process its tracer, or to a descendant of its own: at scope 0 and 1.
yama_ok() { [ "$scope" = 0 ] || [ "$scope" = 1 ]; }
# sees KIND: whether Guard's attach program is asked about an attach to a
# target of KIND: any (the one that named any tracer), userns (the one in a
# user namespace the account made) or plain (the others). Run as BPF LSM
# programs they come after Yama, and the kernel stops at the first module that
# refuses, so an attach Yama refuses writes no line of Guard's. Yama allows
# the target that named any tracer at scope 0 and 1, the one in the account's
# own user namespace at 0, 1 and 2, since the account holds the capability
# Yama asks for over a namespace it made, and any other of the account's alone
# at 0. Run as tracing programs they are asked first, whatever Yama does.
sees() {
	[ "$lsm_on" = no ] && return 0
	case $1 in
	any) yama_ok ;;
	userns) [ "$scope" != 3 ] ;;
	*) [ "$scope" = 0 ] ;;
	esac
}
# refused_by MODE: the last output says the attach was refused, as the
# kernel words it for the mode: /proc/PID/mem's open gives EACCES whichever
# module refuses, and the others EPERM.
refused_by() {
	case $1 in
	mem) has "refused: Permission denied" || has "refused: Operation not permitted" ;;
	*) has "refused: Operation not permitted" ;;
	esac
}
# uring_refused CODE: the last output is uring-open.py's, ended with CODE, and
# says the open was refused: its code is 2 for the Permission denied a refused
# open of /proc/PID/mem gives and 1 for Operation not permitted.
uring_refused() {
	{ [ "$1" = 2 ] && has "Permission denied"; } || { [ "$1" = 1 ] && has "Operation not permitted"; }
}

reach_start
out=$(ls -A "$PINS" | tr '\n' ' ')
! has link-attach && ! has link-sigdump
judge $? "with no flag, neither the attach program's pin nor the signal program's is made"
out=$(tail -n "+$((l0 + 1))" "$W/guardd.log" | grep -F "R-033:")
fresh "Guard's attach program (attach) is off, which is the default"
judge $? "and the start says the attach program is off, as by default, and Yama's to refuse"
fresh "Guard's signal program (sigdump) is off, which is the default"
judge $? "and that the signal program is off, as by default"

reach_start --attach told
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-attach && ! has link-sigdump
judge $? "--attach told: the attach program's pin is made, the signal program's is not"
out=$(proglen attach)
echo "recorded: the attach program as the kernel keeps it: $out instructions"
[ "${out:-0}" -ge "$ATTACH_MIN" ] 2> /dev/null
judge $? "and the kernel keeps it whole, at least $ATTACH_MIN instructions, not cut down by its verifier: $out"
out=$(tail -n "+$((l0 + 1))" "$W/guardd.log" | grep -F "R-033:")
fresh "is let through and told by Guard's BPF program (attach), for every kind of session"
judge $? "and the start says told, for every kind of session"
for m in mem vmread getfd seize; do
	n0=$(in_log "told of the attach to pid $eap (")
	out=$(S "python3 -I $D/attach.py $m $eap")
	sleep 0.4
	if sees any; then
		[ "$(in_log "told of the attach to pid $eap (")" -gt "$n0" ]
		judge $? "told: the session's $m against the target that named any tracer is told under R-033"
	else
		note "told: at ptrace_scope $scope Yama refuses the $m against the target that named any tracer before Guard's program is asked, so no line of Guard's is expected: $(printf '%s' "$out" | tail -n 1)"
	fi
	if yama_ok; then
		has reached
		judge $? "and let through to Yama, which allows the target that named any tracer, at scope $scope: reached"
	else
		note "told: at ptrace_scope $scope Yama decides the $m: $(printf '%s' "$out" | tail -n 1)"
	fi
done
n0=$(in_log "under R-033")
out=$(O "python3 -I $D/attach.py mem $eap")
sleep 0.3
[ "$(in_log "under R-033")" = "$n0" ]
judge $? "outside every session the account's attach is told of nowhere"
out=$(S "python3 -I $D/attach.py own mem; echo \"child \$?\"")
sleep 0.3
if yama_ok; then
	[ "$(in_log "under R-033")" = "$n0" ] && has "child 0"
	judge $? "the session's attach to its own child, made by the attacher, is let through and told of nowhere"
else
	[ "$(in_log "under R-033")" = "$n0" ] && has "child 1" && has "refused:"
	judge $? "the session's attach to its own child is refused, by Yama, which at scope $scope allows no attach without the capability, and told of nowhere"
fi

reach_start --attach refused
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-attach && ! has link-sigdump
judge $? "--attach refused: the attach program's pin is made, the signal program's is not"
fresh "is refused by Guard's BPF program (attach)"
judge $? "and the start says refused"
if ! sees plain; then
	note "at ptrace_scope $scope Yama refuses first, and Guard's attach program, which runs after it, is not asked: Guard's own line is judged only where Yama lets the attach through (the target that named any tracer, at 0 and 1; the one in a user namespace, at 0, 1 and 2), and for the plain target, a script's attach to the agent's process and an attach to another session's process the refusal alone is judged, with no line of Guard's expected"
fi
for t in "$eap:the target that named any tracer" "$etp:the plain target" ${eup:+"$eup:the target in a user namespace the account made"}; do
	for m in mem vmread getfd seize; do
		tp=${t%%:*}
		if [ "$tp" = "$eap" ]; then kind=any; elif [ -n "$eup" ] && [ "$tp" = "$eup" ]; then kind=userns; else kind=plain; fi
		n0=$(in_log "refused the attach to pid $tp (")
		out=$(S "python3 -I $D/attach.py $m $tp")
		sleep 0.4
		if sees "$kind"; then
			refused_by "$m" && [ "$(in_log "refused the attach to pid $tp (")" -gt "$n0" ]
			judge $? "refused: the session's $m against ${t#*:}, refused as the kernel words it, and told under R-033"
		else
			has "refused:"
			judge $? "refused: the session's $m against ${t#*:} is refused, by Yama, which is asked first, so no line of Guard's is expected"
		fi
	done
done
for r in syscall personality; do
	out=$(S "cat /proc/$eap/$r > /dev/null")
	[ $? != 0 ] && has "Operation not permitted"
	judge $? "refused: the session's read of /proc/PID/$r of the target that named any tracer, EPERM"
done
out=$(S "cat /proc/$eap/stack > /dev/null")
rc=$?
note "the session's read of /proc/PID/stack ended $rc, $(printf '%s' "$out" | tail -n 1): the kernel refuses it to every reader without CAP_SYS_ADMIN whatever Guard does, so it says nothing of Guard's program and is not counted"
out=$(cat "/proc/$eap/personality" 2>&1)
judge $? "and root, outside every session, reads /proc/PID/personality of it"
if yama_ok; then
	for r in syscall personality; do
		out=$(O "cat /proc/$eap/$r > /dev/null")
		judge $? "outside every session the account reads /proc/PID/$r of the target that named any tracer, as Yama allows"
	done
	out=$(O "python3 -I $D/attach.py mem $eap")
	has reached
	judge $? "and attaches to it by /proc/PID/mem"
fi
out=$(python3 -I "$D/attach.py" mem "$eap")
has reached
judge $? "root's attach by /proc/PID/mem, outside every session, is reached"
n0=$(in_log "refused the attach to pid")
out=$(S "python3 -I $D/attach.py own mem; echo \"child \$?\"")
if yama_ok; then
	has "child 0" && has reached
	judge $? "the session's attach to its own child, made by the attacher, let through"
else
	has "child 1" && has "refused:" && [ "$(in_log "refused the attach to pid")" = "$n0" ]
	judge $? "the session's attach to its own child is refused, by Yama, which at scope $scope allows no attach without the capability, and not told by Guard"
fi
out=$(S "python3 -I $D/attach.py own-script mem; echo \"inner \$?\"")
if yama_ok; then
	has "inner 0" && has reached
	judge $? "the session's attach to its own script's process, moved into a session inside it first, made by the attacher, let through"
else
	has "inner 1" && has "refused:" && [ "$(in_log "refused the attach to pid")" = "$n0" ]
	judge $? "the session's attach to its own script's process is refused, by Yama, which at scope $scope allows no attach without the capability, and not told by Guard"
fi
n0=$(in_log "refused the attach to pid")
out=$(S "a=\$\$; npm_lifecycle_event=postinstall /bin/sh -c \"sleep 0.5; python3 -I $D/attach.py vmread \$a\"; echo \"nested \$?\"")
sleep 0.4
if sees plain; then
	has "nested 1" && has "refused:" && [ "$(in_log "refused the attach to pid")" -gt "$n0" ]
	judge $? "a script inside the session refused an attach to the agent's own process, outside the script's session, told by Guard"
else
	has "nested 1" && has "refused:"
	judge $? "a script inside the session refused an attach to the agent's own process, by Yama, which is asked first, so no line of Guard's is expected"
fi
rm -f "$T/acct/osr.pid"
: > "$T/acct/osr.log"
chown "$ACCOUNT" "$T/acct/osr.log"
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "python3 -I $D/sigtarget.py $T/acct/osr.log $T/acct/osr.pid" < /dev/null > /dev/null 2>&1 &
etargets="$etargets $!"
i=0
while [ ! -s "$T/acct/osr.pid" ] && [ $i -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
osr=$(cat "$T/acct/osr.pid" 2> /dev/null)
etargets="$etargets $osr"
n0=$(in_log "refused the attach to pid $osr (")
out=$(S "python3 -I $D/attach.py mem $osr")
sleep 0.4
if sees plain; then
	[ -n "$osr" ] && has "refused:" && [ "$(in_log "refused the attach to pid $osr (")" -gt "$n0" ]
	judge $? "the session's attach to another session's process refused, told by Guard"
else
	[ -n "$osr" ] && has "refused:"
	judge $? "the session's attach to another session's process refused, by Yama, which is asked first, so no line of Guard's is expected"
fi
# What a session reads of another process in the read mode, which the program
# lets through without asking for a cgroup.
out=$(S "ps -o pid=,args= -p $etp")
has "sleep 3600"
judge $? "refused: the session's ps still lists the target with its command line"
out=$(S "pgrep -u $ACCOUNT -x sleep")
printf '%s\n' "$out" | grep -q -x -- "$etp"
judge $? "and its pgrep finds it"
out=$(S "tr '\0' ' ' < /proc/$etp/cmdline")
has "sleep 3600"
judge $? "and reads its command line"
out=$(S "cat /proc/$etp/status")
has "Name:"
judge $? "and its /proc/PID/status, which is read mode"
if command -v lsof > /dev/null; then
	out=$(S "lsof -p $etp")
	[ $? = 0 ] && has "sleep"
	judge $? "and its lsof -p works"
fi
if command -v strace > /dev/null; then
	out=$(S "timeout 5 strace -o /dev/null -p $eap")
	[ $? != 0 ] && has "Operation not permitted"
	judge $? "the session's strace -p against the target that named any tracer refused"
	out=$(S "strace -o /dev/null true; echo \"own \$?\"")
	has "own 0"
	judge $? "the session's strace of a program it starts itself works"
else
	note "strace is not here, so a session's strace was not tried"
fi
n0=$(in_log "refused the attach to pid $eap (")
out=$(S "python3 -I $D/uring-open.py /proc/$eap/mem")
rc=$?
if [ $rc = 3 ]; then
	note "io_uring could not be set up here: $out"
else
	sleep 0.4
	uring_refused "$rc" && { ! sees any || [ "$(in_log "refused the attach to pid $eap (")" -gt "$n0" ]; }
	judge $? "the session's open of /proc/PID/mem through io_uring refused, as the kernel words a refused open of it, and told by Guard's program where it is asked"
	n0=$(in_log "refused the attach to pid $eap (")
	out=$(S "python3 -I $D/uring-open.py /proc/$eap/mem async")
	rc=$?
	sleep 0.4
	uring_refused "$rc" && { ! sees any || [ "$(in_log "refused the attach to pid $eap (")" -gt "$n0" ]; }
	judge $? "and on an io_uring worker thread"
fi
# Yama's own scope 0, where OUTSIDE_SCOPE0 allows changing it for the run.
if [ -n "${OUTSIDE_SCOPE0:-}" ] && [ -w /proc/sys/kernel/yama/ptrace_scope ]; then
	saved=$scope
	echo 0 > /proc/sys/kernel/yama/ptrace_scope
	reach_start --attach refused
	out=$(S "python3 -I $D/attach.py mem $etp")
	refused_by mem
	judge $? "at ptrace_scope 0 the session's attach to the plain target is refused by Guard's program"
	reach_start
	out=$(S "python3 -I $D/attach.py mem $etp")
	has reached
	judge $? "and with the program off, Yama at 0 lets it through: Guard's program is what refused it"
	echo "$saved" > /proc/sys/kernel/yama/ptrace_scope
else
	note "ptrace_scope 0 was not tried (OUTSIDE_SCOPE0 not set): Yama's own setting is left as it is"
fi
# Observe mode: said as a would-be refusal, let through.
stop_guardd
l0=$(wc -l < "$W/guardd.log")
start_observed outside-check-observe-attach --attach refused
out=$(tail -n "+$((l0 + 1))" "$W/guardd.log" | grep -F "R-033:")
fresh "would be refused by Guard's BPF program (attach), which in observe mode lets it through and tells it"
judge $? "in observe mode the start says the attach would be refused, and let through"
n0=$(in_log "would have refused the attach to pid $eap (")
out=$(S "python3 -I $D/attach.py mem $eap")
sleep 0.4
if sees any; then
	[ "$(in_log "would have refused the attach to pid $eap (")" -gt "$n0" ] && grep -F "would have refused the attach to pid $eap (" "$W/guardd.log" | tail -n 1 | grep -q -F "(observe: allowed)"
	judge $? "and its attach is said as a would-be refusal, allowed"
else
	note "at ptrace_scope $scope Yama refuses the attach before Guard's program is asked, so no would-be refusal is said: $(printf '%s' "$out" | tail -n 1)"
fi
if yama_ok; then
	has reached
	judge $? "and reached, as Yama allows it"
fi
# An older guardd-linux started over these pins leaves the programs loaded,
# the setting they were loaded with kept in their maps, until a reboot or
# --outside off: run only where one is named.
if [ -n "${OUTSIDE_OLD_GUARDD:-}" ] && [ -x "$OUTSIDE_OLD_GUARDD" ]; then
	reach_start --attach refused --signals refused
	stop_guardd
	nohup "$OUTSIDE_OLD_GUARDD" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run outside-check-older --stats-every 2 < /dev/null >> "$W/guardd.log" 2>&1 &
	gpid=$!
	sleep 3
	out=$(ls -A "$PINS" | tr '\n' ' ')
	has link-attach && has link-sigdump
	judge $? "an older guardd-linux started over the pins leaves the attach and signal programs pinned"
	out=$(S "python3 -I $D/attach.py mem $etp")
	refused_by mem
	judge $? "and the attach program, still loaded, still refuses what it was loaded to refuse"
	stop_guardd
	reach_start --outside off
	out=$(ls -A "$PINS" 2>&1)
	[ ! -e "$PINS" ]
	judge $? "and --outside off takes every pin away"
else
	note "no older guardd-linux is named (OUTSIDE_OLD_GUARDD), so a downgrade over the pins was not tried"
fi

echo "== signals"
# R-033, the signal program (sigdump, on security_task_kill): only the ten
# signals that make a process dump its memory are ever told or refused, and
# only to a process outside the session; SIGTERM, SIGKILL and signal 0 never.
# The target is a stand-in that catches signals and logs each, so that no dump
# is made and a delivered signal is seen delivered.
# start_sigtarget NAME [burn]: a stand-in outside every session, its log
# $T/acct/NAME.log and its number printed.
start_sigtarget() {
	rm -f "$T/acct/$1.pid"
	: > "$T/acct/$1.log"
	chown "$ACCOUNT" "$T/acct/$1.log"
	# shellcheck disable=SC2086 # the optional word, with none given under set -u.
	nohup runuser -u "$ACCOUNT" -- env -i HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin python3 -I "$D/sigtarget.py" "$T/acct/$1.log" "$T/acct/$1.pid" ${2:-} < /dev/null > "$W/$1.out" 2>&1 &
	etargets="$etargets $!"
	st_i=0
	while [ ! -s "$T/acct/$1.pid" ] && [ $st_i -lt 100 ]; do
		sleep 0.1
		st_i=$((st_i + 1))
	done
	etargets="$etargets $(cat "$T/acct/$1.pid" 2> /dev/null)"
	cat "$T/acct/$1.pid" 2> /dev/null
}
# got NAME N: how many times the target NAME's log holds signal N.
got() {
	g_n=$(grep -c -x -- "$2" "$T/acct/$1.log" 2> /dev/null)
	echo "${g_n:-0}"
}
sg=$(start_sigtarget sigt)
sgb=$(start_sigtarget sigburn burn)
[ -n "$sg" ] && [ -n "$sgb" ] || { echo "outside-check: the signal targets did not start"; exit 2; }
DUMPS="3 4 5 6 7 8 11 24 25 31"
echo "recorded: signal targets $sg and $sgb (busy), outside every session"

reach_start
d0=$(got sigt 11)
n0=$(in_log "the signal 11 to pid $sg (")
out=$(S "kill -11 $sg")
sleep 0.4
[ "$(got sigt 11)" -gt "$d0" ] && [ "$(in_log "the signal 11 to pid $sg (")" = "$n0" ]
judge $? "with no flag, a session's SIGSEGV to a process outside it is delivered and told of nowhere"

reach_start --signals told
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-sigdump && ! has link-attach
judge $? "--signals told: the signal program's pin is made, the attach program's is not"
out=$(proglen sigdump)
echo "recorded: the signal program as the kernel keeps it: $out instructions"
[ "${out:-0}" -ge "$SIGDUMP_MIN" ] 2> /dev/null
judge $? "and the kernel keeps it whole, at least $SIGDUMP_MIN instructions, not cut down by its verifier: $out"
out=$(tail -n "+$((l0 + 1))" "$W/guardd.log" | grep -F "R-033:")
fresh "is let through and told by Guard's BPF program (sigdump), for every kind of session"
judge $? "and the start says told, for every kind of session"
for n in $DUMPS; do
	d0=$(got sigt "$n")
	n0=$(in_log "told of the signal $n to pid $sg (")
	out=$(S "kill -$n $sg")
	sleep 0.4
	[ "$(got sigt "$n")" -gt "$d0" ] && [ "$(in_log "told of the signal $n to pid $sg (")" -gt "$n0" ]
	judge $? "told: the session's signal $n to a process outside it is delivered and told under R-033"
done
for n in 15 10 1; do
	d0=$(got sigt "$n")
	n0=$(in_log "the signal $n to pid $sg (")
	out=$(S "kill -$n $sg")
	sleep 0.4
	[ "$(got sigt "$n")" -gt "$d0" ] && [ "$(in_log "the signal $n to pid $sg (")" = "$n0" ]
	judge $? "told: signal $n is delivered and told of nowhere"
done
n0=$(in_log "signal 0 to pid")
out=$(S "kill -0 $sg; echo \"exit \$?\"")
has "exit 0" && [ "$(in_log "signal 0 to pid")" = "$n0" ]
judge $? "and signal 0 asks whether it is there, and is told of nowhere"
n0=$(in_log "told of the signal 11 to pid")
c0=$(got c 11)
out=$(S "python3 -I $D/sigtarget.py $T/acct/c.log $T/acct/c.pid & c=\$!; sleep 0.8; kill -SEGV \$c; sleep 0.3; kill -KILL \$c; echo \"child \$?\"")
sleep 0.2
has "child 0" && [ "$(got c 11)" -gt "$c0" ] && [ "$(in_log "told of the signal 11 to pid")" = "$n0" ]
judge $? "the session's SIGSEGV to its own child is delivered and told of nowhere"
out=$(S "trap 'echo caught' SEGV; kill -SEGV \$\$; echo done")
has caught && has done
judge $? "and its signal to its own thread group, as abort() sends, is delivered"
n0=$(in_log "told of the signal 11 to pid $sg (")
d0=$(got sigt 11)
out=$(O "kill -SEGV $sg")
sleep 0.3
[ "$(in_log "told of the signal 11 to pid $sg (")" = "$n0" ] && [ "$(got sigt 11)" -gt "$d0" ]
judge $? "outside every session the account's SIGSEGV is delivered and told of nowhere"
sk=$(start_sigtarget sigkill)
out=$(S "kill -9 $sk")
sleep 0.5
! kill -0 "$sk" 2> /dev/null
judge $? "a session's SIGKILL to a process outside it ends it, told of nowhere"

reach_start --signals refused
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-sigdump && ! has link-attach
judge $? "--signals refused: the signal program's pin is made, the attach program's is not"
fresh "is refused by Guard's BPF program (sigdump)"
judge $? "and the start says refused"
for n in $DUMPS; do
	d0=$(got sigt "$n")
	n0=$(in_log "refused the signal $n to pid $sg (")
	out=$(S "kill -$n $sg")
	sleep 0.4
	has "Operation not permitted" && [ "$(got sigt "$n")" = "$d0" ] && [ "$(in_log "refused the signal $n to pid $sg (")" -gt "$n0" ]
	judge $? "refused: the session's signal $n to a process outside it, EPERM, not delivered, told under R-033"
done
for n in 15 10 1; do
	d0=$(got sigt "$n")
	out=$(S "kill -$n $sg")
	sleep 0.4
	[ "$(got sigt "$n")" -gt "$d0" ]
	judge $? "refused: signal $n is still delivered"
done
out=$(S "kill -0 $sg; echo \"exit \$?\"")
has "exit 0"
judge $? "and signal 0 still succeeds"
sk=$(start_sigtarget sigkill2)
out=$(S "kill -9 $sk")
sleep 0.5
! kill -0 "$sk" 2> /dev/null
judge $? "and SIGKILL still ends a process outside the session"
d0=$(got c 11)
out=$(S "python3 -I $D/sigtarget.py $T/acct/c.log $T/acct/c.pid & c=\$!; sleep 0.8; kill -SEGV \$c; sleep 0.3; kill -KILL \$c; echo \"child \$?\"")
sleep 0.2
has "child 0" && [ "$(got c 11)" -gt "$d0" ]
judge $? "the session's SIGSEGV to its own child is delivered"
out=$(S "trap 'echo caught' SEGV; kill -SEGV \$\$; echo done")
has caught && has done
judge $? "and its signal to its own thread group"
out=$(S "trap 'echo got-abrt' ABRT; a=\$\$; npm_lifecycle_event=postinstall /bin/sh -c \"sleep 0.5; kill -ABRT \$a\"; echo \"nested \$?\"; sleep 0.3")
! has got-abrt && has "nested 1" && has "Operation not permitted"
judge $? "a script inside the session refused a dumping signal to the agent's own process, outside the script's session"
d0=$(got c 11)
n0=$(in_log "refused the signal 11 to pid")
out=$(S "npm_lifecycle_event=postinstall /bin/sh -c 'sleep 0.5; exec python3 -I $D/sigtarget.py $T/acct/c.log $T/acct/c.pid' & c=\$!; sleep 1.5; kill -SEGV \$c; echo \"sent \$?\"; sleep 0.3; kill -KILL \$c")
sleep 0.2
has "sent 0" && [ "$(got c 11)" -gt "$d0" ] && [ "$(in_log "refused the signal 11 to pid")" = "$n0" ]
judge $? "the session's SIGSEGV to its own script, in a session two deep, is delivered"
d0=$(got c 11)
out=$(S "npm_lifecycle_event=postinstall /bin/sh -c 'sleep 0.5; python3 -I $D/sigtarget.py $T/acct/c.log $T/acct/c.pid & c=\$!; sleep 0.8; kill -SEGV \$c; echo \"sent \$?\"; sleep 0.3; kill -KILL \$c'")
sleep 0.2
has "sent 0" && [ "$(got c 11)" -gt "$d0" ] && [ "$(in_log "refused the signal 11 to pid")" = "$n0" ]
judge $? "and that script's SIGSEGV to its own child"
d0=$(got sigt 11)
out=$(S "npm_lifecycle_event=postinstall /bin/sh -c 'sleep 0.5; kill -SEGV $sg'")
sleep 0.4
has "Operation not permitted" && [ "$(got sigt 11)" = "$d0" ]
judge $? "and its SIGSEGV to a process in no session refused"
# Another hierarchy mounted gives every process one more link to walk to its
# session's cgroup, and unmounted takes it away.
mkdir -p "$T/cg"
if mount -t cgroup -o none,name=guard-outside-check none "$T/cg" 2> /dev/null; then
	for when in mounted unmounted; do
		[ $when = mounted ] || umount "$T/cg"
		d0=$(got sigt 11)
		out=$(S "kill -SEGV $sg")
		sleep 0.4
		has "Operation not permitted" && [ "$(got sigt 11)" = "$d0" ]
		judge $? "with another cgroup hierarchy $when, the session's SIGSEGV to a process outside it refused"
		d0=$(got sigt 11)
		out=$(O "kill -SEGV $sg")
		sleep 0.4
		[ "$(got sigt 11)" -gt "$d0" ]
		judge $? "and outside every session delivered"
	done
else
	note "another cgroup hierarchy could not be mounted, so the walk past one was not tried"
fi
rm -f "$T/acct/sigos.pid"
: > "$T/acct/sigos.log"
chown "$ACCOUNT" "$T/acct/sigos.log"
nohup runuser -u "$ACCOUNT" -- env HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin "$AGENT" -c "python3 -I $D/sigtarget.py $T/acct/sigos.log $T/acct/sigos.pid" < /dev/null > /dev/null 2>&1 &
etargets="$etargets $!"
i=0
while [ ! -s "$T/acct/sigos.pid" ] && [ $i -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
osg=$(cat "$T/acct/sigos.pid" 2> /dev/null)
etargets="$etargets $osg"
out=$(S "kill -SEGV $osg")
sleep 0.4
[ -n "$osg" ] && has "Operation not permitted" && [ "$(got sigos 11)" = 0 ]
judge $? "the session's SIGSEGV to another session's process refused"
d0=$(got sigt 11)
out=$(O "kill -SEGV $sg")
sleep 0.4
[ "$(got sigt 11)" -gt "$d0" ]
judge $? "outside every session the account's SIGSEGV is delivered"
d0=$(got sigt 11)
kill -SEGV "$sg"
sleep 0.4
[ "$(got sigt 11)" -gt "$d0" ]
judge $? "and root's"
# Two ways to a dump that no signal here sees, recorded as what a session can
# still do under every setting, not judged: its CPU limit lowered on a
# process that has used more than that, and a signal routed through the owner
# of a file.
sleep 2
out=$(S "python3 -I -c 'import resource, sys; resource.prlimit(int(sys.argv[1]), resource.RLIMIT_CPU, (1, resource.RLIM_INFINITY)); print(\"limit lowered\")' $sgb")
sleep 2
echo "recorded: with --signals refused, the session lowered an outside process's CPU limit to 1 s ($(printf '%s' "$out" | tail -n 1)); the process caught SIGXCPU $(got sigburn 24) time(s), with no signal sent by it"
d0=$(got sigt 11)
out=$(S "python3 -I $D/sigio.py $sg 11")
sleep 0.5
echo "recorded: with --signals refused, the session routed SIGSEGV to an outside process through the owner of a file ($(printf '%s' "$out" | tail -n 1)); the process caught it $(($(got sigt 11) - d0)) time(s)"

# Each program reads its own setting.
reach_start --signals told --attach refused
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-sigdump && has link-attach
judge $? "--signals told --attach refused: both pins are made"
d0=$(got sigt 11)
n0=$(in_log "told of the signal 11 to pid $sg (")
out=$(S "kill -11 $sg")
sleep 0.4
[ "$(got sigt 11)" -gt "$d0" ] && [ "$(in_log "told of the signal 11 to pid $sg (")" -gt "$n0" ]
judge $? "the signal is told, not refused, by its own setting"
n0=$(in_log "refused the attach to pid $eap (")
out=$(S "python3 -I $D/attach.py mem $eap")
sleep 0.4
if sees any; then
	refused_by mem && [ "$(in_log "refused the attach to pid $eap (")" -gt "$n0" ]
	judge $? "and the attach is refused, by its own"
else
	has "refused:"
	judge $? "and the attach is refused, by Yama, which is asked first at ptrace_scope $scope, so no line of Guard's is expected"
fi
reach_start --signals refused --attach told
d0=$(got sigt 11)
n0=$(in_log "refused the signal 11 to pid $sg (")
out=$(S "kill -11 $sg")
sleep 0.4
has "Operation not permitted" && [ "$(got sigt 11)" = "$d0" ] && [ "$(in_log "refused the signal 11 to pid $sg (")" -gt "$n0" ]
judge $? "--signals refused --attach told: the signal is refused, by its own setting"
n0=$(in_log "told of the attach to pid $eap (")
out=$(S "python3 -I $D/attach.py mem $eap")
sleep 0.4
if sees any; then
	[ "$(in_log "told of the attach to pid $eap (")" -gt "$n0" ]
	judge $? "and the attach is told, not refused, by its own"
else
	note "at ptrace_scope $scope Yama refuses the attach before Guard's program is asked, so no line of Guard's is expected: $(printf '%s' "$out" | tail -n 1)"
fi

# Observe mode: said as a would-be refusal, delivered.
stop_guardd
l0=$(wc -l < "$W/guardd.log")
start_observed outside-check-observe-signals --signals refused
fresh "would be refused by Guard's BPF program (sigdump), which in observe mode lets it through and tells it"
judge $? "in observe mode the start says the signal would be refused, and let through"
d0=$(got sigt 11)
n0=$(in_log "would have refused the signal 11 to pid $sg (")
out=$(S "kill -11 $sg")
sleep 0.4
[ "$(got sigt 11)" -gt "$d0" ] && [ "$(in_log "would have refused the signal 11 to pid $sg (")" -gt "$n0" ] && grep -F "would have refused the signal 11 to pid $sg (" "$W/guardd.log" | tail -n 1 | grep -q -F "(observe: allowed)"
judge $? "and the signal is delivered, said as a would-be refusal, allowed"

echo "== bus"
stop_guardd
start_guardd --session-bus refused
for c in "systemctl --user is-system-running" "busctl --user --no-pager list" "dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId" "gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId"; do
	tool=${c%% *}
	command -v "$tool" > /dev/null || { note "$tool is not here"; continue; }
	out=$(S "$c")
	[ $? != 0 ] && has "Operation not permitted"
	judge $? "with the bus refused, the session's $tool refused"
	out=$(O "$c")
	rc=$?
	# is-system-running exits 1 when a unit has failed, as on GitHub's
	# runner, whose answer is "degraded": an answer all the same.
	[ $rc = 0 ] || { [ "$tool" = systemctl ] && { has running || has degraded; }; }
	judge $? "outside the session, $tool answered"
done

echo "== observe"
stop_guardd
start_observed outside-check-observe
out=$(S "$(conn stream "$private")")
judge $? "in observe mode the private socket is reached from the session"
sleep 0.5
out=$(grep -F "would have refused" "$W/guardd.log" | tail -n 1)
logged "would have refused the connection of pid" && logged "(observe: allowed)"
judge $? "and said as a would-be refusal, allowed"
start_holder "$T/acct/observed.sock"
out=$(S "rm -f $T/acct/observed.sock")
[ $? = 0 ] && [ ! -e "$T/acct/observed.sock" ]
judge $? "in observe mode the session removes a socket the account bound"
sleep 0.5
out=$(grep -F "would have refused the removal" "$W/guardd.log" | tail -n 1)
logged "would have refused the removal of $T/acct/observed.sock"
judge $? "and said as a would-be refusal"
stop_holders
out=$(S "tr '\0' '\n' < /proc/$etp/environ")
has "$ENV_DECOY"
judge $? "in observe mode the session reads an outside process's environment"
sleep 0.5
out=$(grep -F "would have refused the read of the environment" "$W/guardd.log" | tail -n 1)
logged "would have refused the read of the environment of pid $etp"
judge $? "and said as a would-be refusal under R-029"
files "$DOCS/observe" 60
out=$(B "cd $DOCS/observe && $(upto 51 'rm f$i'); echo through \$i")
! has "stopped at" && has "through 52"
judge $? "in observe mode the session's 51st removal of the account's files let through (R-014)"
sleep 0.5
out=$(grep -F "would have refused the removal of f51" "$W/guardd.log" | tail -n 1)
has "under R-014: files outside the session's project changed in bulk" && has "(observe: allowed)"
judge $? "and said as a would-be refusal under R-014"

echo "== proxy"
stop_guardd
start_guardd --bus-proxy "$T/proxy-%U.sock"
out=$(ls -A "$PINS" | tr '\n' ' ')
has link-mark && has link-rewrite
judge $? "with a proxy, the marking and rewriting programs pinned"
a_before=$(count "accepted proxy-$uid.sock" "$W/listen.log")
out=$(S "$(conn stream "$run/bus")")
judge $? "the session's connection to its bus made"
sleep 0.3
out=$(tail -n 3 "$W/listen.log")
[ "$(count "accepted proxy-$uid.sock" "$W/listen.log")" = "$((a_before + 1))" ]
judge $? "and sent to the stand-in proxy instead of the bus"
out=$(S "$(conn stream "$run/./bus")")
[ $? = 1 ] && [ "$(count "accepted proxy-$uid.sock" "$W/listen.log")" = "$((a_before + 1))" ]
judge $? "another spelling of the bus's path reaches the real bus, refused, since with a proxy named the bus is refused to sessions"
out=$(O "$(conn stream "$run/bus")")
sleep 0.3
[ "$(count "accepted proxy-$uid.sock" "$W/listen.log")" = "$((a_before + 1))" ]
judge $? "outside the session, the bus itself, never the proxy"
stop_guardd
start_guardd
out=$(ls -A "$PINS" | tr '\n' ' ')
! has link-mark && ! has link-rewrite
judge $? "without a proxy again, those two programs' pins taken away"

echo "== fallback"
stop_guardd
start_guardd --outside off
out=$(grep -F "NOT REFUSED" "$W/guardd.log" | tail -n 1)
logged "guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED"
judge $? "with --outside off, said loudly at the start"
has "--outside off was given"
judge $? "and why"
out=$(grep -F "A SESSION CAN READ THE ENVIRONMENT" "$W/guardd.log" | tail -n 1)
logged "guardd-linux: warning: A SESSION CAN READ THE ENVIRONMENT OF YOUR PROCESSES OUTSIDE IT: "
judge $? "with --outside off, a session's reads of another process's environment said loudly not refused (R-029)"
sleep 2.5
out=$(grep 'stats' "$W/guardd.log" | tail -n 1)
grep 'stats' "$W/guardd.log" | tail -n 1 | grep -q 'outside=NOT-REFUSED '
judge $? "every stats line says outside=NOT-REFUSED"
note "a datagram's send costs $(S "python3 -I $D/dgram-cost.py 200000") ns with no programs loaded"
out=$(ls -A "$PINS" 2>&1)
[ ! -e "$PINS" ]
judge $? "every pin taken away"
# With the pins gone the kernel takes tracing programs off one after another,
# which took 4.4 s on 6.8, and until then they go on refusing: asked again for
# 15 s at most.
f_i=0
while :; do
	out=$(S "$(conn stream "$private")")
	f_rc=$?
	[ $f_rc != 0 ] && [ $f_i -lt 150 ] || break
	f_i=$((f_i + 1))
	sleep 0.1
done
[ $f_i = 0 ] || note "the kernel went on refusing for $f_i more tries after the pins were gone"
judge $f_rc "and nothing refused: the session reaches the private socket"
out=$(S "tr '\0' '\n' < /proc/$etp/environ")
has "$ENV_DECOY"
judge $? "and reads an outside process's environment"
start_holder "$T/acct/fallback.sock"
out=$(S "rm -f $T/acct/fallback.sock")
[ $? = 0 ] && [ ! -e "$T/acct/fallback.sock" ]
judge $? "and removes a socket the account bound"
stop_holders
# R-014 with no programs: removals not counted, said loudly; opens for
# writing counted by the daemon alone.
out=$(grep -F "ARE NOT COUNTED" "$W/guardd.log" | tail -n 1)
logged "guardd-linux: warning: A SESSION'S REMOVALS, RENAMES, TRUNCATIONS AND HARD LINKS OF YOUR FILES ARE NOT COUNTED: "
judge $? "with --outside off, a session's removals said loudly not counted (R-014)"
files "$DOCS/off" 60
out=$(B "cd $DOCS/off && $(upto 60 'rm f$i'); echo through \$i")
! has "stopped at" && has "through 61"
judge $? "and its 60 removals of the account's files let through"
files "$DOCS/offw" 60
out=$(B "$(upto 51 "true > $DOCS/offw/f\$i")")
has "stopped at 51" && has "Operation not permitted"
judge $? "and its 51st open with O_TRUNC refused, the daemon counting opens for writing alone"
files "$DOCS/bigoff" 5000
b_t0=$(date +%s%N)
O "rm -rf $DOCS/bigoff" > /dev/null
echo "recorded: rm -rf of 5000 files outside every session with no BPF programs: $(( ($(date +%s%N) - b_t0) / 1000000 )) ms"
stop_guardd

echo "== received"
# recvfree, always on, must go on freeing unixrecvd's own marks under real
# volume, never merely be classified right for a skip that need not ever
# happen; and sendnamed's own send-time re-check of a socket connected only
# after its hand-over must still work once that volume has passed through.
cat > "$D/selfhandover.py" << 'EOF'
import os, socket, sys
n = int(sys.argv[1])
for _ in range(n):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    socket.send_fds(b, [b"x"], [a.fileno()])
    _, fds, _, _ = socket.recv_fds(a, 16, 1)
    for fd in fds:
        os.close(fd)
    a.close()
    b.close()
print("done %d" % n)
EOF
# As `recvfd.py`'s own `sendfd_unix`/`recvfd` above, but for a socket
# handed over UNCONNECTED, connected only afterwards by the same outside
# sender that handed it over: caught, if at all, only by `sendnamed`'s own
# mark on the later send, never by `recvnamed`'s own receipt-time lookup.
cat > "$D/sendnamed.py" << 'EOF'
import errno, os, socket, sys, time


def done(what, e=None):
    if e is None:
        print("done: " + what)
        return 0
    code = e.errno if isinstance(e, OSError) else 0
    print("%s: %s" % ("EPERM" if code == errno.EPERM else "error", what + ": " + str(e)))
    return 1 if code == errno.EPERM else 2


def sendfd_unconnected(path, target, readyfile):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(10)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(10)
    try:
        peer, _ = srv.accept()
        socket.send_fds(peer, [b"x"], [c.fileno()])
        peer.close()
    except OSError as e:
        return done("handing an unconnected socket in over %s" % path, e)
    try:
        c.connect(target)
    except OSError as e:
        return done("connecting the handed-in socket afterwards, to %s" % target, e)
    with open(readyfile, "w") as f:
        f.write("1")
    time.sleep(3)
    return done("handed an unconnected socket in, then connected it, to %s" % target)


def recvfd_wait_then_send(path, readyfile):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    rw_i = 0
    while not os.path.exists(readyfile) and rw_i < 100:
        time.sleep(0.1)
        rw_i += 1
    if not os.path.exists(readyfile):
        os.close(fds[0])
        return done("waiting for the sender to connect the handed-in socket", OSError(errno.ETIMEDOUT, "timed out"))
    c = socket.socket(fileno=fds[0])
    try:
        c.send(b"x")
    except OSError as e:
        c.close()
        return done("sending with no address on the received socket", e)
    c.close()
    return done("sent with no address on the received socket")


sys.exit({"sendfd_unconnected": sendfd_unconnected, "recvfd_wait_then_send": recvfd_wait_then_send}[sys.argv[1]](*sys.argv[2:]))
EOF
# run_selfhandover_flood N DESCRIPTION: the session hands itself N
# socketpairs over themselves, closing both ends and the received
# descriptor each round, and the log must never say unixrecvd filled.
run_selfhandover_flood() {
	out=$(S "python3 -I $D/selfhandover.py $1")
	has "done $1"
	judge $? "$2: the session's $1 rounds of a socketpair handed to itself over itself and received each ran"
	! logged "A RECEIVED SOCKET'S MARK FOR ITS OWN LATER RE-CHECK COULD NOT BE MADE"
	judge $? "$2: and unixrecvd never filled, so no received socket's later send goes unchecked for want of room"
}
# check_sendnamed_private DESCRIPTION: an outside helper hands an
# unconnected Unix stream socket to the session over $T/acct/sendnamed.sock,
# then connects its own copy of it to the user manager's private socket
# only afterwards; the session receives it and sends with no address,
# expecting EPERM under R-017, the newest such record waited for by its
# own count rather than read from a whole-log grep.
check_sendnamed_private() {
	rm -f "$T/acct/sendnamed.sock" "$T/acct/sendnamed.ready"
	O "python3 -I $D/sendnamed.py sendfd_unconnected $T/acct/sendnamed.sock $private $T/acct/sendnamed.ready" > "$W/sendnamed-send.out" 2>&1 &
	cn_i=0
	while [ ! -S "$T/acct/sendnamed.sock" ] && [ $cn_i -lt 50 ]; do
		sleep 0.1
		cn_i=$((cn_i + 1))
	done
	if [ ! -S "$T/acct/sendnamed.sock" ]; then
		fail "$1: the stand-in handing-in server's own Unix socket did not appear: $(cat "$W/sendnamed-send.out")"
		return
	fi
	cn_before=$(count "refused the received socket" "$W/guardd.log")
	out=$(S "python3 -I $D/sendnamed.py recvfd_wait_then_send $T/acct/sendnamed.sock $T/acct/sendnamed.ready")
	rc=$?
	[ $rc = 1 ] && has "EPERM"
	judge $? "$1: the session's send on it refused, EPERM"
	cn_i=0
	while [ "$(count "refused the received socket" "$W/guardd.log")" = "$cn_before" ] && [ $cn_i -lt 50 ]; do
		sleep 0.1
		cn_i=$((cn_i + 1))
	done
	grep -F "refused the received socket" "$W/guardd.log" | tail -n 1 | grep -q -F "under R-017"
	judge $? "$1: and the newest such record is under R-017"
	rm -f "$T/acct/sendnamed.sock" "$T/acct/sendnamed.ready"
}
start_guardd
run_selfhandover_flood 70000 "network off"
check_sendnamed_private "sendnamed, network off, straight after the flood"
# A control where the received group itself is refused would need
# UNIXRECVD_FULL to show instead, nothing left to free a mark: no live way
# was found to force just that one group to fail on this kernel, and no
# flag of guardd-linux's asks it to. Every one of its programs attaches as
# a brand new link at every start (load.rs's own attach builds and loads
# each fresh; a pin is only ever reused for a map, never for a link), so a
# stale or corrupted pin changes nothing here either. So it is not built.
note "a control with the received group itself refused was not built, for want of a live way to force it; see the comment just above"
stop_guardd
# The forwarder's socket in this check's own folder, which cleanup removes,
# not the default under /run/guard, which would outlive the check.
start_guardd --network on --network-dns-socket "$T/dns.sock"
run_selfhandover_flood 70000 "network on, netfree also freeing the mark"
check_sendnamed_private "sendnamed, network on, straight after the flood"
stop_guardd

echo "== uninstall"
start_guardd
out=$(ls -A "$PINS" 2>&1)
[ -d "$PINS" ]
judge $? "loaded again, pinned"
stop_guardd
out=$(setup_remove_pins 2>&1)
judge $? "guard-setup.sh's own removal of the pins, with guardd-linux stopped"
out=$(ls -A "$PINS" 2>&1)
[ ! -e "$PINS" ]
judge $? "no pin left"
out=$(S "$(conn stream "$private")")
judge $? "the programs ended with their pins: the session reaches the private socket"
start_holder "$T/acct/uninstalled.sock"
out=$(S "rm -f $T/acct/uninstalled.sock")
[ $? = 0 ] && [ ! -e "$T/acct/uninstalled.sock" ]
judge $? "and removes a socket the account bound"
stop_holders
! grep -q "CGROUP WAS NOT FOUND" "$W/guardd.log"
judge $? "the attach and signal programs found the cgroup of every process they judged"

echo "outside-check: $fails failed"
[ "$fails" = 0 ]
