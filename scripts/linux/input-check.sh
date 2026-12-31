#!/bin/sh
# What a session's connection to a display, audio or accessibility server is
# judged as on Linux (R-035), checked as root inside the Ubuntu VM
# linux-spike, never on a physical machine, with guardd-linux and guard built
# at $SRC/target/release. The VM has no desktop, so each server is a stand-in
# listener a process outside every session holds, at a name a real desktop's
# server is held to bind (the X server's in a folder .X11-unix, and beside it
# the abstract name that libxcb connects to first, a Wayland compositor's and
# PipeWire's in an account's runtime folder, PulseAudio's native socket in a
# folder pulse, the accessibility bus's in a folder at-spi), as the gpg-agent
# stand-ins are; what a real desktop binds is
# unverified, and scripts/linux/input-probe.sh records it where a server
# is installed. It installs Guard with packaging/linux/guard-setup.sh, without
# the SSH agent or the git helper, once for each setting, and acts as one
# disposable account it makes and deletes, ginput1, whose stand-in agent is a
# copy of Ubuntu's env where Claude Code's root rule looks. It stops, before
# anything is changed and before its clean-up is armed, unless the machine
# holds the marker scripts/vm/start-contained.sh leaves, is a virtual machine
# (not a container) and cannot reach its host. It checks:
#   - before anything is judged, that the daemon under test is this tree's own
#     build and serves: its help names --input, the installed file and the
#     running process have the tree's SHA-256, and its report socket answers;
#     else the run stops, loudly;
#   - told, the default: the unit gives no --input, status and guard coverage
#     say told; each of the seven names (X's path and its abstract name,
#     Wayland, PipeWire's socket and its manager's, PulseAudio's, the
#     accessibility bus's) connected to from the
#     agent's session is told under R-035, a record of would log, and let
#     through, and the developer's own connection to it is let through and
#     leaves no record; a lookalike of each (a name with more after it, a
#     lock file, a folder that is not the one) is no server's, so none is told;
#     a listener the session itself made, at an X name, is not told, only
#     what a process outside every session holds being named;
#   - refused, with --input refused: the same names refused to the session
#     (its connection fails, a record of would deny), the developer's own let
#     through, the lookalikes let through, guard coverage saying enforced in
#     part;
#   - off, with --input off: none told or refused, coverage saying off;
#   - uninstall leaving the unit and its record gone.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last lines say the counts and the verdict by the
# floor.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64. outside-check.sh runs beside it at its own
# floor.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-input-check}
PROGRAMS=/opt/guard-input-check-programs
W=/tmp/guard-input-check-work
S=/tmp/guard-input-check-share
AGENT=.local/share/claude/versions/9.9.9-guard-input-check
# PROVISIONAL: the passing cases a whole run has, counted by hand from the
# cases below and confirmed on kernel 7.0 alone: the told arm's 25 (the install, the
# unit, status, coverage, seven names told and seven controls, six
# lookalikes, the session's own listener), the refused arm's 22 (the install,
# coverage, seven names refused and seven controls, six lookalikes), the off
# arm's 3 (the install, coverage, the seven let through) and the uninstall's
# 1, 51. After the first passing run on 7.0 and on 6.8 it is set to the cases
# that run passed.
FLOOR=51
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

# The machine is judged before the traps that clean up are armed, so that one
# that is refused is left as it was found.
[ "$(id -u)" = 0 ] || {
	echo "FAIL: this runs as root, inside the VM"
	exit 1
}
assert_contained

installed=no
x11_made=no
# Every path the check makes outside its own folders: the stand-in X servers'
# sockets, the lookalike in /tmp, the runtime folder of the account, and the
# folder for X sockets where this made it.
clean() {
	pkill -9 -u ginput1 2> /dev/null
	sleep 1
	id ginput1 > /dev/null 2>&1 && userdel -r ginput1 > /dev/null 2>&1
	rm -rf "$W" "$S" /tmp/.X11-unix/X97 /tmp/.X11-unix/X97x /tmp/.X11-unix/X96 /tmp/wayland-97
	[ "$x11_made" = yes ] && rmdir /tmp/.X11-unix 2> /dev/null
	# The account's runtime folder, only where its number is a whole number
	# of an account made here: never a folder above it.
	case $UID1 in
	'' | *[!0-9]*) ;;
	*) [ "$UID1" -ge 1000 ] && rm -rf "/run/user/$UID1" ;;
	esac
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
UID1=
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -d -m 0700 -o root -g root "$W"
useradd -m -s /bin/bash ginput1 || {
	echo "FAIL: cannot make ginput1"
	exit 1
}
UID1=$(id -u ginput1)
RUN="/run/user/$UID1"
install -d -m 0755 -o ginput1 -g ginput1 /home/ginput1/.local /home/ginput1/.local/share /home/ginput1/.local/share/claude /home/ginput1/.local/share/claude/versions
install -m 0755 -o ginput1 -g ginput1 /usr/bin/env "/home/ginput1/$AGENT"
install -d -m 0700 -o ginput1 -g ginput1 "$RUN" "$RUN/pulse" "$RUN/at-spi"
[ -d /tmp/.X11-unix ] || x11_made=yes
mkdir -p /tmp/.X11-unix
chmod 1777 /tmp/.X11-unix
install -d -m 0755 -o ginput1 -g ginput1 "$S"
cat > "$S/listener.py" << 'EOF'
import os, socket, sys, time
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX)
if path.startswith("@"):
    # An abstract name: the kernel's NUL byte for the @, no file.
    path = "\0" + path[1:]
else:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
s.bind(path)
s.listen(16)
print("listening", flush=True)
while True:
    c, _ = s.accept()
    c.close()
EOF
cat > "$S/connect.py" << 'EOF'
import socket, sys
s = socket.socket(socket.AF_UNIX)
path = sys.argv[1]
if path.startswith("@"):
    path = "\0" + path[1:]
try:
    s.connect(path)
except OSError as e:
    print("connect failed", e.errno, flush=True)
    sys.exit(1)
print("connected", flush=True)
EOF
chmod 0644 "$S/listener.py" "$S/connect.py"
# The names a server is held to bind, and a lookalike of each.
X=/tmp/.X11-unix/X97
XA=@/tmp/.X11-unix/X95
WL="$RUN/wayland-97"
PW="$RUN/pipewire-97"
PWM="$RUN/pipewire-97-manager"
PA="$RUN/pulse/native"
AT="$RUN/at-spi/bus_97"
NAMES="$X $XA $WL $PW $PWM $PA $AT"
L1=/tmp/.X11-unix/X97x
L2="$RUN/wayland-97.lock"
L3=/tmp/wayland-97
L4="$RUN/pulse/native2"
L5="$RUN/at-spi/bus2"
L6=@/tmp/.X11-unix/X95x
LOOKALIKES="$L1 $L2 $L3 $L4 $L5 $L6"
# rp NAME: the filter that names it in a record: a path by its bytes, an
# abstract name, which the record spells with its NUL first, by what follows.
rp() {
	case $1 in
	@*) echo "pathhas=${1#@}" ;;
	*) echo "path=$1" ;;
	esac
}
# agent COMMAND: COMMAND run by sh in a stand-in agent's session of ginput1.
agent() { as_user ginput1 "/home/ginput1/$AGENT" sh -c "$1"; }
# connect_as WHO NAME: a connection to NAME, WHO being agent or developer; the
# program's own output and its exit status.
connect_as() {
	case $1 in
	agent) agent "python3 -I $S/connect.py $2; echo exit \$?" ;;
	*) as_user ginput1 sh -c "python3 -I $S/connect.py $2; echo exit \$?" ;;
	esac
}
# Listeners held by a process outside every session, as ginput1.
start_listeners() {
	sl_k=0
	for n in "$@"; do
		sl_k=$((sl_k + 1))
		as_user ginput1 sh -c "exec python3 -I '$S/listener.py' '$n' > '$S/ready.$sl_k' 2>&1" &
	done
	sl_i=0
	while [ "$sl_i" -lt 50 ]; do
		sl_all=yes
		sl_k=0
		for n in "$@"; do
			sl_k=$((sl_k + 1))
			grep -q listening "$S/ready.$sl_k" 2> /dev/null || sl_all=no
		done
		[ "$sl_all" = yes ] && return 0
		sleep 0.1
		sl_i=$((sl_i + 1))
	done
	return 1
}
# settled NAME VERDICT: the daemon's names have reached NAME: a session's
# connection to it is judged, which the tables, read every five seconds,
# take a moment to do after the daemon starts or a listener is made.
settled() {
	st_i=0
	while [ "$st_i" -lt 40 ]; do
		st_from=$(lines)
		connect_as agent "$1" > /dev/null 2>&1
		if wait_records "$st_from" 1 rule=R-035 "$(rp "$1")" 2> /dev/null; then
			return 0
		fi
		sleep 1
		st_i=$((st_i + 1))
	done
	return 1
}

echo "recorded: kernel $(uname -r)"
if ! start_listeners $NAMES $LOOKALIKES; then
	echo "FAIL: the stand-in listeners did not all come up"
	exit 1
fi

# ---- told, the default ----
installed=yes
if install_as told && wait_serving; then
	ok "told: installed with no --input, the default"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
	exit 1
fi
assert_fresh --input
if ! grep -q -- '--input' "/etc/systemd/system/$UNIT"; then ok "told: the unit gives no --input, its default"; else bad "told: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
if grep -q '^input: told, so a session' "$OUT/status-told.txt"; then ok "told: guard-setup status says told"; else bad "told: status: $(grep '^input' "$OUT/status-told.txt")"; fi
as_user ginput1 "$GUARD" coverage > "$OUT/coverage-told.txt" 2>&1
if grep -q 'Told, not refused (R-035)' "$OUT/coverage-told.txt"; then ok "told: guard coverage's row says told, not refused, under R-035"; else bad "told: coverage: $(grep 'R-035' "$OUT/coverage-told.txt" | head -n 2)"; fi
# The names are in the daemon's maps before the first name is judged.
settled "$X" || echo "recorded: the first name was not told within 40 s, so what follows may fail for that"
for n in $NAMES; do
	from=$(lines)
	out=$(connect_as agent "$n")
	if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-035 would=log sent=allow kind=claude_code "$(rp "$n")"; then
		ok "told: a session's connection to $n is let through and told under R-035"
	else
		bad "told: a session's connection to $n: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-035 "$(rp "$n")") record(s)"
	fi
	from=$(lines)
	out=$(connect_as developer "$n")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" "$(rp "$n")")" = 0 ]; then
		ok "told: the developer's own connection to $n, the control, is let through and leaves no record"
	else
		bad "told: the developer's connection to $n: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" "$(rp "$n")") record(s)"
	fi
done
for n in $LOOKALIKES; do
	from=$(lines)
	out=$(connect_as agent "$n")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-035 "$(rp "$n")")" = 0 ]; then
		ok "told: a session's connection to $n, a lookalike, is no server's and is not told"
	else
		bad "told: a session's connection to the lookalike $n: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-035 "$(rp "$n")") record(s)"
	fi
done
# A listener the session made itself, at a name of a server's.
from=$(lines)
agent "python3 -I $S/listener.py /tmp/.X11-unix/X96 > /dev/null 2>&1 & sleep 8; python3 -I $S/connect.py /tmp/.X11-unix/X96" > "$OUT/own-listener.out" 2>&1
sleep 1
if grep -q connected "$OUT/own-listener.out" && [ "$(records "$from" rule=R-035 path=/tmp/.X11-unix/X96)" = 0 ]; then
	ok "told: a listener the session made itself, at an X name, is not named: only what a process outside every session holds is"
else
	bad "told: the session's own listener: $(tr '\n' ' ' < "$OUT/own-listener.out"), $(records "$from" rule=R-035 path=/tmp/.X11-unix/X96) record(s)"
fi

# ---- refused, with --input refused ----
installed=yes
if install_as refused --input refused && wait_serving; then
	ok "refused: installed with --input refused"
else
	bad "refused: install: $(tail -n 3 "$OUT/install-refused.log")"
	exit 1
fi
assert_fresh --input
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-refused.txt" 2>&1
as_user ginput1 "$GUARD" coverage > "$OUT/coverage-refused.txt" 2>&1
if grep -q 'Enforced in part (R-035)' "$OUT/coverage-refused.txt"; then ok "refused: guard coverage's row says enforced in part under R-035"; else bad "refused: coverage: $(grep 'R-035' "$OUT/coverage-refused.txt" | head -n 2)"; fi
# The names reach the programs refused within a tick.
i=0
while [ "$i" -lt 40 ]; do
	from=$(lines)
	connect_as agent "$X" > /dev/null 2>&1
	wait_records "$from" 1 rule=R-035 would=deny "path=$X" && break
	sleep 1
	i=$((i + 1))
done
for n in $NAMES; do
	from=$(lines)
	out=$(connect_as agent "$n")
	if [ "$(exit_of "$out")" != 0 ] && wait_records "$from" 1 rule=R-035 would=deny sent=deny kind=claude_code "$(rp "$n")"; then
		ok "refused: a session's connection to $n is refused and recorded under R-035"
	else
		bad "refused: a session's connection to $n: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-035 would=deny "$(rp "$n")") record(s)"
	fi
	from=$(lines)
	out=$(connect_as developer "$n")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" "$(rp "$n")")" = 0 ]; then
		ok "refused: the developer's own connection to $n, the control, is let through and leaves no record"
	else
		bad "refused: the developer's connection to $n: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
done
for n in $LOOKALIKES; do
	out=$(connect_as agent "$n")
	if [ "$(exit_of "$out")" = 0 ]; then
		ok "refused: a session's connection to the lookalike $n is let through"
	else
		bad "refused: a session's connection to the lookalike $n: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
done

# ---- off, with --input off ----
installed=yes
if install_as off --input off && wait_serving; then
	ok "off: installed with --input off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
	exit 1
fi
assert_fresh --input
as_user ginput1 "$GUARD" coverage > "$OUT/coverage-off.txt" 2>&1
if grep -q 'Off (R-035): --input off was given' "$OUT/coverage-off.txt"; then ok "off: guard coverage's row says off under R-035"; else bad "off: coverage: $(grep 'R-035' "$OUT/coverage-off.txt" | head -n 2)"; fi
sleep 7
from=$(lines)
alln=0
count=0
for n in $NAMES; do
	count=$((count + 1))
	out=$(connect_as agent "$n")
	[ "$(exit_of "$out")" = 0 ] && alln=$((alln + 1))
done
sleep 1
if [ "$alln" = "$count" ] && [ "$(records "$from" rule=R-035)" = 0 ]; then
	ok "off: a session's connection to each of the $count names is let through and leaves no record under R-035"
else
	bad "off: $alln of $count let through, $(records "$from" rule=R-035) record(s) under R-035"
fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -f /etc/guard-linux/setup.conf ] && [ ! -e "/etc/systemd/system/$UNIT" ]; then ok "uninstall left no record and no unit"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
