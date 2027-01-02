#!/bin/sh
# R-047 on Linux: a session from outside asking, by what it does, for the
# kernel to load a module, by guardd-linux's --module-loads. Runs as root
# inside the Ubuntu VM linux-spike, never on a physical machine, with
# guardd-linux built at $SRC/target/release. It starts the daemon itself,
# with its own run name, and never touches an installed Guard. It stops,
# before anything is changed, unless the machine holds the marker
# scripts/vm/start-contained.sh leaves, is a virtual machine and cannot reach
# its host.
#
# The requests are ordinary ones for a feature whose module is not loaded: a
# socket of a rare family, and the open of a device node whose driver is not
# there, a node the check makes in /dev and takes away. Which of a few is used
# is picked at the start, with Guard absent: its module is not in the list of
# modules, the request brings it there, and it can be taken out again.
# Nothing is sent to what is loaded, and each module is unloaded after its
# case. A disposable account, gkp1, is made and deleted.
#
# Where a request comes from: a stand-in listener's child, a server on the
# VM's own address; a loopback SSH login; a stand-in content handler's child,
# flock's; a package script; and a package script inside each of the first
# three. Left alone: the account and root outside every session, and a
# stand-in coding agent, a copy of dash where the agent's root rule looks.
#
# It checks:
#   - the control, with Guard absent: each of the two requests loads its
#     module, by the list before and after, and the module unloads;
#   - told: the start's line, in which form the kernel took the program (BPF
#     LSM or tracing, recorded) and its pin; each request let through, its
#     module loaded and one record under R-047 naming it; the device node's
#     too, which is no socket;
#   - refused: each request fails, its module is not loaded, and the record
#     says so; those left alone load theirs with no record; and a listener's
#     child has the feature whose module is loaded already;
#   - the daemon killed: its program stays and refuses a session that was
#     there before;
#   - an upgrade over an older daemon's pins, where OLD_GUARDD names an older
#     build: a session that began under the older daemon is refused by the
#     newer one. Without one the upgrade is not run;
#   - off, as by default: the start says so, no pin, no record, the module
#     loaded;
#   - the conflict: --outside off with the setting is refused at the start;
#   - what is left: neither module loaded.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last lines say the counts and the verdict by the
# floor. Written to fail against the build before, which refuses
# --module-loads as an option it does not know, so the first start stops the
# check.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-kernel-parts-check}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
OLD_GUARDD=${OLD_GUARDD:-}
D=/opt/guard-kernel-parts-check
W=$D/work
AGENT=$D/agent
PINS=/sys/fs/bpf/guard-linux
MODS=/proc/modules
NODE=/dev/guard-kernel-parts-check
FLOCK=/usr/bin/flock
U=gkp1
# The cases of a whole run: the address, the control's 2, told's 19,
# refused's 21, the killed daemon's 2, off's 3, the conflict and what is left.
# The upgrade's 2, run only with an older build, are not in it.
FLOOR=50
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
	echo "FAIL: kernel-parts-check runs as root inside the Linux VM"
	exit 2
}
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"
DLOG=$D/log/decisions.jsonl
LOG=$OUT/guardd-none.log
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
# none_there: none of what this check makes, and takes away at its end, is
# here before it.
none_there() {
	for nt_p in "$D" "$NODE"; do
		if [ -e "$nt_p" ] || [ -L "$nt_p" ]; then
			echo "FAIL: $nt_p is here already, another's; this check removes only what it makes"
			return 1
		fi
	done
	if id "$U" > /dev/null 2>&1; then
		echo "FAIL: the account $U is here already, another's; this check removes only what it makes"
		return 1
	fi
}
none_there || exit 2
assert_contained

gpid=""
server=""
held=""
ssh_started=no
module=""
mod_f=""
mod_n=""
daemon_said() { grep -q -F -- "$1" "$LOG"; }
loaded() {
	grep -q "^$1 " "$MODS"
}
# unload MODULE: taken out, waited for while what asked for it lets go.
unload() {
	ul_i=0
	while loaded "$1" && [ "$ul_i" -lt 50 ]; do
		modprobe -r "$1" 2> /dev/null
		sleep 0.1
		ul_i=$((ul_i + 1))
	done
	! loaded "$1"
}
stop_guardd() {
	[ -n "$gpid" ] || return 0
	kill -TERM "$gpid" 2> /dev/null
	s_i=0
	while kill -0 "$gpid" 2> /dev/null && [ "$s_i" -lt 100 ]; do
		sleep 0.1
		s_i=$((s_i + 1))
	done
	kill -KILL "$gpid" 2> /dev/null
	wait "$gpid" 2> /dev/null
	gpid=""
}
remove_guard_pins() {
	[ -d "$PINS" ] || return 0
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	) > /dev/null 2>&1 || echo "kernel-parts-check: $PINS could not be removed"
}
on_exit() {
	[ -z "$held" ] || kill "$held" 2> /dev/null
	[ -z "$server" ] || kill "$server" 2> /dev/null
	stop_guardd
	remove_guard_pins
	if id "$U" > /dev/null 2>&1; then
		loginctl terminate-user "$U" 2> /dev/null
		pkill -KILL -u "$U" 2> /dev/null
		sleep 1
		userdel -r "$U" > /dev/null 2>&1
	fi
	rm -f "$NODE"
	[ -z "$module" ] || unload "$module"
	[ -z "$mod_f" ] || unload "$mod_f"
	[ -z "$mod_n" ] || unload "$mod_n"
	[ "$ssh_started" != yes ] || systemctl stop ssh.service 2> /dev/null
	rm -rf "${D:?}"
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# start ARM PROGRAM [OPTION...]: PROGRAM, a guardd-linux, with every kind of
# session from outside on, its words in a log of ARM's own; its start line
# waited for, and the stand-in listener's mark.
start() {
	LOG=$OUT/guardd-$1.log
	g_prog=$2
	shift 2
	nohup "$g_prog" --enforce --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --run kernel-parts-check \
		--remote-sessions told --exposed-sessions told --content-sessions told --handler "browser=own:$FLOCK" \
		--held-file "$W/held-files" --decision-log "$DLOG" --stats-every 2 "$@" < /dev/null > "$LOG" 2>&1 &
	gpid=$!
	g_i=0
	while [ "$g_i" -lt 600 ] && kill -0 "$gpid" 2> /dev/null; do
		if daemon_said 'guardd-linux: started in' && grep -F "exposed: pid $server (" "$LOG" | grep -q -F ") marked "; then
			sleep 0.5
			return 0
		fi
		sleep 0.1
		g_i=$((g_i + 1))
	done
	stop "guardd-linux did not start, or did not mark the stand-in listener, with $*: $(tail -n 4 "$LOG" | tr '\n' ' ')"
}

# run_from SOURCE COMMAND: COMMAND, a line of sh, from SOURCE.
PACKAGE="env npm_lifecycle_event=install"
run_from() {
	case $1 in
	listener) python3 -I "$W/ask.py" "$ADDR" "$PORT" "$2" ;;
	listener-script) python3 -I "$W/ask.py" "$ADDR" "$PORT" "$PACKAGE $2" ;;
	# shellcheck disable=SC2086 # the options are words.
	login) timeout 90 ssh $SSH_O "$U@127.0.0.1" "$2" ;;
	# shellcheck disable=SC2086
	login-script) timeout 90 ssh $SSH_O "$U@127.0.0.1" "$PACKAGE $2" ;;
	handler) as_user "$U" "$FLOCK" "/home/$U" /bin/sh -c "$2" ;;
	handler-script) as_user "$U" "$FLOCK" "/home/$U" /bin/sh -c "$PACKAGE $2" ;;
	script) as_user "$U" /bin/sh -c "$PACKAGE $2" ;;
	account) as_user "$U" /bin/sh -c "$2" ;;
	root) /bin/sh -c "$2" ;;
	agent) as_user "$U" "$AGENT" -c "$2" ;;
	esac < /dev/null 2>&1
}
kind_of() {
	case $1 in
	listener) echo exposed ;;
	login) echo remote ;;
	handler) echo content ;;
	*) echo install_script ;;
	esac
}
SOURCES="listener login handler script listener-script login-script handler-script"
UNTOUCHED="account root agent"

# pick KIND PREFIX SPEC...: the first SPEC whose module is known to this
# machine, is not loaded, is loaded by root's request with Guard absent, and
# unloads: sets picked, module, asked (the name the kernel asks for) and
# request (what want.py is given).
pick() {
	pk_kind=$1
	pk_pre=$2
	shift 2
	for picked in "$@"; do
		if [ "$pk_kind" = node ]; then
			asked=$pk_pre$(printf '%s' "$picked" | tr : -)
			request="node $NODE"
			rm -f "$NODE"
			mknod -m 0666 "$NODE" c "${picked%%:*}" "${picked#*:}" || continue
		else
			asked=$pk_pre${picked%%:*}
			request="family $picked"
		fi
		pk_m=$(modprobe -R "$asked" 2> /dev/null | head -n 1 | tr - _)
		[ -n "$pk_m" ] || continue
		! loaded "$pk_m" || continue
		module=$pk_m
		run_from root "python3 -I $W/want.py $request" > "$W/c.out"
		if loaded "$pk_m"; then
			unload "$module"
			return
		fi
	done
	return 1
}

# judge told|refused|free SOURCE KIND COMMAND MODULE NAME: COMMAND from
# SOURCE, whose session is of KIND, with MODULE absent before it; NAME is what
# the kernel asks for.
judge() {
	unload "$5" || bad "$2: the module $5 would not unload before the request"
	j_from=$(lines)
	run_from "$2" "$4" > "$W/j.out"
	case $1 in
	told)
		if grep -q "^asked: done\$" "$W/j.out" && loaded "$5"; then ok "told: $2: the request for $6 is let through and $5 is loaded"; else bad "told: $2: the request for $6: $(tail -n 2 "$W/j.out" | tr '\n' ' ')"; fi
		if wait_records "$j_from" 1 rule=R-047 would=log sent=allow kind="$3" path="$6"; then ok "told: $2: it is recorded under R-047, in a session of kind $3"; else bad "told: $2: no record of $6 under R-047 in a session of kind $3"; fi
		;;
	refused)
		if grep -q "^asked: refused: " "$W/j.out" && ! loaded "$5"; then ok "refused: $2: the request for $6 fails and $5 is not loaded"; else bad "refused: $2: the request for $6: $(tail -n 2 "$W/j.out" | tr '\n' ' ')"; fi
		if wait_records "$j_from" 1 rule=R-047 would=deny sent=deny kind="$3" path="$6"; then ok "refused: $2: it is recorded under R-047, in a session of kind $3"; else bad "refused: $2: no record of $6 under R-047 in a session of kind $3"; fi
		;;
	free)
		sleep 1
		if grep -q "^asked: done\$" "$W/j.out" && loaded "$5" && [ "$(records "$j_from" rule=R-047)" = 0 ]; then ok "$2: $5 is loaded and nothing is recorded"; else bad "$2: $(tail -n 2 "$W/j.out" | tr '\n' ' '), or a record was made"; fi
		;;
	esac
}

# hold NAME: a package script's process that waits to be told before it asks.
hold() {
	unload "$mod_f" || bad "the module $mod_f would not unload before the request"
	rm -f "$W/go"
	as_user "$U" env npm_lifecycle_event=install python3 -I "$W/want.py" $req_f "$W/go" < /dev/null > "$W/held.out" 2>&1 &
	held=$!
	h_i=0
	while [ "$h_i" -lt 100 ] && ! grep -q '^ready$' "$W/held.out"; do
		sleep 0.1
		h_i=$((h_i + 1))
	done
	sleep 1
}
# let_go: it asks, and its answer is waited for.
let_go() {
	: > "$W/go"
	wait "$held"
	held=""
}

echo "== setup"
mkdir -p "$OUT"
install -d -m 0755 -o root -g root "$D" "$W"
install -d -m 0700 -o root -g root "${DLOG%/*}"
install -m 0755 -o root -g root /bin/dash "$AGENT"
useradd -m -s /bin/bash "$U" || stop "cannot make $U"
ssh-keygen -q -t ed25519 -N '' -C guard-kernel-parts-check -f "$W/key" < /dev/null
install -d -m 0700 -o "$U" -g "$U" "/home/$U/.ssh"
install -m 0600 -o "$U" -g "$U" "$W/key.pub" "/home/$U/.ssh/authorized_keys"
SSH_O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -o ConnectTimeout=20 -i $W/key"
if [ "$(systemctl is-active ssh.service 2> /dev/null)" != active ]; then
	systemctl start ssh.service && ssh_started=yes
fi
cat > "$W/want.py" << 'EOF'
import os, socket, sys, time
# want.py family FAMILY:TYPE:PROTOCOL [GO], or node PATH [GO]: makes a socket
# of that family, or opens that node, and closes it; where GO is given it says
# ready and waits for that file first. Nothing is written or sent.
kind, what = sys.argv[1], sys.argv[2]
if len(sys.argv) > 3:
    print("ready", flush=True)
    end = time.monotonic() + 120
    while not os.path.exists(sys.argv[3]) and time.monotonic() < end:
        time.sleep(0.05)
try:
    if kind == "family":
        socket.socket(*(int(n) for n in what.split(":"))).close()
    else:
        os.close(os.open(what, os.O_RDONLY | os.O_NONBLOCK))
    print("asked: done")
except OSError as e:
    print("asked: refused: %s" % e)
    sys.exit(1)
EOF
cat > "$W/serve.py" << 'EOF'
import os, socket, subprocess, sys
# serve.py ADDR PORT FILE: listens on ADDR PORT, writes its pid and its port
# to FILE, then for each connection runs the one line it is sent through
# /bin/sh, a child of its own, and sends back what it printed.
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(8)
with open(sys.argv[3] + ".new", "w") as f:
    f.write("%d %d\n" % (os.getpid(), s.getsockname()[1]))
os.rename(sys.argv[3] + ".new", sys.argv[3])
while True:
    c, _ = s.accept()
    line = c.makefile("rb").readline().decode(errors="replace").strip()
    out = subprocess.run(["/bin/sh", "-c", line], capture_output=True, timeout=60)
    c.sendall(out.stdout + out.stderr)
    c.close()
EOF
cat > "$W/ask.py" << 'EOF'
import socket, sys
# ask.py ADDR PORT LINE: LINE sent to the server at ADDR PORT, its answer
# printed.
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=90)
c.sendall(sys.argv[3].encode() + b"\n")
got = b""
while True:
    b = c.recv(65536)
    if not b:
        break
    got += b
print(got.decode(errors="replace"), end="")
EOF
chmod 0644 "$W/want.py" "$W/serve.py" "$W/ask.py"
ADDR=$(ip -4 -o addr show scope global | awk 'NR == 1 { sub(/\/.*/, "", $4); print $4 }')
if [ -n "$ADDR" ]; then ok "the VM has an address of its own beyond loopback, $ADDR"; else stop "no IPv4 address beyond loopback, so there is no listener to stand in"; fi
install -d -m 0755 -o "$U" -g "$U" "$W/at"
setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/serve.py" "$ADDR" 0 "$W/at/server" > "$OUT/serve.log" 2>&1 < /dev/null &
i=0
while [ $i -lt 100 ] && [ ! -s "$W/at/server" ]; do
	sleep 0.1
	i=$((i + 1))
done
[ -s "$W/at/server" ] || stop "the stand-in listener did not start: $(tail -n 2 "$OUT/serve.log")"
server=$(cut -d ' ' -f 1 "$W/at/server")
PORT=$(cut -d ' ' -f 2 "$W/at/server")
run_from login "echo in" | grep -q '^in$' || stop "no loopback SSH login as $U"

echo "== the control, with Guard absent"
cut -d ' ' -f 1 "$MODS" | sort > "$OUT/modules-before.txt"
# The kernel's own ciphers by a socket, its multiplexer of connections, and a
# protocol for clusters; each makes one socket, closed at once.
if pick family net-pf- 38:5:0 41:2:0 30:4:0; then
	mod_f=$module
	req_f=$request
	name_f=$asked
	ok "with Guard absent, a socket of a rare family has the kernel load $mod_f ($name_f), which unloads"
else
	stop "no socket family whose module is absent, loads on request and unloads"
fi
# Character devices in user space, and two of a virtual machine's host.
if pick node char-major- 10:203 10:241 10:238; then
	mod_n=$module
	req_n=$request
	name_n=$asked
	ok "with Guard absent, the open of a device node has the kernel load $mod_n ($name_n), which unloads"
else
	stop "no device node whose module is absent, loads on request and unloads"
fi
WANT_F="python3 -I $W/want.py $req_f"
WANT_N="python3 -I $W/want.py $req_n"

echo "== told"
start told "$GUARDD" --module-loads told
if daemon_said "is let through and told by Guard's BPF program (modreq)"; then ok "the start says the program tells"; else bad "the start does not say the program tells: $(grep -F 'R-047' "$LOG" | head -n 2)"; fi
form=$(grep -F "Guard's BPF programs run " "$LOG" | head -n 1)
case $form in
*modreq*"as BPF LSM programs"*) ok "the kernel takes the program as a BPF LSM program" ;;
*modreq*"as tracing programs"*) ok "the kernel takes the program as a tracing program" ;;
*) bad "the start does not say in which form the program runs: $form" ;;
esac
echo "recorded: kernel $(uname -r) on $(uname -m), active LSMs $(cat /sys/kernel/security/lsm 2> /dev/null)"
if [ -e "$PINS/link-modreq" ]; then ok "the program is pinned"; else bad "no $PINS/link-modreq"; fi
for source in $SOURCES; do
	judge told "$source" "$(kind_of "$source")" "$WANT_F" "$mod_f" "$name_f"
done
judge told listener exposed "$WANT_N" "$mod_n" "$name_n"

echo "== refused"
stop_guardd
remove_guard_pins
start refused "$GUARDD" --module-loads refused
if daemon_said "is refused by Guard's BPF program (modreq)"; then ok "the start says the program refuses"; else bad "the start does not say the program refuses: $(grep -F 'R-047' "$LOG" | head -n 2)"; fi
for source in $SOURCES; do
	judge refused "$source" "$(kind_of "$source")" "$WANT_F" "$mod_f" "$name_f"
done
judge refused listener exposed "$WANT_N" "$mod_n" "$name_n"
for source in $UNTOUCHED; do
	judge free "$source" - "$WANT_F" "$mod_f" "$name_f"
done
modprobe "$mod_f"
from=$(lines)
run_from listener "$WANT_F" > "$W/j.out"
sleep 1
if grep -q '^asked: done$' "$W/j.out" && [ "$(records "$from" rule=R-047)" = 0 ]; then ok "a listener's child has a feature whose module is loaded already, and nothing is recorded"; else bad "a feature whose module is loaded already: $(tail -n 2 "$W/j.out" | tr '\n' ' ')"; fi

echo "== the daemon killed"
hold
kill -KILL "$gpid" 2> /dev/null
wait "$gpid" 2> /dev/null
gpid=""
if [ -e "$PINS/link-modreq" ]; then ok "the program stays when the daemon is killed"; else bad "no $PINS/link-modreq once the daemon is killed"; fi
let_go
if grep -q '^asked: refused: ' "$W/held.out" && ! loaded "$mod_f"; then ok "it refuses a session that was there before, and $mod_f is not loaded"; else bad "with the daemon killed: $(tail -n 1 "$W/held.out")"; fi

echo "== an upgrade over an older daemon's pins"
if [ -n "$OLD_GUARDD" ]; then
	remove_guard_pins
	start older "$OLD_GUARDD"
	echo "recorded: the older daemon is $OLD_GUARDD"
	hold
	stop_guardd
	echo "recorded: pins left by the older daemon: $(find "$PINS" -type f 2> /dev/null | wc -l)"
	start newer "$GUARDD" --module-loads refused
	if daemon_said "is refused by Guard's BPF program (modreq)"; then ok "the newer daemon starts over the older one's pins"; else bad "the newer daemon's start: $(grep -F 'R-047' "$LOG" | head -n 2)"; fi
	from=$(lines)
	let_go
	if grep -q '^asked: refused: ' "$W/held.out" && ! loaded "$mod_f" && wait_records "$from" 1 rule=R-047 would=deny path="$name_f"; then ok "a session that began under the older daemon is refused and recorded"; else bad "a session from before the upgrade: $(tail -n 1 "$W/held.out")"; fi
else
	echo "recorded: the upgrade was not run: OLD_GUARDD names no older build"
fi

echo "== off, as by default"
stop_guardd
remove_guard_pins
start off "$GUARDD"
if daemon_said "is neither told nor refused, as Guard's BPF program for it (modreq) is off"; then ok "the start says the program is off"; else bad "the start does not say the program is off"; fi
if [ -e "$PINS/link-modreq" ]; then bad "a pin of R-047's is here with it off"; else ok "the program is not pinned"; fi
judge free listener - "$WANT_F" "$mod_f" "$name_f"

echo "== the conflict"
stop_guardd
remove_guard_pins
timeout 30 "$GUARDD" --enforce --marks filesystem --default-roots --no-control --run kernel-parts-conflict --outside off --module-loads told > "$W/c.out" 2>&1
rc=$?
if [ "$rc" != 0 ] && grep -q "outside off" "$W/c.out"; then ok "--outside off --module-loads told is refused at the start, with its reason"; else bad "--outside off --module-loads told: exit $rc: $(head -n 2 "$W/c.out")"; fi

echo "== what is left"
unload "$mod_f"
unload "$mod_n"
cut -d ' ' -f 1 "$MODS" | sort > "$OUT/modules-after.txt"
if ! loaded "$mod_f" && ! loaded "$mod_n"; then ok "neither module is loaded, as before"; else bad "$mod_f or $mod_n is still loaded"; fi
echo "recorded: modules here now and not at the start: $(comm -13 "$OUT/modules-before.txt" "$OUT/modules-after.txt" | tr '\n' ' ')"
echo "recorded: modules here at the start and not now: $(comm -23 "$OUT/modules-before.txt" "$OUT/modules-after.txt" | tr '\n' ' ')"

finish "$FLOOR"
