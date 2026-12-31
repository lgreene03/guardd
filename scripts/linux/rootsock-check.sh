#!/bin/sh
# Which sessions are refused a connection to a socket as good as root, behind
# guardd-linux's --root-sockets: told, which refuses it to no session but the
# exposed and content kinds' where those are on, scripts, which refuses it to
# an install or build script's session too, and all, which refuses it to every
# session. Runs as root inside the Ubuntu VM linux-spike, never on a physical
# machine, with guardd-linux and guard built at $SRC/target/release. It
# installs Guard with packaging/linux/guard-setup.sh, without the SSH agent or
# the git helper and with the remote and exposed switches off, each install
# giving the setting it means, and acts as a disposable account it makes and
# deletes, grs1. Its sessions are an install script's, started by npm's
# lifecycle variable, a coding agent's, a copy of /bin/sh where an agent's root
# rule looks, and a script the agent starts; its developer is the account's
# own shell outside every session. Its socket as good as root is a stand-in of
# root's in the disk group, one of those Guard counts as good as root, which
# any account may connect to as Docker's socket is the docker group's, and its
# rootless engine's socket a stand-in the account binds in its runtime folder.
# It checks:
#   - told, with no foothold switch on, so that the stream program is built as
#     before: an install script's connection to the socket as good as root, an
#     agent's and a script the agent starts told under R-027, none refused, the
#     rootless socket not told at all; the start line silent and the unit
#     given no flag;
#   - scripts: the install script's connection refused with EPERM and
#     recorded under R-027 with the kind install_script, the script an agent
#     starts refused too, the agent's own told, the rootless engine's socket
#     refused to the script under R-017 and let through untold to the agent;
#     a descriptor for the socket as good as root, connected by a program
#     outside every session and passed to a session's process over a Unix
#     socket, refused at its receipt by the script and received by the agent;
#     the start line, the unit's flag, guard status, guard coverage and
#     guard-setup.sh status each saying the setting;
#   - all: every one of them refused, the agent's and its descriptor's
#     receipt and the rootless engine's socket among them, recorded under the
#     agent's kind;
#   - in each setting, the developer's own connection to either socket, and a
#     descriptor passed from the developer to the developer's own process,
#     goes through with no record at all (the developer outside every session
#     is never refused, told or recorded);
#   - observe mode: the script's connection let through and recorded as one
#     that would have been refused;
#   - the setting kept by an install that gives none and refused by an upgrade
#     that gives one, and uninstall leaving nothing.
# How long 300 connections to the stand-in take outside every session and in
# each kind of session, and 3,000 datagram sends beside them, are recorded,
# not judged. Each case fails against the build before: that build's installer
# refuses --root-sockets, so the first install of the scripts and all sections
# stops the check, and the told section's own cases hold as it was.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-rootsock-check}
PROGRAMS=/opt/guard-rootsock-check-programs
W=/tmp/guard-rootsock-check-work
R=/run/guard-rootsock-check
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
DROPIN=/etc/systemd/system/$UNIT.d
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
GUARD=/usr/local/bin/guard
U=grs1
AGENT_SH=.local/share/claude/versions/9.9.9-guard-rootsock-check
pass=0
fail=0
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	echo "FAIL: this check runs as root inside the Linux VM, and changes a machine's installed Guard"
	exit 2
fi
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
as_user() {
	runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 XDG_RUNTIME_DIR="/run/user/$UID1" "$@"
}
# lines: the decision log's length now, to look after it.
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# record FROM FILTER...: whether the decision log holds, after its line FROM,
# a record every FILTER, KEY=VALUE, names; the first printed.
record() { python3 -I "$W/rec.py" "$DLOG" "$@"; }
# journal since guardd-linux's current start.
journal_now() { journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")" 2> /dev/null; }
daemon_said() { journal_now | grep -q -F -- "$1"; }
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		if daemon_said "report socket at $SOCKET"; then return 0; fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
# install_as N MODE [OPTION...]: an install giving --root-sockets MODE, every
# foothold switch off, its log in $OUT/install-N.log.
install_as() {
	ia_n=$1
	ia_mode=$2
	shift 2
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off --root-sockets "$ia_mode" "$@" > "$OUT/install-$ia_n.log" 2>&1
}
stop_standins() {
	[ -z "${root_sock_pid:-}" ] || kill "$root_sock_pid" 2> /dev/null
	root_sock_pid=""
	pkill -u "$U" -f "$W/usersock.py" 2> /dev/null
	rm -f "$R/root.sock" "/run/user/${UID1:-0}/docker.sock"
}
# start_standins: both stand-in sockets listening, and a wait for guardd-linux
# to have found them, which it does at its next look at what listens.
start_standins() {
	stop_standins
	setsid python3 -I "$W/rootsock.py" "$R/root.sock" disk > "$OUT/rootsock.log" 2>&1 < /dev/null &
	root_sock_pid=$!
	setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/usersock.py" "/run/user/$UID1/docker.sock" > "$OUT/usersock.log" 2>&1 < /dev/null &
	sleep 7
}
clean() {
	stop_standins 2> /dev/null
	if id "$U" > /dev/null 2>&1; then
		UID1=$(id -u "$U")
		loginctl disable-linger "$U" 2> /dev/null
		loginctl terminate-user "$U" 2> /dev/null
		pkill -u "$U" 2> /dev/null
		sleep 1
		pkill -9 -u "$U" 2> /dev/null
		userdel -r "$U" > /dev/null 2>&1
	fi
	rm -rf "$DROPIN" "$R" "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
	systemctl daemon-reload 2> /dev/null
}
installed=no
root_sock_pid=""
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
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
install -d -m 0755 -o root -g root "$W"
install -d -m 0755 -o root -g root "$R"
useradd -m -s /bin/bash "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
UID1=$(id -u "$U")
# Where the account's own receiver binds.
install -d -m 0755 -o "$U" -g "$U" "$R/recv"
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.local" "/home/$U/.local/share" "/home/$U/.local/share/claude" "/home/$U/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /bin/sh "/home/$U/$AGENT_SH"
chmod 0755 "$W"
cat > "$W/rootsock.py" << 'EOF'
import grp, os, socket, sys
# rootsock.py PATH [GROUP]: a socket as good as root's stand-in, root's, in
# the disk group unless another is named, one of those Guard counts as good as
# root, which any account may connect to, as Docker's socket is the docker
# group's.
p = sys.argv[1]
group = sys.argv[2] if len(sys.argv) > 2 else "disk"
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chown(p, -1, grp.getgrnam(group).gr_gid)
os.chmod(p, 0o666)
s.listen(8)
while True:
    c, _ = s.accept()
    # A client gone before the answer, as the developer's own connection may
    # be, ends nothing but this connection.
    try:
        c.sendall(b"root's\n")
    except OSError:
        pass
    c.close()
EOF
cat > "$W/usersock.py" << 'EOF'
import os, socket, sys
# usersock.py PATH: rootless Docker's API socket's stand-in, the account's
# own, in its runtime folder, as rootless Docker's user service binds it.
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chmod(p, 0o600)
s.listen(8)
while True:
    c, _ = s.accept()
    try:
        c.sendall(b"rootless\n")
    except OSError:
        pass
    c.close()
EOF
cat > "$W/recv.py" << 'EOF'
import os, socket, sys
# recv.py PATH: waits at PATH for one connection, takes a descriptor from it
# and reads what the socket it names says; "received" and that, or the error
# the receipt gave.
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chmod(p, 0o666)
s.listen(1)
s.settimeout(40)
c, _ = s.accept()
c.settimeout(20)
try:
    msg, fds, flags, addr = socket.recv_fds(c, 16, 1)
    if not fds:
        # A receipt the kernel refuses drops the descriptor, not the message.
        sys.exit("not received: the descriptor was dropped")
    got = socket.socket(fileno=fds[0])
    got.settimeout(10)
    print("received", got.recv(16).decode().strip())
except OSError as e:
    print("not received:", e.errno, e.strerror)
EOF
cat > "$W/send.py" << 'EOF'
import socket, sys, time
# send.py ROOTSOCK RECVSOCK: connects to ROOTSOCK, then passes that
# connection's descriptor to the process waiting at RECVSOCK.
a, b = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(a)
for _ in range(100):
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(b)
        break
    except OSError:
        time.sleep(0.1)
else:
    sys.exit("no receiver")
socket.send_fds(c, [b"x"], [s.fileno()])
print("sent")
EOF
cat > "$W/timed.py" << 'EOF'
import socket, sys, time
# timed.py PATH N: N connections to the socket at PATH, each answered, and the
# mean time of one in microseconds; and 3,000 datagram sends over a pair of
# sockets, the baseline beside it.
p, n = sys.argv[1], int(sys.argv[2])
t = time.perf_counter()
for _ in range(n):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(p)
    s.recv(16)
    s.close()
conn = (time.perf_counter() - t) / n * 1e6
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
t = time.perf_counter()
for _ in range(3000):
    a.send(b"x")
    b.recv(1)
dgram = (time.perf_counter() - t) / 3000 * 1e6
print(f"connect-us={conn:.0f} datagram-us={dgram:.1f}")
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
# logind keeps a user, by uid, for about ten seconds after its last session,
# and gives it to an account made meanwhile with the same uid under the
# deleted account's name, whose lingering then does not hold; wait for it to
# let go, then make the account linger under its own name, so that its
# runtime folder, where the rootless engine's stand-in binds, stays.
i=0
while loginctl show-user "$UID1" > /dev/null 2>&1 && [ "$i" -lt 600 ]; do
	sleep 0.1
	i=$((i + 1))
done
loginctl enable-linger "$U"
i=0
while [ $i -lt 100 ] && [ ! -d "/run/user/$UID1" ]; do
	sleep 0.1
	i=$((i + 1))
done
if [ -d "/run/user/$UID1" ]; then ok "$U has a runtime folder by lingering, /run/user/$UID1"; else bad "$U has no runtime folder, /run/user/$UID1"; fi

SOCK_CMD="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"$R/root.sock\"); print(\"connected\", s.recv(16))'; echo rc=\$?"
USER_CMD="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/user/$UID1/docker.sock\"); print(\"connected\", s.recv(16))'; echo rc=\$?"
# as_kind KIND OUTFILE COMMAND: COMMAND as the account, in a session of KIND:
# script, an install script's; agent, a coding agent's; nested, a script the
# agent starts; or developer, outside every session; its output in OUTFILE.
as_kind() {
	case $1 in
	script) as_user sh -c "npm_lifecycle_event=install $3" > "$2" 2>&1 ;;
	agent) as_user "/home/$U/$AGENT_SH" -c "$3" > "$2" 2>&1 ;;
	nested) as_user "/home/$U/$AGENT_SH" -c "npm_lifecycle_event=install $3" > "$2" 2>&1 ;;
	developer) as_user sh -c "$3" > "$2" 2>&1 ;;
	esac
}
# judge LABEL KIND COMMAND RULE VERDICT RECORDKIND: COMMAND run in a session of
# KIND. refused: no connection, and a record under RULE that would deny, of
# RECORDKIND; told: connected, and a record that would only log; none:
# connected, and no record under RULE at all, as for the developer.
judge() {
	j_label=$1
	j_kind=$2
	j_rule=$4
	j_rec=$6
	from=$(lines)
	as_kind "$j_kind" "$OUT/judge.out" "$3"
	case $5 in
	refused)
		if ! has "$OUT/judge.out" connected && journal_wait record "$from" rule="$j_rule" would=deny kind="$j_rec" > "$OUT/judge.rec"; then
			ok "$j_label"
		else
			bad "$j_label: $(cat "$OUT/judge.out"), $(record "$from" rule="$j_rule")"
		fi
		;;
	told)
		if has "$OUT/judge.out" connected && journal_wait record "$from" rule="$j_rule" would=log kind="$j_rec" > "$OUT/judge.rec"; then
			ok "$j_label"
		else
			bad "$j_label: $(cat "$OUT/judge.out"), $(record "$from" rule="$j_rule")"
		fi
		;;
	none)
		journal_sync
		if has "$OUT/judge.out" connected && ! record "$from" rule="$j_rule" > /dev/null; then
			ok "$j_label"
		else
			bad "$j_label: $(cat "$OUT/judge.out"), $(record "$from" rule="$j_rule")"
		fi
		;;
	esac
	cat "$OUT/judge.rec" 2> /dev/null
	rm -f "$OUT/judge.rec"
}
# pass_to KIND OUTFILE: a descriptor for the socket as good as root, connected
# by the developer outside every session, passed to a process of KIND waiting
# for one; what that process says is in OUTFILE.
# Each at a path of its own, since a session may not take the place of a
# socket the developer made (R-018).
pass_n=0
pass_to() {
	pass_n=$((pass_n + 1))
	pt_sock=$R/recv/recv$pass_n.sock
	as_kind "$1" "$2" "timeout 60 python3 -I $W/recv.py $pt_sock" &
	pt_pid=$!
	as_user python3 -I "$W/send.py" "$R/root.sock" "$pt_sock" > "$OUT/send.out" 2>&1
	wait "$pt_pid"
}
# judge_passed LABEL KIND RULE VERDICT RECORDKIND: pass_to, judged as judge
# does: refused, the receipt failed and a record would deny; told, the
# descriptor was received and a record would only log; none, received and no
# record.
judge_passed() {
	jp_label=$1
	jp_rule=$3
	from=$(lines)
	pass_to "$2" "$OUT/passed.out"
	case $4 in
	refused)
		if has "$OUT/passed.out" "not received" && journal_wait record "$from" rule="$jp_rule" would=deny kind="$5" > "$OUT/passed.rec"; then
			ok "$jp_label"
		else
			bad "$jp_label: $(cat "$OUT/passed.out"), $(record "$from" rule="$jp_rule")"
		fi
		;;
	told)
		if has "$OUT/passed.out" "received root's" && journal_wait record "$from" rule="$jp_rule" would=log kind="$5" > "$OUT/passed.rec"; then
			ok "$jp_label"
		else
			bad "$jp_label: $(cat "$OUT/passed.out"), $(record "$from" rule="$jp_rule")"
		fi
		;;
	none)
		journal_sync
		if has "$OUT/passed.out" "received root's" && ! record "$from" rule="$jp_rule" > /dev/null; then
			ok "$jp_label"
		else
			bad "$jp_label: $(cat "$OUT/passed.out"), $(record "$from" rule="$jp_rule")"
		fi
		;;
	esac
	cat "$OUT/passed.rec" 2> /dev/null
	rm -f "$OUT/passed.rec"
}
# timing MODE: how long 300 connections take outside every session and in
# each kind of session; recorded.
timing() {
	for t_kind in developer agent script; do
		as_kind "$t_kind" "$OUT/timed-$1-$t_kind.out" "python3 -I $W/timed.py $R/root.sock 300"
		echo "recorded: $1, $t_kind: $(tail -n 1 "$OUT/timed-$1-$t_kind.out")"
	done
}

# ---- told, no foothold switch on: the branch is not built ----
echo "== told, with no switch that refuses the sockets as good as root"
if install_as told told; then
	installed=yes
	ok "install --root-sockets told"
else
	bad "install --root-sockets told: $(tail -n 3 "$OUT/install-told.log")"
fi
wait_serving || bad "guardd-linux is not serving after the told install"
start_standins
expect_not "the unit is given no flag for told, the default" "$UNIT_FILE" "--root-sockets"
if daemon_said "root-sockets="; then bad "the start line names the setting for told: $(journal_now | grep -F 'root-sockets=' | head -n 1)"; else ok "the start line says nothing of --root-sockets for told"; fi
judge "told: the developer's own connection to the socket as good as root goes through, with no record" developer "$SOCK_CMD" R-027 none -
judge "told: an install script's connection is told under R-027, as before" script "$SOCK_CMD" R-027 told install_script
judge "told: an agent's connection is told under R-027" agent "$SOCK_CMD" R-027 told claude_code
judge "told: a script an agent starts is told under R-027" nested "$SOCK_CMD" R-027 told install_script
judge "told: the rootless engine's socket is let through to an install script, not named" script "$USER_CMD" R-017 none -
judge_passed "told: a descriptor for the socket as good as root, passed to an install script, is received and told" script R-027 told install_script
judge_passed "told: passed to an agent, received and told" agent R-027 told claude_code
timing told
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/setup-status-told.out" 2>&1
expect "guard-setup.sh status says the setting is told, the default" "$OUT/setup-status-told.out" "sockets as good as root: told, the default: "
as_user "$GUARD" status > "$OUT/status-told.out" 2>&1
expect "guard status says the sockets as good as root are told" "$OUT/status-told.out" "Sockets as good as root (R-027): a session's connection to a socket as good as root"
expect "guard status says an install script can become root through it" "$OUT/status-told.out" "so a session can become root through it"
as_user "$GUARD" coverage > "$OUT/coverage-told.out" 2>&1
expect "guard coverage has the row, told, not refused" "$OUT/coverage-told.out" "Told, not refused (R-027)"

# ---- scripts ----
echo "== scripts"
if install_as scripts scripts; then ok "install --root-sockets scripts"; else bad "install --root-sockets scripts: $(tail -n 3 "$OUT/install-scripts.log")"; fi
wait_serving || bad "guardd-linux is not serving after the scripts install"
start_standins
expect "the unit gives guardd-linux --root-sockets scripts" "$UNIT_FILE" "--root-sockets scripts"
expect "setup.conf records it" /etc/guard-linux/setup.conf "root_sockets=scripts"
if daemon_said "root-sockets=scripts: "; then ok "the start line says scripts"; else bad "the start line does not say scripts"; fi
judge "scripts: the developer's own connection goes through, with no record" developer "$SOCK_CMD" R-027 none -
judge "scripts: an install script's connection is refused under R-027" script "$SOCK_CMD" R-027 refused install_script
judge "scripts: a script an agent starts is refused under R-027" nested "$SOCK_CMD" R-027 refused install_script
judge "scripts: an agent's own connection is told under R-027" agent "$SOCK_CMD" R-027 told claude_code
judge "scripts: the developer's own connection to the rootless engine's socket goes through" developer "$USER_CMD" R-017 none -
judge "scripts: the rootless engine's socket is refused to an install script under R-017" script "$USER_CMD" R-017 refused install_script
judge "scripts: the rootless engine's socket is let through to an agent, untold" agent "$USER_CMD" R-017 none -
judge_passed "scripts: a descriptor for the socket as good as root, passed to an install script, is refused at receipt" script R-027 refused install_script
judge_passed "scripts: passed to an agent, received and told" agent R-027 told claude_code
judge_passed "scripts: passed to the developer's own process, received with no record" developer R-027 none -
timing scripts
as_user "$GUARD" status > "$OUT/status-scripts.out" 2>&1
expect "guard status says an install or build script's session is refused" "$OUT/status-scripts.out" "is refused in an install or build script's session, wherever it runs"
expect "guard status says an agent's is told" "$OUT/status-scripts.out" "is told, not refused, in any other, a coding agent's, a remote login's and the probe's among them"
as_user "$GUARD" coverage > "$OUT/coverage-scripts.out" 2>&1
expect "guard coverage has the row, enforced in part" "$OUT/coverage-scripts.out" "Enforced in part (R-027)"
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/setup-status-scripts.out" 2>&1
expect "guard-setup.sh status says the setting" "$OUT/setup-status-scripts.out" "sockets as good as root: scripts: "

# ---- observe mode ----
echo "== observe mode, scripts"
exec_line=$(sed -n 's/^ExecStart=//p' "$UNIT_FILE" | head -n 1)
install -d -m 0755 "$DROPIN"
observe_line=$(printf '%s' "$exec_line" | sed 's/ --enforce / --observe /')
printf '[Service]\nExecStart=\nExecStart=%s\n' "$observe_line" > "$DROPIN/zz-guard-rootsock-check.conf"
systemctl daemon-reload
systemctl restart "$UNIT"
wait_serving || bad "guardd-linux is not serving in observe mode"
start_standins
from=$(lines)
as_kind script "$OUT/observe.out" "$SOCK_CMD"
if has "$OUT/observe.out" connected && journal_wait record "$from" rule=R-027 would=deny mode=observe kind=install_script > "$OUT/observe.rec"; then
	ok "observe: an install script's connection is let through and recorded as one that would have been refused"
else
	bad "observe: $(cat "$OUT/observe.out"), $(record "$from" rule=R-027)"
fi
cat "$OUT/observe.rec" 2> /dev/null
rm -rf "$DROPIN"
systemctl daemon-reload
systemctl restart "$UNIT"
wait_serving || bad "guardd-linux is not serving after observe mode"

# ---- all ----
echo "== all"
if install_as all all; then ok "install --root-sockets all"; else bad "install --root-sockets all: $(tail -n 3 "$OUT/install-all.log")"; fi
wait_serving || bad "guardd-linux is not serving after the all install"
start_standins
expect "the unit gives guardd-linux --root-sockets all" "$UNIT_FILE" "--root-sockets all"
if daemon_said "root-sockets=all: "; then ok "the start line says all"; else bad "the start line does not say all"; fi
judge "all: the developer's own connection goes through, with no record" developer "$SOCK_CMD" R-027 none -
judge "all: the developer's own connection to the rootless engine's socket goes through" developer "$USER_CMD" R-017 none -
judge "all: an install script's connection is refused under R-027" script "$SOCK_CMD" R-027 refused install_script
judge "all: an agent's connection is refused under R-027" agent "$SOCK_CMD" R-027 refused claude_code
judge "all: a script an agent starts is refused under R-027" nested "$SOCK_CMD" R-027 refused install_script
judge "all: the rootless engine's socket is refused to an agent under R-017" agent "$USER_CMD" R-017 refused claude_code
judge_passed "all: a descriptor for the socket as good as root, passed to an agent, is refused at receipt" agent R-027 refused claude_code
judge_passed "all: passed to an install script, refused at receipt" script R-027 refused install_script
judge_passed "all: passed to the developer's own process, received with no record" developer R-027 none -
timing all
as_user "$GUARD" status > "$OUT/status-all.out" 2>&1
expect "guard status says every session is refused, and the engines' own sockets" "$OUT/status-all.out" "is refused in every session, a coding agent's, a remote login's and the probe's among them, and so is a connection to a container engine's own socket (R-017)"
as_user "$GUARD" coverage > "$OUT/coverage-all.out" 2>&1
expect "guard coverage names the cost of all" "$OUT/coverage-all.out" "at the cost of docker, podman, lxc and incus to every session"

# ---- the setting kept, and refused at upgrade ----
echo "== the setting kept"
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off > "$OUT/install-kept.log" 2>&1
expect "an install that gives none keeps the recorded setting" /etc/guard-linux/setup.conf "root_sockets=all"
expect "and the unit still gives it" "$UNIT_FILE" "--root-sockets all"
sh "$PROGRAMS/guard-setup.sh" upgrade --programs "$PROGRAMS" --root-sockets told > "$OUT/upgrade-refused.log" 2>&1
if [ "$?" = 2 ] && has "$OUT/upgrade-refused.log" "upgrade keeps the recorded choices"; then ok "an upgrade that gives the option is refused"; else bad "upgrade --root-sockets: $(tail -n 2 "$OUT/upgrade-refused.log")"; fi
if install_as bad refused > "$OUT/install-bad.out" 2>&1; then bad "install --root-sockets refused was taken"; else ok "install --root-sockets with a word no setting takes is refused"; fi
expect "setup.conf is as it was after the refused install" /etc/guard-linux/setup.conf "root_sockets=all"
if install_as told told; then ok "install --root-sockets told again puts the default back"; else bad "install --root-sockets told: $(tail -n 3 "$OUT/install-told.log")"; fi
expect_not "and the unit is given no flag again" "$UNIT_FILE" "--root-sockets"

# ---- uninstall ----
echo "== uninstall"
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -e "$UNIT_FILE" ] && [ ! -e /etc/guard-linux/setup.conf ]; then ok "uninstall leaves no unit and no record"; else bad "uninstall left: $(ls "$UNIT_FILE" /etc/guard-linux/setup.conf 2>&1 | tr '\n' ' ')"; fi

echo "rootsock-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
