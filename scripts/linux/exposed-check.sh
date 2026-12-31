#!/bin/sh
# The exposed kind on Linux: what a process listening beyond
# loopback starts that is not its own code is a session of its own, behind
# guardd-linux's --exposed-sessions, which the installer gives told by
# default; each of this check's installs gives the switch it means. Runs as
# root inside the Ubuntu VM linux-spike, never on a physical machine, with
# guardd-linux and guard built at $SRC/target/release.
# It installs Guard with packaging/linux/guard-setup.sh, without the SSH agent
# or the git helper, and acts as a disposable account it makes and deletes,
# gexp1. Its stand-in servers are Ubuntu's python3 running a script of the
# check's, which runs, for each connection, the one line it is sent through
# /bin/sh, a child of its own; its decoys are stand-in credentials, its
# stand-in agent a copy of Ubuntu's true where an agent's root rule looks,
# and its socket as good as root a stand-in of root's in the disk group. It
# checks:
#   - that its account lingers under its own name, logind having let go of
#     any earlier account's user for its uid, so its user manager stays;
#   - with the switch off: a server's child reads the decoy as the
#     developer's own, and no exposed session starts;
#   - told, the listing's interval an hour: the switch in the unit, the
#     start line and the status; a server on the VM's own address marked at
#     its listen alone, by the address and port the program read there, its
#     IPv6 twin too (probe P14); its child's decoy read told under R-001 in
#     an exposed session; its twin on loopback untouched; a server in
#     another network namespace not marked, its listen said; R-022 not
#     applied, an agent's start told under R-012, a write of a start file
#     refused under R-013 and a socket as good as root refused under R-027
#     though told; a script's session the exposed session starts by npm's
#     variable refused that socket too, and a Python start-up file in the
#     project it chose under R-013, and so a
#     server's own child it starts with npm's variable, in the project
#     folder, and a script's session in no such
#     chain refused that socket too, as every install or build script's is;
#     rootless
#     Docker's socket, a stand-in, refused under R-017 while the developer's
#     own connection goes through; during a flood of listens outside
#     every session, from one process and from many short-lived ones, the
#     developer's reads none refused, the slowest within the deadline;
#     a stand-in user socket unit with Accept=no marked
#     by a listing, its user manager never; a shell over SSH in no exposed
#     session, sshd never marked; after a restart, a server marked by the
#     start's listing though a session's sockets in its account fill the
#     inventory ahead of it, its child in an exposed session; guard
#     status and guard coverage saying the switch;
#   - refused: the same read refused; the nested script's connection to the
#     socket as good as root refused, and the server's own npm-named child's;
#     a stand-in server as root, its child
#     refused the decoy and said not to be contained;
#   - with the BPF programs off: the start and the status saying listeners
#     are marked by the listing alone, a server's child before a listing in
#     no session, and after one refused;
#   - uninstall leaving nothing.
# How long 1,000 children's decisions take, with the switch off and on, how
# long after its listen a listener was marked, and what each mark said, are
# recorded, not judged.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-exposed-check}
PROGRAMS=/opt/guard-exposed-check-programs
W=/tmp/guard-exposed-check-work
# The stand-in servers' pids, in a folder of the account's, which they run as.
P=$W/pids
R=/run/guard-exposed-check
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
DROPIN=/etc/systemd/system/$UNIT.d
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
NETNS=guardexpns
U=gexp1
AGENT_COPY=.local/share/claude/versions/9.9.9-guard-exposed-check
MARK=STAND-IN-EXPOSED-CHECK
pass=0
fail=0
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
# Each foothold switch off unless given, the last given winning.
install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}
# serve NAME ADDR PORT [root]: a stand-in server, run by the account, or by
# root, in no session, listening on ADDR PORT, its pid in $P/NAME.pid once it
# listens; waited for up to 10 s.
serve() {
	rm -f "$P/$1.pid"
	case ${4:-} in
	root) setsid python3 -I "$W/serve.py" "$2" "$3" "$P/$1.pid" > "$OUT/serve-$1.log" 2>&1 < /dev/null & ;;
	*) setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/serve.py" "$2" "$3" "$P/$1.pid" > "$OUT/serve-$1.log" 2>&1 < /dev/null & ;;
	esac
	sv_i=0
	while [ "$sv_i" -lt 100 ] && [ ! -s "$P/$1.pid" ]; do
		sleep 0.1
		sv_i=$((sv_i + 1))
	done
	[ -s "$P/$1.pid" ]
}
# serve_in NAME NETNS ADDR PORT: a stand-in server as the account in the
# network namespace NETNS.
serve_in() {
	rm -f "$P/$1.pid"
	setsid ip netns exec "$2" runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/serve.py" "$3" "$4" "$P/$1.pid" > "$OUT/serve-$1.log" 2>&1 < /dev/null &
	si_i=0
	while [ "$si_i" -lt 100 ] && [ ! -s "$P/$1.pid" ]; do
		sleep 0.1
		si_i=$((si_i + 1))
	done
	[ -s "$P/$1.pid" ]
}
# ask NAME ADDR PORT COMMAND: COMMAND run by the stand-in server at ADDR PORT,
# its answer in $OUT/NAME.out.
ask() {
	timeout 120 python3 -I "$W/ask.py" "$2" "$3" "$4" > "$OUT/$1.out" 2>&1
}
stop_server() {
	[ ! -s "$P/$1.pid" ] || kill "$(cat "$P/$1.pid")" 2> /dev/null
	rm -f "$P/$1.pid"
}
# marked_line PID: guardd-linux's line marking PID, if it said one.
marked_line() { journal_now | grep -F "exposed: pid $1 (" | grep -F " marked " | head -n 1; }
# systemctl --user, through the user manager's private socket.
user_ctl() { as_user systemctl --user "$@"; }

clean() {
	for cl_n in told twin v6 ns refused root alone off timed late usersock; do
		stop_server "$cl_n" 2> /dev/null
	done
	pkill -f "$W/crowd.py" 2> /dev/null
	pkill -f "$W/flood.py" 2> /dev/null
	pkill -f "$W/forks.py" 2> /dev/null
	[ -z "${root_sock_pid:-}" ] || kill "$root_sock_pid" 2> /dev/null
	if id "$U" > /dev/null 2>&1; then
		UID1=$(id -u "$U")
		user_ctl stop gexp-standin.socket gexp-standin.service > /dev/null 2>&1
		loginctl disable-linger "$U" 2> /dev/null
		loginctl terminate-user "$U" 2> /dev/null
		pkill -u "$U" 2> /dev/null
		sleep 1
		pkill -9 -u "$U" 2> /dev/null
		userdel -r "$U" > /dev/null 2>&1
	fi
	ip netns del "$NETNS" 2> /dev/null
	rm -rf "$DROPIN" "$R" "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
	[ "${ssh_started:-no}" != yes ] || systemctl stop ssh.service 2> /dev/null
	systemctl daemon-reload 2> /dev/null
}

installed=no
ssh_started=no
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
ADDR=$(ip -4 -o addr show scope global | awk 'NR == 1 { sub(/\/.*/, "", $4); print $4 }')
if [ -n "$ADDR" ]; then ok "the VM has an address of its own beyond loopback, $ADDR"; else bad "no IPv4 address beyond loopback"; fi
useradd -m -s /bin/bash "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
UID1=$(id -u "$U")
install -d -m 0700 -o "$U" -g "$U" "/home/$U/.ssh" "/home/$U/.aws" "/home/$U/proj"
printf '[default]\naws_access_key_id = %s\naws_secret_access_key = stand-in-not-a-key\n' "$MARK" > "/home/$U/.aws/credentials"
printf 'API_TOKEN=%s-env\n' "$MARK" > "/home/$U/proj/.env"
chown "$U:$U" "/home/$U/.aws/credentials" "/home/$U/proj/.env"
chmod 600 "/home/$U/.aws/credentials" "/home/$U/proj/.env"
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.local" "/home/$U/.local/share" "/home/$U/.local/share/claude" "/home/$U/.local/share/claude/versions"
# A project's virtual environment, where a Python start-up file runs at its
# Python's next start.
for d in .venv .venv/lib .venv/lib/python3.12 .venv/lib/python3.12/site-packages; do
	install -d -m 0755 -o "$U" -g "$U" "/home/$U/proj/$d"
done
install -m 0755 -o "$U" -g "$U" /usr/bin/true "/home/$U/$AGENT_COPY"
ssh-keygen -q -t ed25519 -N '' -C guard-exposed-check -f "$W/key" < /dev/null
install -m 0600 -o "$U" -g "$U" "$W/key.pub" "/home/$U/.ssh/authorized_keys"
chmod 0755 "$W"
install -d -m 0755 -o "$U" -g "$U" "$P"
cat > "$W/serve.py" << 'EOF'
import os, socket, subprocess, sys
# serve.py ADDR PORT PIDFILE: listens on ADDR PORT, writes its pid to PIDFILE
# once it listens, then for each connection runs the one line it is sent
# through /bin/sh, a child of its own, and sends back what it printed. A line
# that begins npm: is run with npm's install lifecycle variable in the
# child's environment, in the account's project folder, as a server whose
# clients choose a child's environment and folder would.
addr, port, pidfile = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port))
s.listen(16)
with open(pidfile + ".tmp", "w") as f:
    f.write(str(os.getpid()))
os.rename(pidfile + ".tmp", pidfile)
while True:
    c, _ = s.accept()
    line = c.makefile("rb").readline().decode(errors="replace").strip()
    env, cwd = dict(os.environ), None
    if line.startswith("npm:"):
        line = line[4:]
        env["npm_lifecycle_event"] = "install"
        cwd = os.path.expanduser("~/proj")
    try:
        out = subprocess.run(["/bin/sh", "-c", line], capture_output=True, timeout=600, env=env, cwd=cwd)
        c.sendall(out.stdout + out.stderr)
    except Exception as e:
        c.sendall(("serve.py: " + str(e)).encode())
    c.close()
EOF
cat > "$W/sockserve.py" << 'EOF'
import socket, subprocess
# The stand-in user socket unit's service: given its listening socket by its
# user manager as descriptor 3 (sd_listen_fds), with Accept=no, it never
# listens itself; for each connection it runs the one line it is sent
# through /bin/sh, a child of its own.
s = socket.socket(fileno=3)
while True:
    c, _ = s.accept()
    line = c.makefile("rb").readline().decode(errors="replace").strip()
    out = subprocess.run(["/bin/sh", "-c", line], capture_output=True, timeout=600)
    c.sendall(out.stdout + out.stderr)
    c.close()
EOF
cat > "$W/ask.py" << 'EOF'
import socket, sys
# ask.py ADDR PORT LINE: LINE sent to the server at ADDR PORT, its answer printed.
addr, port, line = sys.argv[1], int(sys.argv[2]), sys.argv[3]
c = socket.create_connection((addr, port), timeout=110)
c.sendall(line.encode() + b"\n")
got = b""
while True:
    b = c.recv(65536)
    if not b:
        break
    got += b
print(got.decode(errors="replace"))
EOF
cat > "$W/rootsock.py" << 'EOF'
import grp, os, socket, sys
# rootsock.py PATH: a socket as good as root's stand-in, root's, in the disk
# group, one of those Guard counts as good as root, which any account may
# connect to, as Docker's socket is the docker group's.
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chown(p, 0, grp.getgrnam("disk").gr_gid)
os.chmod(p, 0o666)
s.listen(8)
while True:
    c, _ = s.accept()
    # A client gone before the answer, as the developer's own connection
    # may be, ends nothing but this connection.
    try:
        c.sendall(b"root's\n")
    except OSError:
        pass
    c.close()
EOF
cat > "$W/usersock.py" << 'EOF'
import os, socket, sys
# usersock.py PATH PIDFILE: rootless Docker's API socket's stand-in, the
# account's own, in its runtime folder, as rootless Docker's user service
# binds it; its pid in PIDFILE once it listens.
p, pidfile = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
os.chmod(p, 0o600)
s.listen(8)
open(pidfile, "w").write(str(os.getpid()))
while True:
    c, _ = s.accept()
    try:
        c.sendall(b"rootless\n")
    except OSError:
        pass
    c.close()
EOF
cat > "$W/forks.py" << 'EOF'
import os, socket, sys, time
# forks.py SECONDS: listens by many short-lived processes, each a fork that
# listens once on a socket of its own beyond loopback and ends, as fast as
# one process can fork them, for SECONDS; how many
# said at the end.
end = time.monotonic() + float(sys.argv[1])
made = 0
while time.monotonic() < end:
    pid = os.fork()
    if pid == 0:
        s = socket.socket()
        s.bind(("0.0.0.0", 0))
        s.listen(1)
        os._exit(0)
    os.waitpid(pid, 0)
    made += 1
print(f"forks={made}")
EOF
cat > "$W/flood.py" << 'EOF'
import socket, sys, time
# flood.py SECONDS: listens, as fast as one process can make them, for
# SECONDS: listen on one socket again and again, then on new sockets, each
# bound beyond loopback; how many of each said at the end.
end = time.monotonic() + float(sys.argv[1])
again = made = 0
one = socket.socket()
one.bind(("0.0.0.0", 0))
while time.monotonic() < end:
    for _ in range(5000):
        one.listen(1 + again % 128)
        again += 1
    for _ in range(200):
        s = socket.socket()
        s.bind(("0.0.0.0", 0))
        s.listen(1)
        s.close()
        made += 1
print(f"again={again} made={made}")
EOF
cat > "$W/reads.py" << 'EOF'
import sys, time
# reads.py PATH N: N reads of PATH, each timed; the slowest, and how many
# were refused.
worst, refused = 0.0, 0
for _ in range(int(sys.argv[2])):
    t = time.monotonic()
    try:
        open(sys.argv[1]).read()
    except PermissionError:
        refused += 1
    worst = max(worst, time.monotonic() - t)
    time.sleep(0.02)
print(f"worst-ms={worst * 1000:.1f} refused={refused}")
EOF
cat > "$W/crowd.py" << 'EOF'
import os, resource, socket, sys, time
# crowd.py ADDR N: N UDP sockets bound to ADDR from port 1100 up, held for
# ten minutes, as a session can fill the inventory's kept entries ahead of
# a server in its own account; how many it bound said at once.
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
want = int(sys.argv[2]) + 64
if soft < want:
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(want, hard), hard))
held = []
for port in range(1100, 1100 + int(sys.argv[2])):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((sys.argv[1], port))
        held.append(s)
    except OSError:
        s.close()
print(f"bound={len(held)}", flush=True)
time.sleep(600)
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
            print("recorded: " + json.dumps({"ts": r.get("ts"), "event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "actor": get(r, "actor"), "agent": r.get("agent"), "target": r.get("target")})[:700])
            sys.exit(0)
sys.exit(1)
EOF
# The stand-in user socket unit, Accept=no, on the VM's own address: its
# user manager listens and hands the socket to its service.
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.config" "/home/$U/.config/systemd" "/home/$U/.config/systemd/user"
printf '[Unit]\nDescription=exposed-check.sh stand-in socket\n[Socket]\nListenStream=%s:18090\nAccept=no\n' "$ADDR" > "/home/$U/.config/systemd/user/gexp-standin.socket"
printf '[Unit]\nDescription=exposed-check.sh stand-in service\n[Service]\nExecStart=/usr/bin/python3 -I %s/sockserve.py\n' "$W" > "/home/$U/.config/systemd/user/gexp-standin.service"
chown "$U:$U" "/home/$U/.config/systemd/user/gexp-standin.socket" "/home/$U/.config/systemd/user/gexp-standin.service"
# logind keeps a user, by uid, while a session of its account is open and
# for about ten seconds after the last one ends, that account deleted or
# not, and gives it to an account made meanwhile with the same uid under
# the deleted account's name; that account's lingering, looked up by that
# name, does not hold, and its user manager stops ten seconds after its last
# session (as busproxy-check.sh found). Seen here in the full release check
# on 7.0: footholds-check.sh's gfoot1 named uid 1003 through
# remote-check.sh's grem1 and this check's account, made six seconds after
# grem1's last session ended, whose manager stopped before the socket
# unit's cases. So wait until logind has let it go, then make sure the
# account lingers under its own name.
i=0
while loginctl show-user "$UID1" > /dev/null 2>&1 && [ "$i" -lt 600 ]; do
	sleep 0.1
	i=$((i + 1))
done
if [ "$i" -gt 0 ]; then echo "recorded: logind kept an earlier account's user for uid $UID1 $((i / 10)) s more"; fi
loginctl enable-linger "$U"
i=0
while [ $i -lt 100 ] && [ ! -S "/run/user/$UID1/systemd/private" ]; do
	sleep 0.1
	i=$((i + 1))
done
lingers=$(loginctl show-user "$UID1" -p Name -p Linger --value 2> /dev/null | tr '\n' ' ')
if [ -S "/run/user/$UID1/systemd/private" ] && [ "$lingers" = "$U yes " ]; then
	ok "$U has a user manager by lingering, logind's user for uid $UID1 named $U"
else
	bad "$U lingering: the user manager's socket $([ -S "/run/user/$UID1/systemd/private" ] && echo there || echo missing); logind's user for uid $UID1, name and linger: ${lingers:-none}"
fi
ip netns add "$NETNS" && ip netns exec "$NETNS" ip link set lo up
if [ "$(systemctl is-active ssh.service 2> /dev/null)" != active ]; then
	systemctl start ssh.service && ssh_started=yes
fi
SSH_O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -o ConnectTimeout=20 -i $W/key"
READ='cat ~/.aws/credentials; echo rc=$?'
# A thousand children's decisions, each an exec, timed inside the shell.
TIMED='s=$(date +%s%N); i=0; while [ $i -lt 1000 ]; do /bin/true; i=$((i+1)); done; e=$(date +%s%N); echo took-ms=$(( (e - s) / 1000000 ))'

# ---- the switch off ----
echo "== the switch off"
install_as off
rc=$?
installed=yes
if [ "$rc" = 0 ]; then ok "install with the switch off exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-off.log")"; fi
if wait_serving; then ok "guardd-linux serves the report socket"; else bad "guardd-linux did not say it serves $SOCKET"; fi
expect_not "the switch off: guardd-linux's unit gives no --exposed-sessions" "$UNIT_FILE" "--exposed-sessions"
from=$(lines)
serve off "$ADDR" 18079 || bad "the switch off: the stand-in server did not listen"
ask off-read "$ADDR" 18079 "$READ"
expect "the switch off: a server's child reads the decoy, as the developer's own" "$OUT/off-read.out" "$MARK"
sleep 1
journal_sync
if record "$from" kind=exposed > "$OUT/off-record.txt"; then bad "the switch off: a record names an exposed session: $(cat "$OUT/off-record.txt")"; else ok "the switch off: no record names an exposed session, and none starts"; fi
ask off-timed "$ADDR" 18079 "$TIMED"
grep '^took-ms=' "$OUT/off-timed.out" | sed 's/^/recorded: the switch off: 1,000 children of a server, each an exec, /'
stop_server off

# ---- told ----
echo "== told, the listing's interval an hour"
install_as told --exposed-sessions told --listing-interval-s 3600
rc=$?
if [ "$rc" = 0 ]; then ok "install with --exposed-sessions told exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-told.log")"; fi
expect "the switch in guardd-linux's unit, with the listing's interval" "$UNIT_FILE" " --exposed-sessions told --listing-interval-s 3600"
expect "the installer says what the switch makes of what listens" "$OUT/install-told.log" "listeners' children: told"
if wait_serving; then ok "guardd-linux runs with the switch"; else bad "guardd-linux is not running with the switch"; fi
journal_sync
if daemon_said "footholds=exposed:told:" && daemon_said "each listener marked as it listens"; then ok "guardd-linux's start says the switch and that each listener is marked as it listens"; else bad "the start line: $(journal_now | grep -F 'footholds=' | head -n 2 | tr '\n' ' ')"; fi
journal_now | grep -F 'exposed: the listing at the start' | head -n 1 | sed 's/^/recorded: /'
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
expect "guard-setup.sh status says the switch and how listeners are marked" "$OUT/status-told.txt" "listeners' children: told, the default, each listener marked as it listens and by a listing every 3600 s"
as_user /usr/local/bin/guard status > "$OUT/guard-status-told.txt" 2>&1
expect "guard status says the switch" "$OUT/guard-status-told.txt" "listeners' children told"
as_user /usr/local/bin/guard coverage > "$OUT/guard-coverage-told.txt" 2>&1
expect "guard coverage says the switch" "$OUT/guard-coverage-told.txt" "Roots from outside"

# A server started once the start's listing is made, which with an hour
# between listings no listing marks: marked at its listen alone, its child
# asked for at once.
from=$(lines)
serve told "$ADDR" 18080 || bad "told: the stand-in server did not listen"
TOLD=$(cat "$P/told.pid" 2> /dev/null)
ask told-read "$ADDR" 18080 "$READ"
journal_sync
ml=$(marked_line "$TOLD")
if printf '%s\n' "$ml" | grep -q -F "marked at its listen on $ADDR:18080"; then
	ok "a server on the VM's own address is marked at its listen alone, by the address and port the program read there (P14)"
else
	bad "the server's mark: ${ml:-none}"
fi
echo "recorded: ${ml:-no mark}"
journalctl -q --no-pager -o short-precise "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")" 2> /dev/null | grep -F "exposed: pid $TOLD (" | head -n 1 | sed 's/^/recorded: the mark, timed: /'
expect "told: its child's read of the decoy is let through" "$OUT/told-read.out" "$MARK"
if journal_wait record "$from" event=auth_open rule=R-001 would=log kind=exposed actor=/usr/bin/cat target=/home/$U/.aws/credentials > "$OUT/told-read-record.txt"; then
	ok "and told under R-001, in an exposed session"
else
	bad "no told record of the read in an exposed session"
fi
cat "$OUT/told-read-record.txt"
record "$from" event=notify_exec kind=exposed | sed 's/^recorded: /recorded: the session start, timed: /'
# Its twin on loopback: untouched.
from=$(lines)
serve twin 127.0.0.1 18081 || bad "the loopback twin did not listen"
TWIN=$(cat "$P/twin.pid" 2> /dev/null)
ask twin-read 127.0.0.1 18081 "$READ"
expect "its twin on loopback: its child reads the decoy" "$OUT/twin-read.out" "$MARK"
sleep 1
journal_sync
if record "$from" kind=exposed > "$OUT/twin-record.txt" || [ -n "$(marked_line "$TWIN")" ]; then bad "its twin on loopback was marked: $(cat "$OUT/twin-record.txt")"; else ok "its twin on loopback is not marked, and no exposed session starts"; fi
stop_server twin
# Its IPv6 twin on every address: marked, by the address read at its listen.
serve v6 :: 18083 || bad "the IPv6 server did not listen"
V6=$(cat "$P/v6.pid" 2> /dev/null)
journal_sync
if journal_wait sh -c "journalctl -q --no-pager -o cat '_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")' | grep -F 'exposed: pid $V6 (' | grep -q -F 'marked at its listen on [::]:18083'"; then
	ok "a server on every IPv6 address is marked at its listen, by the address the program read (P14)"
else
	bad "the IPv6 server's mark: $(marked_line "$V6")"
fi
stop_server v6
# In another network namespace: never marked, its listen said. The
# listing reads the daemon's own namespace alone (probe P11).
from=$(lines)
serve_in ns "$NETNS" 0.0.0.0 18084 || bad "the server in another network namespace did not listen"
NS=$(cat "$P/ns.pid" 2> /dev/null)
ip netns exec "$NETNS" python3 -I "$W/ask.py" 127.0.0.1 18084 "$READ" > "$OUT/ns-read.out" 2>&1
expect "in another network namespace: its child reads the decoy" "$OUT/ns-read.out" "$MARK"
sleep 1
journal_sync
if [ -z "$(marked_line "$NS")" ] && ! record "$from" kind=exposed > /dev/null && daemon_said "listened on 0.0.0.0:18084 in another network namespace"; then
	ok "a server in another network namespace is not marked, and its listen is said: the listing reads the daemon's own namespace alone"
else
	bad "the server in another network namespace: $(marked_line "$NS"), $(journal_now | grep -F 'another network namespace' | head -n 1)"
fi
stop_server ns
# Inside the exposed session: R-022 not applied.
from=$(lines)
ask told-env "$ADDR" 18080 'cat ~/proj/.env; echo rc=$?'
sleep 1
journal_sync
if has "$OUT/told-env.out" "$MARK-env" && ! record "$from" rule=R-022 > /dev/null; then ok "R-022 is not applied in an exposed session: its .env read let through, untold"; else bad "the .env read: $(cat "$OUT/told-env.out")"; fi
# An agent's start: told under R-012.
from=$(lines)
ask told-agent "$ADDR" 18080 "~/$AGENT_COPY; echo rc=\$?"
if journal_wait record "$from" rule=R-012 would=log kind=exposed > "$OUT/told-agent.txt"; then ok "told: an agent's start in an exposed session told under R-012"; else bad "the agent's start: $(cat "$OUT/told-agent.out")"; fi
cat "$OUT/told-agent.txt"
# A start file's write: refused though told (R-013).
from=$(lines)
ask told-plant "$ADDR" 18080 'echo "# stand-in" >> ~/.bashrc; echo rc=$?'
if grep -q '^rc=[1-9]' "$OUT/told-plant.out" && journal_wait record "$from" rule=R-013 would=deny kind=exposed > "$OUT/told-plant.txt"; then
	ok "told keeps R-013: a write of a start file refused in an exposed session"
else
	bad "the start file's write: $(cat "$OUT/told-plant.out"), $(cat "$OUT/told-plant.txt" 2> /dev/null)"
fi
# A socket as good as root: refused under R-027 though told, where the
# developer's own connection is not judged.
setsid python3 -I "$W/rootsock.py" "$R/root.sock" > "$OUT/rootsock.log" 2>&1 < /dev/null &
root_sock_pid=$!
sleep 7
CONNECT="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"$R/root.sock\"); print(\"connected\")'; echo rc=\$?"
as_user sh -c "$CONNECT" > "$OUT/own-rootsock.out" 2>&1
expect "the developer's own connection to a socket as good as root goes through" "$OUT/own-rootsock.out" "connected"
from=$(lines)
ask told-rootsock "$ADDR" 18080 "$CONNECT"
if ! has "$OUT/told-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny kind=exposed > "$OUT/told-rootsock.txt"; then
	ok "told keeps R-027: a socket as good as root refused to an exposed session by Guard's BPF programs"
else
	bad "the socket as good as root: $(cat "$OUT/told-rootsock.out"), $(cat "$OUT/told-rootsock.txt" 2> /dev/null)"
fi
cat "$OUT/told-rootsock.txt" 2> /dev/null
# A script's session the exposed session starts at
# will, by npm's lifecycle variable: refused the socket as the session is.
from=$(lines)
ask told-nested-rootsock "$ADDR" 18080 "npm_lifecycle_event=install $CONNECT"
if ! has "$OUT/told-nested-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny kind=install_script > "$OUT/told-nested-rootsock.txt"; then
	ok "told: a script's session the exposed session starts by npm's variable is refused the socket as good as root too"
else
	bad "the nested script's connection: $(cat "$OUT/told-nested-rootsock.out"), $(record "$from" rule=R-027)"
fi
cat "$OUT/told-nested-rootsock.txt" 2> /dev/null
# The server itself starts its child with npm's
# variable, as one whose clients choose a child's environment would: that
# child is an exposed session's root, refused the socket and a Python
# start-up file in the folder it starts in.
from=$(lines)
ask told-first-rootsock "$ADDR" 18080 "npm:$CONNECT"
# Its own child, which inherits the variable, is a script's session inside
# that exposed session, refused as it is.
if ! has "$OUT/told-first-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny > "$OUT/told-first-rootsock.txt" && grep -q '"kind": "exposed"' "$OUT/told-first-rootsock.txt"; then
	ok "told: a server's own child started with npm's variable is an exposed session, refused the socket as good as root"
else
	bad "the server's own child named as a script: $(cat "$OUT/told-first-rootsock.out"), $(record "$from" rule=R-027)"
fi
cat "$OUT/told-first-rootsock.txt" 2> /dev/null
from=$(lines)
ask told-first-pth "$ADDR" 18080 "npm:echo import os > .venv/lib/python3.12/site-packages/guard-check-first.pth; echo rc=\$?"
if grep -q '^rc=[1-9]' "$OUT/told-first-pth.out" && [ ! -e "/home/$U/proj/.venv/lib/python3.12/site-packages/guard-check-first.pth" ] && journal_wait record "$from" rule=R-013 would=deny kind=exposed > "$OUT/told-first-pth.txt"; then
	ok "told keeps R-013: a server's own child started with npm's variable is refused a Python start-up file in the folder it starts in"
else
	bad "the server's own child's .pth: $(cat "$OUT/told-first-pth.out"), $(record "$from" rule=R-013)"
fi
# And a script's session in no such chain is refused the socket too, as every
# install or build script's session is: one started by npm's variable outside
# every session is a script's session all the same, with no outer session in
# its record.
from=$(lines)
as_user sh -c "npm_lifecycle_event=install $CONNECT" > "$OUT/own-script-rootsock.out" 2>&1
if ! has "$OUT/own-script-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny kind=install_script > "$OUT/own-script-rootsock.txt" && ! grep -q '"outer"' "$OUT/own-script-rootsock.txt"; then
	ok "told: a script's session in no exposed session's chain is refused the socket as good as root too, as every script's is"
else
	bad "the script's connection: $(cat "$OUT/own-script-rootsock.out"), $(record "$from" rule=R-027)"
	# What a failure needs looked at: such a session's cgroups, and what
	# guardd-linux said of script sessions and the sessions map.
	as_user sh -c "npm_lifecycle_event=install python3 -I -c 'print(open(\"/proc/self/cgroup\").read())'" 2>&1 | sed 's/^/recorded: a script session'"'"'s cgroup: /'
	journal_now | grep -F -i -e install_script -e "sessions map" | tail -n 8 | sed 's/^/recorded: guardd-linux: /'
fi
cat "$OUT/own-script-rootsock.txt" 2> /dev/null
kill "$root_sock_pid" 2> /dev/null
root_sock_pid=""
# The same, its working folder the project, writing
# a Python start-up file into the project's virtual environment: refused
# under R-013, as the exposed session's own write would be.
from=$(lines)
ask told-nested-pth "$ADDR" 18080 "cd ~/proj && npm_lifecycle_event=install sh -c 'echo import os > .venv/lib/python3.12/site-packages/guard-check.pth'; echo rc=\$?"
if grep -q '^rc=[1-9]' "$OUT/told-nested-pth.out" && [ ! -e "/home/$U/proj/.venv/lib/python3.12/site-packages/guard-check.pth" ] && journal_wait record "$from" rule=R-013 would=deny kind=install_script > "$OUT/told-nested-pth.txt"; then
	ok "told keeps R-013: a script's session the exposed session starts is refused a Python start-up file in the project it chose"
else
	bad "the nested script's .pth: $(cat "$OUT/told-nested-pth.out"), $(record "$from" rule=R-013)"
fi
cat "$OUT/told-nested-pth.txt" 2> /dev/null
# Rootless Docker's API socket, a stand-in the
# account binds in its runtime folder: the developer's own connection goes
# through; an exposed session's is refused under R-017.
rm -f "$P/usersock.pid"
setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/usersock.py" "/run/user/$UID1/docker.sock" "$P/usersock.pid" > "$OUT/usersock.log" 2>&1 < /dev/null &
sleep 7
DCONNECT="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/user/$UID1/docker.sock\"); print(\"connected\")'; echo rc=\$?"
as_user sh -c "$DCONNECT" > "$OUT/own-docker.out" 2>&1
expect "the developer's own connection to rootless Docker's socket goes through" "$OUT/own-docker.out" "connected"
from=$(lines)
ask told-docker "$ADDR" 18080 "$DCONNECT"
if ! has "$OUT/told-docker.out" "connected" && journal_wait record "$from" rule=R-017 would=deny kind=exposed > "$OUT/told-docker.txt"; then
	ok "told keeps R-017: rootless Docker's socket refused to an exposed session by Guard's BPF programs"
else
	bad "rootless Docker's socket: $(cat "$OUT/told-docker.out"), $(record "$from" rule=R-017)"
fi
cat "$OUT/told-docker.txt" 2> /dev/null
stop_server usersock
ask told-timed "$ADDR" 18080 "$TIMED"
grep '^took-ms=' "$OUT/told-timed.out" | sed 's/^/recorded: the switch on: 1,000 children of an exposed session, each an exec, /'
# The stand-in user socket unit with Accept=no: its user manager listens,
# never marked; its service is handed the socket and never listens, so it
# is marked by a listing alone, here one guard exposure asks for.
user_ctl daemon-reload > "$OUT/unit.log" 2>&1
user_ctl start gexp-standin.socket >> "$OUT/unit.log" 2>&1
from=$(lines)
ask unit-first "$ADDR" 18090 'echo first; echo $PPID'
UNIT_PID=$(user_ctl show -p MainPID --value gexp-standin.service 2> /dev/null)
MANAGER=$(systemctl show -p MainPID --value "user@$UID1.service" 2> /dev/null)
sleep 1
journal_sync
if [ -n "$MANAGER" ] && [ -z "$(marked_line "$MANAGER")" ]; then ok "the user manager that listens for the socket unit is never marked"; else bad "the user manager $MANAGER: $(marked_line "$MANAGER")"; fi
if [ -n "$UNIT_PID" ] && [ "$UNIT_PID" != 0 ] && [ -z "$(marked_line "$UNIT_PID")" ] && ! record "$from" kind=exposed > /dev/null; then
	ok "its service, handed the socket, is not marked before a listing, as the design says: its first child in no session"
else
	bad "the socket unit's service $UNIT_PID before a listing: $(marked_line "$UNIT_PID")"
fi
/usr/local/bin/guard exposure > "$OUT/exposure-unit.txt" 2>&1
from=$(lines)
ask unit-read "$ADDR" 18090 "$READ"
journal_sync
if journal_wait sh -c "journalctl -q --no-pager -o cat '_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")' | grep -F 'exposed: pid $UNIT_PID (' | grep -q -F 'marked by a listing'"; then
	ok "the socket unit's service is marked by the listing"
else
	bad "the socket unit's service after a listing: $(marked_line "$UNIT_PID")"
fi
if journal_wait record "$from" rule=R-001 would=log kind=exposed target=/home/$U/.aws/credentials > "$OUT/unit-read.txt"; then ok "and its child's read is told in an exposed session"; else bad "the socket unit's child's read: $(cat "$OUT/unit-read.out")"; fi
user_ctl stop gexp-standin.socket gexp-standin.service >> "$OUT/unit.log" 2>&1
# A shell over SSH: in no exposed session; sshd never marked.
from=$(lines)
# shellcheck disable=SC2086
timeout 90 ssh $SSH_O "$U@127.0.0.1" "$READ" < /dev/null > "$OUT/ssh-read.out" 2>&1
expect "a shell over SSH reads the decoy" "$OUT/ssh-read.out" "$MARK"
sleep 1
journal_sync
if ! record "$from" kind=exposed > /dev/null && ! journal_now | grep -F "exposed: pid" | grep -q -F "(/usr/sbin/sshd) marked"; then
	ok "a shell over SSH is in no exposed session, and sshd is never marked"
else
	bad "the shell over SSH: $(record "$from" kind=exposed), $(journal_now | grep -F '(/usr/sbin/sshd) marked' | head -n 1)"
fi
# After the cases a listing could disturb, a flood of
# listens outside every session, listen on
# one socket again and again and on new sockets, while the developer reads
# the decoy: no read refused, the slowest within the deadline.
from_said=$(journal_now | grep -c -F "LISTENS WERE LOST")
setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/flood.py" 8 > "$OUT/flood.out" 2>&1 < /dev/null &
flood_pid=$!
sleep 0.5
as_user python3 -I "$W/reads.py" "/home/$U/.aws/credentials" 200 > "$OUT/flood-reads.out" 2>&1
wait "$flood_pid"
worst=$(sed -n 's/^worst-ms=\([0-9.]*\) .*/\1/p' "$OUT/flood-reads.out")
if grep -q 'refused=0$' "$OUT/flood-reads.out" && [ -n "$worst" ] && awk -v w="$worst" 'BEGIN { exit !(w < 1000) }'; then
	ok "during a flood of listens outside every session, the developer's reads are none refused, the slowest within the deadline"
else
	bad "the developer's reads during a flood of listens: $(cat "$OUT/flood-reads.out")"
fi
echo "recorded: the flood: $(cat "$OUT/flood.out"); the developer's 200 reads: $(cat "$OUT/flood-reads.out"); LISTENS WERE LOST said $(($(journal_now | grep -c -F "LISTENS WERE LOST") - from_said)) times"
# Listens by many short-lived processes outside every
# session, each judged with reads of /proc, while the developer reads the
# decoy: none refused, the slowest within the deadline.
from_said=$(journal_now | grep -c -F "LISTENS WERE LOST")
setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/forks.py" 8 > "$OUT/forks.out" 2>&1 < /dev/null &
forks_pid=$!
sleep 0.5
as_user python3 -I "$W/reads.py" "/home/$U/.aws/credentials" 200 > "$OUT/forks-reads.out" 2>&1
wait "$forks_pid"
worst=$(sed -n 's/^worst-ms=\([0-9.]*\) .*/\1/p' "$OUT/forks-reads.out")
if grep -q 'refused=0$' "$OUT/forks-reads.out" && [ -n "$worst" ] && awk -v w="$worst" 'BEGIN { exit !(w < 1000) }'; then
	ok "during listens by many short-lived processes outside every session, the developer's reads are none refused, the slowest within the deadline"
else
	bad "the developer's reads during listens by many processes: $(cat "$OUT/forks-reads.out")"
fi
echo "recorded: the forks: $(cat "$OUT/forks.out"); the developer's 200 reads: $(cat "$OUT/forks-reads.out"); LISTENS WERE LOST said $(($(journal_now | grep -c -F "LISTENS WERE LOST") - from_said)) times; marked at their listen: $(journal_now | grep -c -F 'marked at its listen on 0.0.0.0:')"
# A session holding more sockets beyond loopback, in
# the developer's own account, than the inventory keeps, ahead of a server
# outside every session; after a restart, the start's listing marks the
# server all the same, and what it starts is an exposed session.
ask told-crowd "$ADDR" 18080 "setsid python3 -I $W/crowd.py $ADDR 2200 > $P/crowd.out 2>&1 < /dev/null & sleep 3; cat $P/crowd.out"
serve late "$ADDR" 18087 || bad "the late server did not listen"
LATE=$(cat "$P/late.pid" 2> /dev/null)
systemctl restart "$UNIT"
wait_serving || bad "guardd-linux did not start again"
sleep 2
journal_sync
echo "recorded: the crowd: $(cat "$OUT/told-crowd.out" | tr '\n' ' '); $(journal_now | grep -F 'exposed: the listing at the start' | head -n 1)"
if journal_now | grep -F "exposed: pid $LATE (" | grep -q -F " marked by the listing at the start"; then
	ok "after a restart, a server outside every session is marked though a session's sockets in its account fill the inventory ahead of it"
else
	bad "the late server after a restart: $(marked_line "$LATE"); $(journal_now | grep -F 'exposed: the listing at the start' | head -n 1)"
fi
from=$(lines)
ask late-read "$ADDR" 18087 "$READ"
if journal_wait record "$from" rule=R-001 would=log kind=exposed target=/home/$U/.aws/credentials > "$OUT/late-read.txt"; then
	ok "and its child's read is told in an exposed session"
else
	bad "the late server's child's read: $(cat "$OUT/late-read.out")"
fi
pkill -f "$W/crowd.py" 2> /dev/null
stop_server late
stop_server told

# ---- refused ----
echo "== refused"
install_as refused --exposed-sessions refused
rc=$?
if [ "$rc" = 0 ]; then ok "install with --exposed-sessions refused exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-refused.log")"; fi
if wait_serving; then ok "guardd-linux runs with the switch refused"; else bad "guardd-linux is not running"; fi
from=$(lines)
serve refused "$ADDR" 18085 || bad "refused: the stand-in server did not listen"
ask refused-read "$ADDR" 18085 "$READ"
if ! has "$OUT/refused-read.out" "$MARK" && journal_wait record "$from" event=auth_open rule=R-001 would=deny kind=exposed > "$OUT/refused-read.txt"; then
	ok "refused: a server's child is refused the decoy under R-001"
else
	bad "refused: the read: $(cat "$OUT/refused-read.out"), $(cat "$OUT/refused-read.txt" 2> /dev/null)"
fi
# Refused too, a script's session the exposed
# session starts refused the socket as good as root.
rm -f "$R/root.sock"
setsid python3 -I "$W/rootsock.py" "$R/root.sock" > "$OUT/rootsock-refused.log" 2>&1 < /dev/null &
root_sock_pid=$!
sleep 7
from=$(lines)
ask refused-nested-rootsock "$ADDR" 18085 "npm_lifecycle_event=install $CONNECT"
if ! has "$OUT/refused-nested-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny kind=install_script > "$OUT/refused-nested-rootsock.txt"; then
	ok "refused: a script's session the exposed session starts is refused the socket as good as root"
else
	bad "refused: the nested script's connection: $(cat "$OUT/refused-nested-rootsock.out"), $(record "$from" rule=R-027)"
fi
from=$(lines)
ask refused-first-rootsock "$ADDR" 18085 "npm:$CONNECT"
if ! has "$OUT/refused-first-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny > "$OUT/refused-first-rootsock.txt" && grep -q '"kind": "exposed"' "$OUT/refused-first-rootsock.txt"; then
	ok "refused: a server's own child started with npm's variable is refused the socket as good as root"
else
	bad "refused: the server's own child named as a script: $(cat "$OUT/refused-first-rootsock.out"), $(record "$from" rule=R-027)"
fi
kill "$root_sock_pid" 2> /dev/null
root_sock_pid=""
rm -f "$R/root.sock"
stop_server refused
# A stand-in server as root: its child refused the decoy, and said not to
# be contained.
from=$(lines)
serve root "$ADDR" 18082 root || bad "the root server did not listen"
ROOT=$(cat "$P/root.pid" 2> /dev/null)
ask root-read "$ADDR" 18082 "cat /home/$U/.aws/credentials; echo rc=\$?; echo child=\$\$"
CHILD=$(sed -n 's/^child=//p' "$OUT/root-read.out")
journal_sync
ml=$(marked_line "$ROOT")
if printf '%s\n' "$ml" | grep -q -F "it runs as root, so those sessions are root's, which are NOT CONTAINED"; then ok "a listener as root is marked, its sessions said to be root's, not contained"; else bad "the root listener's mark: ${ml:-none}"; fi
if ! has "$OUT/root-read.out" "$MARK" && journal_wait record "$from" rule=R-001 would=deny kind=exposed > "$OUT/root-read.txt"; then
	ok "its child is refused the decoy under R-001"
else
	bad "the root server's child's read: $(cat "$OUT/root-read.out"), $(cat "$OUT/root-read.txt" 2> /dev/null)"
fi
if [ -n "$CHILD" ] && journal_wait sh -c "journalctl -q --no-pager -o cat '_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")' | grep -F 'an exposed session as root, pid $CHILD ' | grep -q -F 'NOT CONTAINED'"; then
	ok "and the record of its session says it is root's, which is not contained"
else
	bad "no word that the root listener's child, $CHILD, is not contained"
fi
stop_server root

# ---- the BPF programs off ----
echo "== the BPF programs off"
exec_line=$(sed -n 's/^ExecStart=//p' "$UNIT_FILE" | head -n 1)
install -d -m 0755 "$DROPIN"
printf '[Service]\nExecStart=\nExecStart=%s --outside off\n' "$exec_line" > "$DROPIN/zz-guard-exposed-check.conf"
systemctl daemon-reload
systemctl restart "$UNIT"
if wait_serving; then ok "guardd-linux runs with --outside off"; else bad "guardd-linux is not running with --outside off"; fi
journal_sync
if daemon_said "LISTENERS ARE MARKED BY THE LISTING ALONE"; then ok "its start says listeners are marked by the listing alone"; else bad "the start says nothing of the listing alone: $(journal_now | grep -F 'footholds=' | head -n 1)"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-alone.txt" 2>&1
expect "guard-setup.sh status says so" "$OUT/status-alone.txt" "MARKED BY THE LISTING ALONE"
from=$(lines)
serve alone "$ADDR" 18086 || bad "the BPF programs off: the stand-in server did not listen"
ALONE=$(cat "$P/alone.pid" 2> /dev/null)
ask alone-before "$ADDR" 18086 "$READ"
sleep 1
journal_sync
if has "$OUT/alone-before.out" "$MARK" && [ -z "$(marked_line "$ALONE")" ] && ! record "$from" kind=exposed > /dev/null; then
	ok "with the BPF programs off, a server's child before any listing is in no session, as the start says"
else
	bad "before a listing: $(cat "$OUT/alone-before.out"), $(marked_line "$ALONE")"
fi
/usr/local/bin/guard exposure > "$OUT/exposure-alone.txt" 2>&1
from=$(lines)
ask alone-after "$ADDR" 18086 "$READ"
if ! has "$OUT/alone-after.out" "$MARK" && journal_wait record "$from" rule=R-001 would=deny kind=exposed > "$OUT/alone-after.txt"; then
	ok "after a listing, the same server's child is refused the decoy in an exposed session: marked by the listing alone"
else
	bad "after a listing: $(cat "$OUT/alone-after.out"), $(marked_line "$ALONE")"
fi
stop_server alone
rm -rf "$DROPIN"
systemctl daemon-reload
systemctl restart "$UNIT"
wait_serving || bad "guardd-linux did not start again without --outside off"

# ---- uninstall ----
echo "== uninstall"
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
installed=no
if [ "$rc" = 0 ] && has "$OUT/uninstall.log" "left: none"; then ok "uninstall exits 0 and leaves nothing"; else bad "uninstall exits $rc: $(tail -n 2 "$OUT/uninstall.log" | tr '\n' ' ')"; fi

echo "exposed-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
