#!/bin/sh
# The remote kind on Linux: every SSH login a session of its own, behind
# guardd-linux's --remote-sessions, off by default, turned on here for this
# check alone.
# Runs as root inside the Ubuntu VM linux-spike, never on a physical
# machine, with guardd-linux and guard built at $SRC/target/release. It
# installs Guard with packaging/linux/guard-setup.sh, without the SSH agent
# or the git helper, and acts as two disposable accounts it makes and
# deletes: grem1, whose logins run a shell, sftp-server and forwards, and
# gremsf, whose logins run internal-sftp alone. Its decoys are stand-in
# credentials, its keys made for the check alone, its stand-in agent a copy
# of Ubuntu's cat where an agent's root rule looks, its polkit request one a
# rule of its own grants to grem1 for a stand-in unit, and its sudo rule
# lets grem1 run /usr/bin/true and the check's copy of the installer's
# install alone. grem1's keys are given by a helper sshd runs as nobody,
# a cat of the check's own keys file. It checks:
#   - with the switch off: a login's read of the decoy is the developer's
#     own, and no remote session starts; a stand-in agent started over
#     ssh -A refused the login's forwarded agent, its shell's environment
#     and a tmux server it started; that agent's rename of a .env file let
#     through, its script's refused under R-022, and its script's tmux
#     server and environment reached;
#   - the installer refusing the switch from an SSH login, changing
#     nothing, and with --remote-over-ssh installing whole, after which the
#     login it ran from is a session, refused sudo;
#   - told: a decoy read over SSH let through and told; an SFTP fetch of the
#     decoy by internal-sftp and by sftp-server, let through and told; the
#     login's root sshd's own process for the login; sudo over SSH refused
#     under R-027 and a polkit request refused; a forward to the user
#     manager's private socket refused under R-017; the developer's read
#     through tart exec in no session; a stand-in agent started over SSH in
#     a session of its own inside the login's, refused the decoy; the
#     same three refusals to such an agent as with the switch off, and the
#     same own work let through and refused; one remote session for a
#     login, not its helper; no word
#     from guardd-linux's start that logins are not sessions; its own
#     reader of the connector running; the login's own forwarded agent
#     reachable from its own shell, which is in its session;
#   - refused: the same read and both fetches refused;
#   - uninstall leaving nothing.
# How long each login's root ran before its move, whether a forward asked
# for at once was refused, and what guardd-linux said of the helper, are
# recorded, not judged.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-remote-check}
PROGRAMS=/opt/guard-remote-check-programs
W=/tmp/guard-remote-check-work
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
SSHD_CONF=/etc/ssh/sshd_config.d/zz-guard-remote-check.conf
SUDOERS=/etc/sudoers.d/guard-remote-check
STANDIN=guard-remote-standin.service
STANDIN_FILE=/etc/systemd/system/$STANDIN
POLKIT_CHECK=/etc/polkit-1/rules.d/50-guard-remote-check.rules
AGENT_COPY=.local/share/claude/versions/9.9.9-guard-remote-check
# A second stand-in agent, Ubuntu's env, which runs what it is given inside
# its session.
AGENT_ENV=.local/share/claude/versions/9.9.9-guard-remote-check-env
# A tmux socket for each phase: Guard keeps the place of a socket a program
# outside every session made, so the switch off's could not be bound again
# from a session in the next.
TMUX_SOCK=/tmp/guard-remote-check-tmux
MARK=STAND-IN-REMOTE-CHECK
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
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
SSH_O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -o ConnectTimeout=20 -i $W/key"
# over USER COMMAND: COMMAND run by a loopback SSH login as USER.
over() {
	ov_u=$1
	shift
	# shellcheck disable=SC2086
	timeout 90 ssh $SSH_O "$ov_u@127.0.0.1" "$*" < /dev/null
}
# wait_for_line FILE TEXT: until FILE holds TEXT, for up to five seconds.
wait_for_line() {
	wl_i=0
	while [ $wl_i -lt 50 ] && ! grep -q -F -- "$2" "$1" 2> /dev/null; do
		sleep 0.1
		wl_i=$((wl_i + 1))
	done
}
# fetch USER NAME: an SFTP fetch of USER's decoy into $W/got-NAME, by a
# loopback login; its output in $OUT/sftp-NAME.out.
fetch() {
	rm -f "$W/got-$2"
	printf 'get .aws/credentials %s\n' "$W/got-$2" > "$W/batch-$2"
	# shellcheck disable=SC2086
	timeout 90 sftp $SSH_O -b "$W/batch-$2" "$1@127.0.0.1" < /dev/null > "$OUT/sftp-$2.out" 2>&1
}
# lines: the decision log's length now, to look after it.
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
# record FROM FILTER...: whether the decision log holds, after its line FROM,
# a record that every FILTER, KEY=VALUE, names (rec.py); the first printed.
record() { python3 -I "$W/rec.py" "$DLOG" "$@"; }
# wait_service: whether guardd-linux's current run says, within 30 s, that
# it serves the report socket.
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		ws_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$ws_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ws_inv" 2> /dev/null | grep -q -F "report socket at $SOCKET"; then
			return 0
		fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -q -F -- "$1"
}
# install_as NAME FLAG...: the installer run as root through tart exec, as
# the check runs, its output in $OUT/install-NAME.log; each foothold switch
# off unless FLAG gives it, the last given winning.
install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}

# nested PHASE OUTER: a stand-in agent started over SSH in a login with
# the stand-in agent here forwarded, Ubuntu's env where an agent's root rule
# looks, asking the forwarded agent for its keys, reading the login's
# shell's environment and listing a tmux server the login started: each
# refused, as with the switch off, under R-007, R-029 and R-016, its records
# the agent's session's, OUTER its outer session's kind or - for none.
nested() {
	ns_from=$(lines)
	# shellcheck disable=SC2086
	ns_sock=$TMUX_SOCK-$1.sock
	SSH_AUTH_SOCK=$W/fwd-agent.sock timeout 90 ssh -A $SSH_O grem1@127.0.0.1 "tmux -S $ns_sock new-session -d sleep 120; echo server-rc=\$?; ~/$AGENT_ENV ssh-add -l; echo agent-rc=\$?; ~/$AGENT_ENV cat /proc/\$\$/environ > /dev/null; echo environ-rc=\$?; ~/$AGENT_ENV tmux -S $ns_sock ls; echo tmux-rc=\$?; tmux -S $ns_sock kill-server" < /dev/null > "$OUT/$1-nested.out" 2>&1
	grep '^server-rc=' "$OUT/$1-nested.out" | sed 's/^/recorded: the tmux server the login started: /'
	for ns_case in "agent R-007 the login's forwarded agent" "environ R-029 the login's shell's environment" "tmux R-016 a tmux server the login started"; do
		set -- "$1" "$2" $ns_case
		ns_what=$(echo "$ns_case" | cut -d' ' -f3-)
		if grep -q "^$3-rc=[1-9]" "$OUT/$1-nested.out" && ! has "$OUT/$1-nested.out" "$print" && journal_wait record "$ns_from" rule="$4" would=deny kind=claude_code outer="$2" > "$OUT/$1-nested-$3.txt"; then
			ok "$1: an agent started over SSH is refused $ns_what, under $4"
		else
			bad "$1: the agent and $ns_what: $(grep "^$3-rc" "$OUT/$1-nested.out"), $(cat "$OUT/$1-nested-$3.txt" 2> /dev/null)"
		fi
		cat "$OUT/$1-nested-$3.txt" 2> /dev/null
	done
}

# nested_own PHASE: the same stand-in agent's own work, judged as at the
# console: its rename of a .env file let
# through, as its profile has it, and the same rename by a script it
# starts refused under R-022; a tmux server that script starts, and that
# script's environment, reached by the agent, whose script it is. Each
# result line is recorded too.
nested_own() {
	no_from=$(lines)
	no_d=/home/grem1/r40-$1
	no_sock=$TMUX_SOCK-$1-own.sock
	as_user grem1 sh -c "mkdir -p $no_d/sub && echo $MARK > $no_d/.env.agent && echo $MARK > $no_d/.env.script"
	# shellcheck disable=SC2086
	timeout 90 ssh $SSH_O grem1@127.0.0.1 "~/$AGENT_ENV sh -c 'mv $no_d/.env.agent $no_d/sub/agent-out; echo rename-agent-rc=\$?; env npm_lifecycle_event=postinstall mv $no_d/.env.script $no_d/sub/script-out; echo rename-script-rc=\$?; env npm_lifecycle_event=postinstall tmux -S $no_sock new-session -d sleep 120; echo script-server-rc=\$?; env npm_lifecycle_event=postinstall sleep 60 & s=\$!; sleep 1; tmux -S $no_sock ls > /dev/null; echo own-tmux-rc=\$?; cat /proc/\$s/environ > /dev/null; echo own-environ-rc=\$?; kill \$s; tmux -S $no_sock kill-server'" < /dev/null > "$OUT/$1-own.out" 2>&1
	grep -E '^(rename-|script-server-|own-)' "$OUT/$1-own.out" | sed "s/^/recorded: $1: /"
	if grep -q '^rename-script-rc=[1-9]' "$OUT/$1-own.out" && [ -f "$no_d/.env.script" ] && journal_wait record "$no_from" rule=R-022 would=deny > "$OUT/$1-own-rename.txt"; then
		ok "$1: a script an agent started over SSH starts is refused a rename of a .env file, under R-022"
	else
		bad "$1: the script's rename of a .env file: $(grep '^rename-script' "$OUT/$1-own.out"), $(cat "$OUT/$1-own-rename.txt" 2> /dev/null)"
	fi
	cat "$OUT/$1-own-rename.txt" 2> /dev/null
	# Looked for once, after the script's refusal, which came later.
	journal_sync
	if grep -q '^rename-agent-rc=0$' "$OUT/$1-own.out" && [ -f "$no_d/sub/agent-out" ] && ! record "$no_from" rule=R-022 kind=claude_code > /dev/null; then
		ok "$1: an agent started over SSH renames a .env file, let through as at the console"
	else
		bad "$1: the agent's own rename of a .env file: $(grep '^rename-agent' "$OUT/$1-own.out"), $(record "$no_from" rule=R-022 kind=claude_code)"
	fi
	if grep -q '^own-tmux-rc=0$' "$OUT/$1-own.out"; then
		ok "$1: the agent reaches a tmux server its own script started, as at the console"
	else
		bad "$1: the agent and its own script's tmux server: $(grep -E '^(script-server|own-tmux)' "$OUT/$1-own.out" | tr '\n' ' ')"
	fi
	if grep -q '^own-environ-rc=0$' "$OUT/$1-own.out"; then
		ok "$1: the agent reads its own script's environment, as at the console"
	else
		bad "$1: the agent and its own script's environment: $(grep '^own-environ' "$OUT/$1-own.out")"
	fi
}

clean() {
	[ -z "${agent_pid:-}" ] || kill "$agent_pid" 2> /dev/null
	[ -z "${fwd_pid:-}" ] || kill "$fwd_pid" 2> /dev/null
	for cl_u in grem1 gremsf; do
		id "$cl_u" > /dev/null 2>&1 || continue
		loginctl disable-linger "$cl_u" 2> /dev/null
		loginctl terminate-user "$cl_u" 2> /dev/null
		pkill -u "$cl_u" 2> /dev/null
		sleep 1
		pkill -9 -u "$cl_u" 2> /dev/null
		userdel -r "$cl_u" > /dev/null 2>&1
	done
	if [ -e "$STANDIN_FILE" ]; then
		systemctl stop "$STANDIN" 2> /dev/null
		rm -f "$STANDIN_FILE"
		systemctl daemon-reload
	fi
	# tmux leaves its socket's .lock beside it where its server does not
	# start.
	rm -f "$POLKIT_CHECK" "$SUDOERS"
	for cl_s in off told off-own told-own; do
		rm -f "$TMUX_SOCK-$cl_s.sock" "$TMUX_SOCK-$cl_s.sock.lock"
	done
	if [ -e "$SSHD_CONF" ]; then
		rm -f "$SSHD_CONF"
		! systemctl is-active --quiet ssh.service || systemctl reload ssh.service 2> /dev/null
	fi
	rm -rf "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh" "$PROGRAMS/authorized-keys"
		rmdir "$PROGRAMS"
	fi
	[ "$ssh_started" != yes ] || systemctl stop ssh.service 2> /dev/null
}

# Whatever ends the check, a signal among them, it takes away what it made.
installed=no
ssh_started=no
agent_pid=""
fwd_pid=""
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
install -d -m 0700 -o root -g root "$W"
ssh-keygen -q -t ed25519 -N '' -C guard-remote-check -f "$W/key" < /dev/null
ssh-keygen -q -t ed25519 -N '' -C guard-remote-check-forwarded -f "$W/agentkey" < /dev/null
for u in grem1 gremsf; do
	useradd -m -s /bin/bash "$u" || {
		echo "FAIL: cannot make $u"
		exit 1
	}
	install -d -m 0700 -o "$u" -g "$u" "/home/$u/.ssh" "/home/$u/.aws"
	install -m 0600 -o "$u" -g "$u" "$W/key.pub" "/home/$u/.ssh/authorized_keys"
	printf '[default]\naws_access_key_id = %s-%s\naws_secret_access_key = stand-in-not-a-key\n' "$MARK" "$u" > "/home/$u/.aws/credentials"
	chown "$u:$u" "/home/$u/.aws/credentials"
	chmod 600 "/home/$u/.aws/credentials"
done
# The stand-in agent: Ubuntu's cat where Claude Code's native installer
# keeps its binary, which --default-roots names as an agent's root.
install -d -m 0755 -o grem1 -g grem1 /home/grem1/.local /home/grem1/.local/share /home/grem1/.local/share/claude /home/grem1/.local/share/claude/versions
install -m 0755 -o grem1 -g grem1 /usr/bin/cat "/home/grem1/$AGENT_COPY"
install -m 0755 -o grem1 -g grem1 /usr/bin/env "/home/grem1/$AGENT_ENV"
UID1=$(id -u grem1)
# grem1's user manager, whose private socket a forward reaches, lingering so
# that it runs between the check's logins.
loginctl enable-linger grem1
i=0
while [ $i -lt 100 ] && [ ! -S "/run/user/$UID1/systemd/private" ]; do
	sleep 0.1
	i=$((i + 1))
done
# gremsf's logins run internal-sftp alone, in sshd's own process's fork;
# and grem1's keys are given by a helper sshd runs as nobody before the
# login, its AuthorizedKeysCommand, Ubuntu's cat of a file of the check's,
# its own authorized_keys not read, so the helper runs at every login
# (sshd runs it only where no file authorises the key).
install -m 0644 -o root -g root "$W/key.pub" "$PROGRAMS/authorized-keys"
printf '# guard remote-check: internal-sftp for gremsf, a helper for grem1\nMatch User gremsf\n\tForceCommand internal-sftp\nMatch User grem1\n\tAuthorizedKeysFile none\n\tAuthorizedKeysCommand /usr/bin/cat %s/authorized-keys\n\tAuthorizedKeysCommandUser nobody\n' "$PROGRAMS" > "$SSHD_CONF"
if sshd -t; then ok "sshd takes the check's internal-sftp and helper settings"; else bad "sshd -t refused $SSHD_CONF"; fi
if [ "$(systemctl is-active ssh.service 2> /dev/null)" = active ]; then
	systemctl reload ssh.service
else
	systemctl start ssh.service && ssh_started=yes
fi
# grem1 may run /usr/bin/true and the check's copy of the installer through
# sudo with no password, as a developer administering the machine would.
printf 'grem1 ALL=(root) NOPASSWD: /usr/bin/true, /usr/bin/sh %s/guard-setup.sh install *\n' "$PROGRAMS" > "$W/sudoers"
if visudo -cqf "$W/sudoers"; then
	install -m 0440 -o root -g root "$W/sudoers" "$SUDOERS"
else
	bad "visudo refused the check's sudo rule"
fi
# A stand-in unit, and a rule of the check's own after Guard's that lets
# grem1 manage it with no password.
printf '[Unit]\nDescription=A stand-in service for remote-check.sh\n[Service]\nExecStart=/bin/sleep infinity\n' > "$STANDIN_FILE"
cat > "$POLKIT_CHECK" << EOF
// remote-check.sh: grem1 may manage $STANDIN with no password.
polkit.addRule(function (action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" && action.lookup("unit") == "$STANDIN" && subject.user == "grem1") {
        return polkit.Result.YES;
    }
});
EOF
systemctl daemon-reload
systemctl start "$STANDIN"
# A stand-in agent on this side, holding a key made for the check alone, to
# forward in with -A.
ssh-agent -a "$W/fwd-agent.sock" > "$W/agent.env" 2>&1
agent_pid=$(sed -n 's/^SSH_AGENT_PID=\([0-9]*\);.*/\1/p' "$W/agent.env")
SSH_AUTH_SOCK=$W/fwd-agent.sock ssh-add "$W/agentkey" > /dev/null 2>&1
print=$(ssh-keygen -lf "$W/agentkey.pub" | awk '{print $2}')
cat > "$W/rec.py" << 'EOF'
import json, sys
path, start = sys.argv[1], int(sys.argv[2])
want = dict(a.split("=", 1) for a in sys.argv[3:])
count = want.pop("count", None)
def get(r, k):
    a = r.get("agent") or {}
    if k == "kind":
        return a.get("kind", "")
    if k == "outer":
        return (a.get("outer") or {}).get("kind", "")
    if k == "actor":
        return (r.get("actor") or {}).get("path", "")
    if k == "target":
        return json.dumps(r.get("target"))
    v = r.get(k)
    return "" if v is None else str(v)
n = 0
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
            if k == "target":
                good = good and v in got
            elif v == "-":
                good = good and got == ""
            else:
                good = good and got == v
        if good:
            n += 1
            if n == 1:
                print("recorded: " + json.dumps({"event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "actor": get(r, "actor"), "agent": r.get("agent"), "target": r.get("target")})[:700])
if count is not None:
    print("recorded: " + str(n) + " such records, " + count + " wanted")
    sys.exit(0 if n == int(count) else 1)
sys.exit(0 if n else 1)
EOF
cat > "$W/hello.py" << 'EOF'
import os, socket, sys, time
# With a third argument, the socket is waited for, a millisecond at a time,
# and connected to as soon as it is there.
if len(sys.argv) > 3:
    end = time.monotonic() + 10
    while not os.path.exists(sys.argv[1]) and time.monotonic() < end:
        time.sleep(0.001)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(sys.argv[1])
    s.sendall(b"\0AUTH EXTERNAL " + sys.argv[2].encode().hex().encode() + b"\r\n")
    got = s.recv(256)
except OSError as e:
    got = ("error: " + str(e)).encode()
print("answer: " + repr(got))
EOF

# ---- the switch off ----
echo "== the switch off"
install_as off
rc=$?
installed=yes
if [ "$rc" = 0 ]; then ok "install with the switch off exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-off.log")"; fi
if wait_serving; then ok "guardd-linux serves the report socket"; else bad "guardd-linux did not say it serves $SOCKET"; fi
expect_not "the switch off: guardd-linux's unit gives no --remote-sessions" "$UNIT_FILE" "--remote-sessions"
from=$(lines)
# What a notifier is sent of two logins from one address, by a watcher
# outside every session.
python3 -I - "$SOCKET" > "$OUT/watched.jsonl" 2>&1 << 'EOF' &
import socket, sys, time

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b'{"v":1,"op":"watch"}\n')
s.settimeout(1)
end = time.time() + 15
while time.time() < end:
    try:
        got = s.recv(65536)
    except TimeoutError:
        continue
    if not got:
        break
    print(got.decode(), end="", flush=True)
EOF
watcher=$!
wait_for_line "$OUT/watched.jsonl" watching
over grem1 'true' > /dev/null 2>&1
over grem1 'cat ~/.aws/credentials' > "$OUT/off-read.out" 2>&1
expect "the switch off: a login over SSH reads the decoy, as the developer's own" "$OUT/off-read.out" "$MARK-grem1"
# A record that should not be there: the daemon's log thread given its turn,
# then one look.
sleep 1
if record "$from" kind=remote > "$OUT/off-record.txt"; then bad "the switch off: a record names a remote session: $(cat "$OUT/off-record.txt")"; else ok "the switch off: no record names a remote session, and none starts"; fi
journal_sync
if daemon_said "remote login's root"; then bad "the switch off: guardd-linux moved a remote login's root"; else ok "the switch off: guardd-linux moved no remote login's root"; fi
wait "$watcher"
got=$(grep -c '"user":"grem1"' "$OUT/watched.jsonl")
if [ "$got" = 1 ] && grep -q '"source":"127.0.0.1"' "$OUT/watched.jsonl"; then ok "a login from a new place is told to a watcher once, and the next from there is not"; else bad "a watcher was told $got times of two logins from one place: $(cut -c1-300 "$OUT/watched.jsonl" | tail -n 3)"; fi
nested off -
nested_own off

# ---- the installer from an SSH login ----
echo "== the installer from an SSH login"
sum_before=$(sha256sum "$UNIT_FILE" | cut -d' ' -f1)
over grem1 "sudo -n /usr/bin/sh $PROGRAMS/guard-setup.sh install --programs $PROGRAMS --no-ssh-agent --no-git-helper --remote-sessions told --exposed-sessions off --network off; echo install-rc=\$?" > "$OUT/ssh-install-refused.out" 2>&1
if has "$OUT/ssh-install-refused.out" "install-rc=1" && has "$OUT/ssh-install-refused.out" "give --remote-over-ssh"; then
	ok "the installer refuses --remote-sessions from an SSH login without --remote-over-ssh"
else
	bad "the installer from an SSH login: $(tail -n 3 "$OUT/ssh-install-refused.out" | tr '\n' ' ')"
fi
expect "and says nothing was changed" "$OUT/ssh-install-refused.out" "nothing was changed"
if [ "$(sha256sum "$UNIT_FILE" | cut -d' ' -f1)" = "$sum_before" ]; then ok "and guardd-linux's unit is as it was"; else bad "guardd-linux's unit changed"; fi
over grem1 "sudo -n /usr/bin/sh $PROGRAMS/guard-setup.sh install --programs $PROGRAMS --no-ssh-agent --no-git-helper --remote-sessions told --exposed-sessions off --network off --remote-over-ssh; echo install-rc=\$?; sudo -n /usr/bin/true; echo sudo-rc=\$?" > "$OUT/ssh-install.out" 2>&1
if has "$OUT/ssh-install.out" "install-rc=0" && has "$OUT/ssh-install.out" "guard-setup: installed"; then
	ok "with --remote-over-ssh, from an SSH login, the install is whole"
else
	bad "with --remote-over-ssh: $(tail -n 4 "$OUT/ssh-install.out" | tr '\n' ' ')"
fi
expect "the switch written last: guardd-linux's unit gives --remote-sessions told" "$UNIT_FILE" " --remote-sessions told"
expect "the installer says what the switch costs" "$OUT/ssh-install.out" "remote logins: told: every SSH login is a session of its own now"
expect "and sshd's forwarding settings" "$OUT/ssh-install.out" "sshd's forwarding: disableforwarding"
if systemctl is-active --quiet "$UNIT" && wait_serving; then ok "guardd-linux runs with the switch"; else bad "guardd-linux is not running after the install from SSH"; fi
if grep -q '^sudo-rc=[1-9]' "$OUT/ssh-install.out"; then ok "the login it ran from is a session once the switch is written: its sudo refused"; else bad "sudo in the login after the install: $(grep '^sudo-rc' "$OUT/ssh-install.out")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
expect "status says the switch" "$OUT/status-told.txt" "remote logins: told"
journal_sync
if daemon_said "footholds=remote:told"; then ok "guardd-linux says the switch at its start"; else bad "guardd-linux's start says nothing of the switch"; fi

# ---- told ----
echo "== told"
from=$(lines)
over grem1 'cat ~/.aws/credentials; echo rc=$?' > "$OUT/told-read.out" 2>&1
expect "told: a decoy read over SSH is let through" "$OUT/told-read.out" "$MARK-grem1"
if journal_wait record "$from" event=auth_open rule=R-001 would=log kind=remote actor=/usr/bin/cat target=/home/grem1/.aws/credentials > "$OUT/told-read-record.txt"; then
	ok "and told under R-001, in a remote login's session"
else
	bad "no told record of the read in a remote session"
fi
cat "$OUT/told-read-record.txt"
if journal_wait record "$from" event=notify_exec kind=remote actor=/usr/sbin/sshd > "$OUT/told-root.txt"; then
	ok "the login's root is sshd's own process for the login, as its session's start records it"
else
	bad "no session's start records sshd's own process as a remote login's root"
fi
cat "$OUT/told-root.txt"
# One session starts for the login, its own sshd process's, not the helper
# sshd ran as nobody before it; whether PAM's message
# of the day ran is not looked at.
if record "$from" event=notify_exec kind=remote count=1 > "$OUT/told-starts.txt"; then
	ok "one remote session starts for the login, not its helper run as nobody"
else
	bad "more or fewer remote sessions than one for the login: $(cat "$OUT/told-starts.txt")"
fi
# The helper often ends before its change of account is read, and is then
# no root either, unsaid: recorded, not judged.
if journal_wait daemon_said "took the account 65534 with no login user ID set"; then echo "recorded: guardd-linux says the helper run as nobody is no login's root"; else echo "recorded: guardd-linux said nothing of the helper run as nobody"; fi
journal_sync
if daemon_said "REMOTE LOGINS ARE NOT SESSIONS"; then bad "guardd-linux's start says remote logins are not sessions here"; else ok "guardd-linux's start reads Ubuntu's sshd as giving a login user ID"; fi
# Its own reader of the connector, which wakes the worker at a login's
# change of account, runs: its bind can be refused.
if daemon_said "since its own reader stopped"; then bad "guardd-linux's own reader of the connector stopped: $(journalctl -q --no-pager -o cat -u "$UNIT" -n 200 2> /dev/null | grep -F 'own reader stopped' | tail -n 1)"; else ok "guardd-linux's own reader of the connector runs, to move a login's root at once"; fi
if journal_wait daemon_said "remote login's root, pid"; then
	ok "guardd-linux moved the login's root into its session"
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -F "remote login's root, pid" | sed 's/^/recorded: /'
else
	bad "guardd-linux said no move of a remote login's root"
fi
from=$(lines)
fetch gremsf told-internal
if [ -f "$W/got-told-internal" ] && has "$W/got-told-internal" "$MARK-gremsf"; then ok "told: an SFTP fetch by internal-sftp is let through"; else bad "told: internal-sftp fetched nothing: $(tail -n 2 "$OUT/sftp-told-internal.out" | tr '\n' ' ')"; fi
if journal_wait record "$from" event=auth_open rule=R-001 would=log kind=remote actor=/usr/sbin/sshd target=/home/gremsf/.aws/credentials > "$OUT/told-internal-record.txt"; then
	ok "and told, read by sshd's own process in its login's session"
else
	bad "no told record of internal-sftp's read"
fi
cat "$OUT/told-internal-record.txt"
from=$(lines)
fetch grem1 told-server
if [ -f "$W/got-told-server" ] && has "$W/got-told-server" "$MARK-grem1"; then ok "told: an SFTP fetch by sftp-server is let through"; else bad "told: sftp-server fetched nothing: $(tail -n 2 "$OUT/sftp-told-server.out" | tr '\n' ' ')"; fi
if journal_wait record "$from" event=auth_open rule=R-001 would=log kind=remote actor=/usr/lib/openssh/sftp-server target=/home/grem1/.aws/credentials > "$OUT/told-server-record.txt"; then
	ok "and told, in its login's session"
else
	bad "no told record of sftp-server's read"
fi
cat "$OUT/told-server-record.txt"
from=$(lines)
over grem1 'sudo -n /usr/bin/true; echo rc=$?' > "$OUT/told-sudo.out" 2>&1
if grep -q '^rc=[1-9]' "$OUT/told-sudo.out"; then ok "told: sudo over SSH does not run"; else bad "told: sudo over SSH ran: $(cat "$OUT/told-sudo.out" | tr '\n' ' ')"; fi
if journal_wait record "$from" rule=R-027 would=deny kind=remote > "$OUT/told-sudo-record.txt"; then
	ok "refused under R-027, which no setting tells"
else
	bad "no refusal of sudo under R-027 in a remote session"
fi
cat "$OUT/told-sudo-record.txt"
polkit_from=$(date '+%Y-%m-%d %H:%M:%S')
over grem1 "busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss $STANDIN replace; echo rc=\$?" > "$OUT/told-polkit.out" 2>&1
sleep 1
if systemctl is-active --quiet "$STANDIN" && grep -q '^rc=[1-9]' "$OUT/told-polkit.out"; then
	ok "told: a polkit request over SSH is refused, the stand-in unit still running"
else
	bad "told: the polkit request: $(cat "$OUT/told-polkit.out" | tr '\n' ' '), the unit $(systemctl is-active "$STANDIN")"
fi
# Guard's rule's own line (polkit.log) never reaches the journal on Ubuntu
# 24.04, whose polkitd runs with --no-debug (daemon-check.sh
# selfprotect), so the daemon's answer to the rule is
# the line looked for: beside a decision log, its words alone.
polkit_told() { journalctl -q --no-pager -o cat -u "$UNIT" --since "$polkit_from" 2> /dev/null | grep -q -F "a process in a session asked polkit for something: polkit's rule is told to refuse it"; }
if journal_wait polkit_told; then ok "by Guard's polkit rule, guardd-linux telling it the asker is in a session"; else bad "guardd-linux says it told polkit's rule of no session"; fi
systemctl start "$STANDIN" 2> /dev/null
from=$(lines)
rm -f "$W/fwd.sock"
# shellcheck disable=SC2086
timeout 90 ssh $SSH_O -N -o ExitOnForwardFailure=yes -L "$W/fwd.sock:/run/user/$UID1/systemd/private" grem1@127.0.0.1 < /dev/null > "$OUT/told-forward.out" 2>&1 &
fwd_pid=$!
i=0
while [ $i -lt 100 ] && [ ! -S "$W/fwd.sock" ]; do
	sleep 0.1
	i=$((i + 1))
done
# The login's root is moved at the daemon's next read of the connector after
# its change of account; a forward asked for before then is not judged,
# so the connection waits a second.
sleep 1
python3 -I "$W/hello.py" "$W/fwd.sock" "$UID1" > "$OUT/told-forward-answer.txt" 2>&1
cat "$OUT/told-forward-answer.txt" | sed 's/^/recorded: /'
if [ -S "$W/fwd.sock" ] && ! has "$OUT/told-forward-answer.txt" "OK "; then ok "told: a forward to the user manager's private socket reaches nothing"; else bad "told: the forward reached the user manager: $(cat "$OUT/told-forward-answer.txt")"; fi
if journal_wait record "$from" rule=R-017 would=deny kind=remote actor=/usr/sbin/sshd target=/run/user/$UID1/systemd/private > "$OUT/told-forward-record.txt"; then
	ok "refused under R-017 to the login's own sshd process, which no setting tells"
else
	bad "no refusal under R-017 of the login's forward"
fi
cat "$OUT/told-forward-record.txt"
kill "$fwd_pid" 2> /dev/null
wait "$fwd_pid" 2> /dev/null
fwd_pid=""
# The same forward asked for at once, recorded and not judged: whether the
# login's root was moved before its first forward was served.
from=$(lines)
rm -f "$W/fwd-now.sock"
# shellcheck disable=SC2086
timeout 90 ssh $SSH_O -N -o ExitOnForwardFailure=yes -L "$W/fwd-now.sock:/run/user/$UID1/systemd/private" grem1@127.0.0.1 < /dev/null > "$OUT/told-forward-now.out" 2>&1 &
fwd_pid=$!
python3 -I "$W/hello.py" "$W/fwd-now.sock" "$UID1" wait > "$OUT/told-forward-now-answer.txt" 2>&1
sed 's/^/recorded: the forward at once: /' "$OUT/told-forward-now-answer.txt"
sleep 1
if record "$from" rule=R-017 would=deny kind=remote target=/run/user/$UID1/systemd/private > /dev/null; then echo "recorded: the forward at once was refused under R-017"; else echo "recorded: the forward at once was NOT refused"; fi
kill "$fwd_pid" 2> /dev/null
wait "$fwd_pid" 2> /dev/null
fwd_pid=""
from=$(lines)
as_user grem1 cat /home/grem1/.aws/credentials > "$OUT/told-tart.out" 2>&1
expect "the developer's own read through tart exec is let through" "$OUT/told-tart.out" "$MARK-grem1"
sleep 1
if record "$from" target=/home/grem1/.aws/credentials kind=remote > "$OUT/told-tart-record.txt"; then bad "the read through tart exec is in a remote session: $(cat "$OUT/told-tart-record.txt")"; else ok "and is in no session"; fi
from=$(lines)
over grem1 "~/$AGENT_COPY ~/.aws/credentials; echo agent-rc=\$?; cat ~/.aws/credentials > /dev/null; echo own-rc=\$?" > "$OUT/told-agent.out" 2>&1
if grep -q '^agent-rc=[1-9]' "$OUT/told-agent.out" && ! has "$OUT/told-agent.out" "aws_access_key_id = $MARK" && has "$OUT/told-agent.out" "own-rc=0"; then
	ok "told: a stand-in agent started over SSH is refused the decoy its login is told"
else
	bad "told: the stand-in agent: $(cat "$OUT/told-agent.out" | tr '\n' ' ')"
fi
if journal_wait record "$from" event=notify_exec kind=claude_code outer=remote > "$OUT/told-agent-start.txt"; then
	ok "the stand-in agent is a session of its own, inside the login's"
else
	bad "no session of the stand-in agent's own inside a remote login's"
fi
cat "$OUT/told-agent-start.txt"
if journal_wait record "$from" rule=R-001 would=deny kind=claude_code outer=remote > "$OUT/told-agent-record.txt"; then
	ok "its read refused under R-001, held by the stricter of the two profiles"
else
	bad "no refusal of the stand-in agent's read inside the remote login"
fi
cat "$OUT/told-agent-record.txt"
nested told remote
nested_own told
# The login's own forwarded agent, the stand-in agent on this side.
# shellcheck disable=SC2086
SSH_AUTH_SOCK=$W/fwd-agent.sock timeout 90 ssh -A $SSH_O grem1@127.0.0.1 'ssh-add -l; echo agent-rc=$?; grep "name=guard-" /proc/$$/cgroup' < /dev/null > "$OUT/told-forwarded.out" 2>&1
if [ -n "$print" ] && has "$OUT/told-forwarded.out" "$print" && has "$OUT/told-forwarded.out" "agent-rc=0"; then
	ok "the login's own forwarded agent is reachable from its own shell"
else
	bad "the login's forwarded agent from its own shell: $(cat "$OUT/told-forwarded.out" | tr '\n' ' ')"
fi
if grep -q ':/remote\.[0-9]*\.[0-9]*$' "$OUT/told-forwarded.out"; then ok "and that shell is in its login's remote session"; else bad "that shell is in no remote session: $(grep name=guard "$OUT/told-forwarded.out")"; fi
journal_sync
ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
# How long each login's root of the told run ran before its move, and the
# listeners recorded before a move that were taken away.
journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -F -e "judged by its session now" -e "remote login's root, pid" | sed 's/^/recorded: /'

# ---- refused ----
echo "== refused"
install_as refused --remote-sessions refused
rc=$?
if [ "$rc" = 0 ] && has "$UNIT_FILE" " --remote-sessions refused"; then ok "install with the switch refused, from tart exec, exits 0"; else bad "install refused exits $rc: $(tail -n 3 "$OUT/install-refused.log")"; fi
if wait_serving; then ok "guardd-linux serves the report socket again"; else bad "guardd-linux did not say it serves $SOCKET"; fi
from=$(lines)
over grem1 'cat ~/.aws/credentials; echo rc=$?' > "$OUT/refused-read.out" 2>&1
if grep -q '^rc=[1-9]' "$OUT/refused-read.out" && ! has "$OUT/refused-read.out" "$MARK"; then ok "refused: a decoy read over SSH is refused"; else bad "refused: the read: $(cat "$OUT/refused-read.out" | tr '\n' ' ')"; fi
if journal_wait record "$from" event=auth_open rule=R-001 would=deny kind=remote actor=/usr/bin/cat target=/home/grem1/.aws/credentials > "$OUT/refused-read-record.txt"; then
	ok "under R-001, in a remote login's session"
else
	bad "no refusal of the read in a remote session"
fi
cat "$OUT/refused-read-record.txt"
from=$(lines)
fetch gremsf refused-internal
if [ ! -s "$W/got-refused-internal" ]; then ok "refused: an SFTP fetch by internal-sftp gets nothing"; else bad "refused: internal-sftp fetched the decoy"; fi
if journal_wait record "$from" event=auth_open rule=R-001 would=deny kind=remote actor=/usr/sbin/sshd target=/home/gremsf/.aws/credentials > "$OUT/refused-internal-record.txt"; then
	ok "refused to sshd's own process in its login's session"
else
	bad "no refusal of internal-sftp's read"
fi
cat "$OUT/refused-internal-record.txt"
from=$(lines)
fetch grem1 refused-server
if [ ! -s "$W/got-refused-server" ]; then ok "refused: an SFTP fetch by sftp-server gets nothing"; else bad "refused: sftp-server fetched the decoy"; fi
if journal_wait record "$from" event=auth_open rule=R-001 would=deny kind=remote actor=/usr/lib/openssh/sftp-server target=/home/grem1/.aws/credentials > "$OUT/refused-server-record.txt"; then
	ok "refused to sftp-server in its login's session"
else
	bad "no refusal of sftp-server's read"
fi
cat "$OUT/refused-server-record.txt"

# ---- uninstall ----
echo "== uninstall"
pkill -u grem1 2> /dev/null
pkill -u gremsf 2> /dev/null
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
installed=no
if [ "$rc" = 0 ] && has "$OUT/uninstall.log" "left: none"; then ok "uninstall leaves nothing"; else bad "uninstall: exit $rc: $(tail -n 2 "$OUT/uninstall.log")"; fi
if [ ! -e "$UNIT_FILE" ] && [ ! -e /opt/guard ] && [ ! -e /run/guard ] && [ ! -e "$DLOG" ] && [ ! -e /sys/fs/bpf/guard-linux ]; then
	ok "no unit, no /opt/guard, no /run/guard, no decision log and no pin are left"
else
	bad "left: $(ls -ld "$UNIT_FILE" /opt/guard /run/guard "$DLOG" /sys/fs/bpf/guard-linux 2>&1 | tr '\n' ' ')"
fi
clean
echo "== remote-check: $pass pass, $fail FAIL"
[ "$fail" = 0 ]
