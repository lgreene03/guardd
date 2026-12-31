#!/bin/sh
# The content kind on Linux: what a
# handler the configuration names starts that is neither its own code, a
# child on its list, nor another handler's own image is a session of its
# own, behind guardd-linux's --content-sessions, off by default, turned on
# here for this check alone. Runs as root inside the Ubuntu VM linux-spike,
# never on a physical machine, with guardd-linux and guard built at
# $SRC/target/release. It installs Guard with packaging/linux/guard-setup.sh,
# without the SSH agent or the git helper, and acts as a disposable account
# it makes and deletes, gcnt1.
#
# A handler is named by its packaged files and never as a shell, an
# interpreter or a general tool, so the stand-ins are Ubuntu's own packaged
# programs, none of which Guard's installer or this check runs for anything
# else, named for this check alone, as the Mac's check chose Apple's:
#   - browser, a handler: its own image flock (util-linux), which runs a
#     program as its child; its own helper cksum (coreutils), which reads a
#     file in its own process; its own helper stdbuf (coreutils), which
#     runs a program with LD_PRELOAD added; and on its list of children
#     taskset (util-linux), which runs a program in its own place;
#   - viewer, another handler: its own images b2sum (coreutils), which reads
#     a file in its own process, and ionice (util-linux), which runs a
#     program as itself;
#   - mediator, a mediator: its own image chrt
#     (util-linux), which runs a program in its own place, every exec below
#     it a root, its own image again included.
# Its decoys are stand-in credentials, its stand-in agent a copy of Ubuntu's
# true where an agent's root rule looks, its socket as good as root a
# stand-in of root's in the disk group, and rootless Docker's socket a
# stand-in of the account's. It checks:
#   - with the switch off: what the handler runs reads the decoy in no
#     session;
#   - guardd-linux --check-handler: a shell, an interpreter, a general tool
#     and a deputy refused whatever their file, exit 3; a file the account
#     can write, one no package owns and a set-user-ID one refused, exit 1;
#     a packaged program taken; the installer refusing such a handler, and
#     a mediator's image named by another line, and changing nothing;
#   - told: the switch and its handlers in the unit, the start line, the
#     installer's last word, guard-setup.sh status, guard status and guard
#     coverage; the developer's own shell untouched; the reads of a decoy and
#     a .env file by what the handler runs told under R-001 and R-022 in a
#     content session, the read's block in guard log; the helper's own read
#     in no session, with the developer's own loader variable too, but with
#     one its handler adds a root;
#     what the listed child runs a root, the listed
#     child in no session; a handler starting another handler in no session,
#     the other's own read untold, and what the other runs a root; a
#     handler starting the mediator's image, a root; below the mediator,
#     another handler's image and its own again, roots, the mediator in no
#     session; an agent's start told under R-012; ~/.mailcap and a browser's
#     native messaging manifest, and Firefox's profile database, refused
#     under R-013 though told, never
#     told as let through, the developer's own write of ~/.mailcap let
#     through; a socket as good as root refused under R-027 and rootless
#     Docker's socket under R-017 though told, the developer's own
#     connections going through; and the first block of a content session
#     posted by guard notify;
#   - a handler's file replaced under it and guardd-linux restarted:
#     the running handler, its program now
#     "PATH (deleted)", marked by its path, its own replaced file run again
#     in no session, and what it starts a root;
#   - refused: the reads refused, an agent's start refused under R-012 and
#     the agent never run;
#   - uninstall leaving nothing.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-content-check}
PROGRAMS=/opt/guard-content-check-programs
W=/tmp/guard-content-check-work
R=/run/guard-content-check
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
U=gcnt1
AGENT_COPY=.local/share/claude/versions/9.9.9-guard-content-check
MARK=STAND-IN-CONTENT-CHECK
FLOCK=/usr/bin/flock
CKSUM=/usr/bin/cksum
TASKSET=/usr/bin/taskset
B2SUM=/usr/bin/b2sum
CHRT=/usr/bin/chrt
IONICE=/usr/bin/ionice
STDBUF=/usr/bin/stdbuf
HANDLERS="--handler browser=own:$FLOCK --handler browser=own:$CKSUM --handler browser=own:$STDBUF --handler browser=child:$TASKSET --handler viewer=own:$B2SUM --handler viewer=own:$IONICE --handler mediator=mediator:$CHRT"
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
# handler COMMAND...: COMMAND run by the stand-in browser, flock, as its
# child, started by the account's own shell.
handler() { as_user "$FLOCK" "/home/$U" "$@"; }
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
wait_for() {
	wf_i=0
	while [ "$wf_i" -lt "$(($3 * 10))" ]; do
		if grep -q -F -- "$2" "$1" 2> /dev/null; then return 0; fi
		sleep 0.1
		wf_i=$((wf_i + 1))
	done
	return 1
}
# no_content FROM: whether no record after line FROM names a content session.
no_content() { ! record "$1" kind=content > /dev/null; }
# untold FROM RULE: whether no record after line FROM tells or refuses
# under RULE; a read outside every session is recorded let through, which
# is no telling.
untold() { ! record "$1" rule="$2" would=log > /dev/null && ! record "$1" rule="$2" would=deny > /dev/null; }
# records_of FROM TEXT: the decision log's records after line FROM that
# hold TEXT, for a failure's word.
records_of() { tail -n +"$(($1 + 1))" "$DLOG" 2> /dev/null | grep -F -- "$2" | cut -c1-600 | head -n 6; }

clean() {
	[ -z "${root_sock_pid:-}" ] || kill "$root_sock_pid" 2> /dev/null
	[ -z "${user_sock_pid:-}" ] || kill "$user_sock_pid" 2> /dev/null
	if id "$U" > /dev/null 2>&1; then
		UID1=$(id -u "$U")
		pkill -u "$U" -f 'guard notify' 2> /dev/null
		pkill -u "$U" dbus-daemon 2> /dev/null
		pkill -u "$U" dbus-monitor 2> /dev/null
		loginctl disable-linger "$U" 2> /dev/null
		loginctl terminate-user "$U" 2> /dev/null
		pkill -u "$U" 2> /dev/null
		sleep 1
		pkill -9 -u "$U" 2> /dev/null
		userdel -r "$U" > /dev/null 2>&1
	fi
	rm -rf "$R" "$W" /usr/local/bin/guard-content-check-viewer
	# The copy moved over the stand-in browser's file, should the check stop
	# between the copy and the move.
	rm -f "$FLOCK.guard-content-check"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
	systemctl daemon-reload 2> /dev/null
}

installed=no
root_sock_pid=""
user_sock_pid=""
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
for p in "$FLOCK" "$CKSUM" "$STDBUF" "$TASKSET" "$B2SUM" "$CHRT" "$IONICE"; do
	echo "recorded: stand-in $p: $(dpkg-query -S "$p" 2> /dev/null | head -n 1)"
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
install -d -m 0700 -o "$U" -g "$U" "/home/$U/.aws" "/home/$U/proj" "/home/$U/bin"
printf '[default]\naws_access_key_id = %s\naws_secret_access_key = stand-in-not-a-key\n' "$MARK" > "/home/$U/.aws/credentials"
printf 'API_TOKEN=%s-env\n' "$MARK" > "/home/$U/proj/.env"
chown "$U:$U" "/home/$U/.aws/credentials" "/home/$U/proj/.env"
chmod 600 "/home/$U/.aws/credentials" "/home/$U/proj/.env"
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.local" "/home/$U/.local/share" "/home/$U/.local/share/claude" "/home/$U/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /usr/bin/true "/home/$U/$AGENT_COPY"
# A copy of a packaged program the account can write, and one of root's no
# package owns, which --check-handler must refuse.
install -m 0755 -o "$U" -g "$U" "$B2SUM" "/home/$U/bin/viewer"
install -m 0755 -o root -g root "$B2SUM" /usr/local/bin/guard-content-check-viewer
# stdbuf at a path no handler names, for the notifier's monitor.
install -m 0755 -o root -g root "$STDBUF" "$W/stdbuf-monitor"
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
chmod 0755 "$W"
# The account lingers, for its runtime folder, where rootless Docker's
# stand-in socket is bound; once logind has let go of any earlier
# account's user for its uid, as exposed-check.sh waits.
i=0
while loginctl show-user "$UID1" > /dev/null 2>&1 && [ "$i" -lt 600 ]; do
	sleep 0.1
	i=$((i + 1))
done
if [ "$i" -gt 0 ]; then echo "recorded: logind kept an earlier account's user for uid $UID1 $((i / 10)) s more"; fi
loginctl enable-linger "$U"
i=0
while [ $i -lt 100 ] && [ ! -d "/run/user/$UID1" ]; do
	sleep 0.1
	i=$((i + 1))
done
lingers=$(loginctl show-user "$UID1" -p Name -p Linger --value 2> /dev/null | tr '\n' ' ')
if [ -d "/run/user/$UID1" ] && [ "$lingers" = "$U yes " ]; then
	ok "$U lingers, with a runtime folder, logind's user for uid $UID1 named $U"
else
	bad "$U lingering: /run/user/$UID1 $([ -d "/run/user/$UID1" ] && echo there || echo missing); logind's user for uid $UID1, name and linger: ${lingers:-none}"
fi
READ='cat ~/.aws/credentials; echo rc=$?'
ENV_READ='cat ~/proj/.env; echo rc=$?'

# ---- the switch off ----
echo "== the switch off"
install_as off
rc=$?
installed=yes
if [ "$rc" = 0 ]; then ok "install with the switch off exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-off.log")"; fi
if wait_serving; then ok "guardd-linux serves the report socket"; else bad "guardd-linux did not say it serves $SOCKET"; fi
expect_not "the switch off: guardd-linux's unit gives no --content-sessions" "$UNIT_FILE" "--content-sessions"
from=$(lines)
handler sh -c "$READ" > "$OUT/off-read.out" 2>&1
expect "the switch off: what the handler runs reads the decoy, as the developer's own" "$OUT/off-read.out" "$MARK"
sleep 1
journal_sync
if no_content "$from"; then ok "the switch off: no record names a content session, and none starts"; else bad "the switch off: $(record "$from" kind=content)"; fi

# ---- the handlers' files ----
echo "== --check-handler and the installer"
check() { "$PROGRAMS/guardd-linux" --check-handler "$1" > "$OUT/check-$2.out" 2>&1; }
check "browser=own:$FLOCK" flock
crc=$?
if [ "$crc" = 0 ] && has "$OUT/check-flock.out" "util-linux"; then ok "--check-handler takes a packaged program of root's alone, naming its package"; else bad "--check-handler on flock: exit $crc: $(cat "$OUT/check-flock.out")"; fi
# Each NAME:PATH:EXIT:WORDS: 3 where the line is refused whatever the file,
# 1 where the file is.
for c in "dash:/usr/bin/dash:3:a shell or an interpreter" "python:/usr/bin/python3.12:3:a shell or an interpreter" "cat:/usr/bin/cat:3:a general tool" \
	"find:/usr/bin/find:3:a general tool" "systemd-run:/usr/bin/systemd-run:3:a deputy" "passwd:/usr/bin/passwd:1:set-user-ID" \
	"home:/home/$U/bin/viewer:1:not root's alone" "unpackaged:/usr/local/bin/guard-content-check-viewer:1:no package"; do
	cn=${c%%:*}
	rest=${c#*:}
	cp=${rest%%:*}
	rest=${rest#*:}
	cx=${rest%%:*}
	cw=${rest#*:}
	check "x=own:$cp" "$cn"
	crc=$?
	if [ "$crc" = "$cx" ] && has "$OUT/check-$cn.out" "$cw"; then ok "--check-handler refuses $cp, exit $cx: $cw"; else bad "--check-handler on $cp: exit $crc, not $cx: $(cat "$OUT/check-$cn.out")"; fi
done
before=$(sha256sum < "$UNIT_FILE")
# shellcheck disable=SC2086 # HANDLERS holds whole options, none with a space.
install_as refused-handler --content-sessions told $HANDLERS --handler "x=own:/home/$U/bin/viewer"
rc=$?
if [ "$rc" != 0 ] && has "$OUT/install-refused-handler.log" "a handler cannot be named, so nothing was changed" && [ "$(sha256sum < "$UNIT_FILE")" = "$before" ]; then
	ok "the installer refuses a handler the account can write and changes nothing"
else
	bad "the installer with a handler in the home: exit $rc: $(tail -n 3 "$OUT/install-refused-handler.log" | tr '\n' ' ')"
fi
# A mediator's image named again under another name.
# shellcheck disable=SC2086 # HANDLERS holds whole options, none with a space.
install_as shared-mediator --content-sessions told $HANDLERS --handler "x=own:$CHRT"
rc=$?
if [ "$rc" != 0 ] && has "$OUT/install-shared-mediator.log" "is a mediator's image, which no other --handler line may name" && [ "$(sha256sum < "$UNIT_FILE")" = "$before" ]; then
	ok "the installer refuses a mediator's image named by another line and changes nothing"
else
	bad "the installer with a mediator's image named twice: exit $rc: $(tail -n 3 "$OUT/install-shared-mediator.log" | tr '\n' ' ')"
fi

# ---- told ----
echo "== told"
# shellcheck disable=SC2086 # HANDLERS holds whole options, none with a space.
install_as told --content-sessions told $HANDLERS
rc=$?
if [ "$rc" = 0 ]; then ok "install with --content-sessions told exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-told.log")"; fi
expect "the switch in guardd-linux's unit, with each handler's line" "$UNIT_FILE" " --content-sessions told $HANDLERS"
expect "the installer says what the switch makes of what the handlers start" "$OUT/install-told.log" "content handlers' children: told: what the handlers browser, viewer, mediator start"
if wait_serving; then ok "guardd-linux runs with the switch"; else bad "guardd-linux is not running with the switch"; fi
journal_sync
if daemon_said "footholds=content:told:" && daemon_said "handlers browser, viewer, mediator are marked by"; then ok "guardd-linux's start says the switch and the handlers it marks by"; else bad "the start line: $(journal_now | grep -F 'footholds=' | head -n 2 | tr '\n' ' ')"; fi
if journal_now | grep -q -F -e "is not confirmed" -e "HAS NO CONFIRMED IMAGE"; then bad "guardd-linux could not confirm an image: $(journal_now | grep -F -e 'is not confirmed' -e 'HAS NO CONFIRMED IMAGE' | head -n 2 | tr '\n' ' ')"; else ok "guardd-linux confirms every image"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
expect "guard-setup.sh status says the switch and the handlers" "$OUT/status-told.txt" "content handlers' children: told, by the handlers browser, viewer, mediator"
as_user /usr/local/bin/guard status > "$OUT/guard-status-told.txt" 2>&1
expect "guard status says the switch and the handlers" "$OUT/guard-status-told.txt" "content handlers' children told: what a handler named by its packaged files starts that is not its own code is a session of its own"
as_user /usr/local/bin/guard coverage > "$OUT/guard-coverage-told.txt" 2>&1
expect "guard coverage says them" "$OUT/guard-coverage-told.txt" "handlers browser, viewer, mediator"
# guard notify, on a private session bus, its calls recorded (as cli-check.sh).
install -d -m 0700 -o "$U" -g "$U" "$W/bus"
BUS="unix:path=$W/bus/bus"
as_user dbus-daemon --session --address="$BUS" --fork --nopidfile --print-address=1 > "$OUT/bus-address.txt" 2>&1
# By a copy of stdbuf at a path no handler names, since stdbuf itself is
# the stand-in browser's own image here.
as_user "$W/stdbuf-monitor" -oL dbus-monitor --address "$BUS" > "$OUT/monitor.log" 2>&1 &
sleep 1
as_user env DBUS_SESSION_BUS_ADDRESS="$BUS" /usr/local/bin/guard notify > "$OUT/notify.log" 2>&1 &
if wait_for "$OUT/notify.log" "watching guardd-linux for blocks" 10; then ok "the notifier watches guardd-linux"; else bad "the notifier: $(cat "$OUT/notify.log")"; fi
# The developer's own shell: untouched.
from=$(lines)
as_user sh -c "$READ; $ENV_READ" > "$OUT/own-read.out" 2>&1
sleep 1
journal_sync
if has "$OUT/own-read.out" "$MARK" && has "$OUT/own-read.out" "$MARK-env" && no_content "$from" && untold "$from" R-001; then
	ok "the developer's own shell reads the decoy and the .env, untouched"
else
	bad "the developer's own reads: $(cat "$OUT/own-read.out"), $(record "$from" rule=R-001)"
fi
# What the handler runs: a content session's root; its reads told.
from=$(lines)
handler sh -c "$READ" > "$OUT/told-read.out" 2>&1
expect "told: what the handler runs reads the decoy, let through" "$OUT/told-read.out" "$MARK"
if journal_wait record "$from" event=auth_open rule=R-001 would=log kind=content actor=/usr/bin/cat target=/home/$U/.aws/credentials > "$OUT/told-read.txt"; then
	ok "and told under R-001, in a content session"
else
	bad "no told record of the read in a content session"
fi
cat "$OUT/told-read.txt"
if journal_wait record "$from" event=notify_exec kind=content actor=/usr/bin/dash > "$OUT/told-start.txt"; then ok "the content session's root is the shell the handler ran"; else bad "the session's start: $(record "$from" event=notify_exec)"; fi
if wait_for "$OUT/monitor.log" "member=Notify" 10 && has "$OUT/monitor.log" "~/.aws/credentials"; then
	ok "the content session's first block is posted by guard notify"
else
	bad "no notification of the content session's first block: $(grep -c 'member=Notify' "$OUT/monitor.log") calls; $(tail -n 3 "$OUT/notify.log" | tr '\n' ' ')"
fi
from=$(lines)
handler sh -c "$ENV_READ" > "$OUT/told-env.out" 2>&1
if has "$OUT/told-env.out" "$MARK-env" && journal_wait record "$from" rule=R-022 would=log kind=content > "$OUT/told-env.txt"; then
	ok "told: its .env read let through and told under R-022"
else
	bad "the .env read: $(cat "$OUT/told-env.out"), $(record "$from" rule=R-022)"
fi
# The told read reaches guard log as a block, not the
# decision log alone.
as_user /usr/local/bin/guard log > "$OUT/told-guard-log.txt" 2>&1
if grep -F "~/.aws/credentials" "$OUT/told-guard-log.txt" | grep -q -F "  Allowed "; then
	ok "guard log shows the content session's told read as let through and told"
else
	bad "guard log on the told read: $(grep -F 'aws' "$OUT/told-guard-log.txt" | head -n 3 | tr '\n' ' '); $(head -c 300 "$OUT/told-guard-log.txt")"
fi
# The handler's own helper reads in no session.
from=$(lines)
handler "$CKSUM" "/home/$U/.aws/credentials" > "$OUT/helper-read.out" 2>&1
sleep 1
journal_sync
if grep -q "/home/$U/.aws/credentials" "$OUT/helper-read.out" && no_content "$from" && untold "$from" R-001; then
	ok "the handler's own helper reads the decoy in no session, untold"
else
	bad "the helper's read: $(cat "$OUT/helper-read.out"), $(record "$from" rule=R-001)"
fi
# A child on its list is in no session; what it runs is a root.
from=$(lines)
handler "$TASKSET" -c 0 sh -c "$READ" > "$OUT/child-read.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content > "$OUT/child-read.txt" && record "$from" event=notify_exec kind=content actor=/usr/bin/dash > /dev/null && ! record "$from" event=notify_exec kind=content actor="$TASKSET" > /dev/null; then
	ok "what the child on its list runs is a content root, the listed child in no session"
else
	bad "the listed child: $(cat "$OUT/child-read.out"), $(record "$from" event=notify_exec)"
fi
# The developer's own environment, with a loader's
# variable the handler was started with and passes on as it is: its own
# helper reads in no session, untold.
from=$(lines)
as_user env LD_LIBRARY_PATH=/nonexistent "$FLOCK" "/home/$U" "$CKSUM" "/home/$U/.aws/credentials" > "$OUT/own-env-read.out" 2>&1
sleep 1
journal_sync
if grep -q "/home/$U/.aws/credentials" "$OUT/own-env-read.out" && no_content "$from" && untold "$from" R-001; then
	ok "with the developer's own loader variable, the handler's own helper reads in no session, untold"
else
	bad "the helper with the developer's own variable: $(cat "$OUT/own-env-read.out"), $(record "$from" kind=content)"
fi
# A loader's variable the
# handler's own process adds, as stdbuf adds LD_PRELOAD for what it runs,
# makes even the handler's own helper a root, its read told.
from=$(lines)
handler "$STDBUF" -oL "$CKSUM" "/home/$U/.aws/credentials" > "$OUT/loader-read.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content actor="$CKSUM" > "$OUT/loader-read.txt" && record "$from" event=notify_exec kind=content actor="$CKSUM" > /dev/null; then
	ok "with a loader's variable its handler adds, the handler's own helper is a content root, its read told under R-001"
else
	bad "the helper with an added loader variable: $(cat "$OUT/loader-read.out"), $(record "$from" rule=R-001)"
fi
# The mediator, started by the developer's own shell as a confined
# application's mediator is by its manager: what it runs is a root, another
# handler's own image and its own image again among them, the mediator
# itself in no session.
from=$(lines)
as_user "$CHRT" -o 0 "$IONICE" -c 2 -n 7 sh -c "$READ" > "$OUT/mediator-read.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content > "$OUT/mediator-read.txt" && record "$from" event=notify_exec kind=content actor="$IONICE" > /dev/null && ! record "$from" event=notify_exec kind=content actor="$CHRT" > /dev/null; then
	ok "below the mediator another handler's own image is a content root, the mediator in no session"
else
	bad "the mediator running another handler: $(cat "$OUT/mediator-read.out"), $(record "$from" event=notify_exec)"
fi
from=$(lines)
as_user "$CHRT" -o 0 "$CHRT" -o 0 sh -c "$READ" > "$OUT/mediator-again.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content > "$OUT/mediator-again.txt" && record "$from" event=notify_exec kind=content actor="$CHRT" > /dev/null; then
	ok "below the mediator its own image run again is a content root"
else
	bad "the mediator's own image again: $(cat "$OUT/mediator-again.out"), $(record "$from" event=notify_exec)"
fi
# One handler starting another: no session; the other's own read untold,
# and what the other runs a root.
from=$(lines)
handler "$B2SUM" "/home/$U/.aws/credentials" > "$OUT/other-read.out" 2>&1
sleep 1
journal_sync
if grep -q "/home/$U/.aws/credentials" "$OUT/other-read.out" && no_content "$from" && untold "$from" R-001; then
	ok "a handler starting another handler starts no session: the other's own read untold"
else
	bad "the other handler's read: $(cat "$OUT/other-read.out"), $(record "$from" kind=content)"
fi
from=$(lines)
handler "$IONICE" -c 2 -n 7 sh -c "$READ" > "$OUT/other-run.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content > "$OUT/other-run.txt" && record "$from" event=notify_exec kind=content actor=/usr/bin/dash > /dev/null && ! record "$from" event=notify_exec kind=content actor="$IONICE" > /dev/null; then
	ok "and what the other handler runs is a content root, the other handler in no session"
else
	bad "what the other handler runs: $(cat "$OUT/other-run.out"), $(record "$from" event=notify_exec)"
fi
# A handler starting the mediator's image: a root, since no mediator is
# handed over to.
from=$(lines)
handler "$CHRT" -o 0 sh -c "$READ" > "$OUT/handler-mediator.out" 2>&1
if journal_wait record "$from" rule=R-001 would=log kind=content > "$OUT/handler-mediator.txt" && record "$from" event=notify_exec kind=content actor="$CHRT" > /dev/null; then
	ok "a handler starting the mediator's image starts a content root"
else
	bad "a handler starting the mediator: $(cat "$OUT/handler-mediator.out"), $(record "$from" event=notify_exec)"
fi
# An agent's start: told under R-012.
from=$(lines)
handler sh -c "~/$AGENT_COPY; echo rc=\$?" > "$OUT/told-agent.out" 2>&1
if journal_wait record "$from" rule=R-012 would=log kind=content > "$OUT/told-agent.txt"; then ok "told: an agent's start in a content session told under R-012"; else bad "the agent's start: $(cat "$OUT/told-agent.out")"; fi
cat "$OUT/told-agent.txt"
# R-013's new places: refused though told; the
# developer's own write of ~/.mailcap let through.
from=$(lines)
handler sh -c 'echo "text/plain; sh %s" >> ~/.mailcap; echo rc=$?' > "$OUT/told-mailcap.out" 2>&1
# Refused, whichever part of R-013 refuses it: the open, or the hold of a
# file a session made in a place, which refuses every open of it.
if grep -q '^rc=[1-9]' "$OUT/told-mailcap.out" && ! grep -q -F "text/plain" "/home/$U/.mailcap" 2> /dev/null && journal_wait record "$from" rule=R-013 kind=content target=.mailcap > "$OUT/told-mailcap.txt"; then
	ok "told keeps R-013: ~/.mailcap refused to a content session"
else
	bad "the ~/.mailcap write: $(cat "$OUT/told-mailcap.out" | tr '\n' ' '), $(records_of "$from" mailcap | tr '\n' ' ')"
fi
records_of "$from" mailcap | sed 's/^/recorded: the ~\/.mailcap write: /'
# Every record and journal line of the case kept, to tell which part of
# R-013 refused the open.
tail -n +"$((from + 1))" "$DLOG" > "$OUT/told-mailcap-records.jsonl" 2> /dev/null
journal_now | tail -n 40 > "$OUT/told-mailcap-journal.txt"
echo "recorded: the ~/.mailcap write's records: $(grep -c . "$OUT/told-mailcap-records.jsonl"), $(cut -c1-300 "$OUT/told-mailcap-records.jsonl" | grep -v '"rule":null' | head -n 4 | tr '\n' ' ')"
grep -F -i -e planting -e "R-013" "$OUT/told-mailcap-journal.txt" | tail -n 4 | sed 's/^/recorded: guardd-linux on the write: /'
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.mozilla" "/home/$U/.mozilla/native-messaging-hosts"
from=$(lines)
handler sh -c 'echo "{}" > ~/.mozilla/native-messaging-hosts/guard-check.json; echo rc=$?' > "$OUT/told-manifest.out" 2>&1
if grep -q '^rc=[1-9]' "$OUT/told-manifest.out" && [ ! -e "/home/$U/.mozilla/native-messaging-hosts/guard-check.json" ] && journal_wait record "$from" rule=R-013 would=deny kind=content > "$OUT/told-manifest.txt"; then
	ok "told keeps R-013: a browser's native messaging manifest refused to a content session"
else
	bad "the manifest's write: $(cat "$OUT/told-manifest.out"), $(record "$from" rule=R-013)"
fi
# Firefox's profile database, which says which
# profile it loads at its next start: refused though told.
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.mozilla/firefox"
from=$(lines)
handler sh -c 'printf "[Profile0]\nPath=/tmp/elsewhere\nDefault=1\n" > ~/.mozilla/firefox/profiles.ini; echo rc=$?' > "$OUT/told-profiles.out" 2>&1
if grep -q '^rc=[1-9]' "$OUT/told-profiles.out" && ! grep -q -F "elsewhere" "/home/$U/.mozilla/firefox/profiles.ini" 2> /dev/null && journal_wait record "$from" rule=R-013 kind=content > "$OUT/told-profiles.txt"; then
	ok "told keeps R-013: Firefox's profile database refused to a content session"
else
	bad "the profile database's write: $(cat "$OUT/told-profiles.out" | tr '\n' ' '), $(records_of "$from" profiles | tr '\n' ' ')"
fi
from=$(lines)
as_user sh -c 'echo "# stand-in" >> ~/.mailcap; echo rc=$?' > "$OUT/own-mailcap.out" 2>&1
sleep 1
journal_sync
if grep -q "^rc=0" "$OUT/own-mailcap.out" && untold "$from" R-013; then ok "the developer's own write of ~/.mailcap is let through, untold"; else bad "the developer's ~/.mailcap: $(cat "$OUT/own-mailcap.out"), $(record "$from" rule=R-013)"; fi
rm -f "/home/$U/.mailcap"
# guard log never tells the refused start-up files as
# let through.
as_user /usr/local/bin/guard log > "$OUT/told-guard-log-places.txt" 2>&1
if grep -F -e ".mailcap" -e "native-messaging-hosts" "$OUT/told-guard-log-places.txt" | grep -q -F "  Allowed "; then
	bad "guard log tells a refused start-up file as let through: $(grep -F -e '.mailcap' -e 'native-messaging-hosts' "$OUT/told-guard-log-places.txt" | head -n 3 | tr '\n' ' ')"
else
	ok "guard log tells neither refused start-up file as let through"
fi
grep -F -e ".mailcap" -e "native-messaging-hosts" "$OUT/told-guard-log-places.txt" | head -n 4 | cut -c1-300 | sed 's/^/recorded: guard log on the start-up files: /'
# A socket as good as root: refused under R-027 though told, where the
# developer's own connection is not judged.
setsid python3 -I "$W/rootsock.py" "$R/root.sock" > "$OUT/rootsock.log" 2>&1 < /dev/null &
root_sock_pid=$!
sleep 7
CONNECT="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"$R/root.sock\"); print(\"connected\")'; echo rc=\$?"
as_user sh -c "$CONNECT" > "$OUT/own-rootsock.out" 2>&1
expect "the developer's own connection to a socket as good as root goes through" "$OUT/own-rootsock.out" "connected"
from=$(lines)
handler sh -c "$CONNECT" > "$OUT/told-rootsock.out" 2>&1
if ! has "$OUT/told-rootsock.out" "connected" && journal_wait record "$from" rule=R-027 would=deny kind=content > "$OUT/told-rootsock.txt"; then
	ok "told keeps R-027: a socket as good as root refused to a content session by Guard's BPF programs"
else
	bad "the socket as good as root: $(cat "$OUT/told-rootsock.out"), $(record "$from" rule=R-027)"
fi
kill "$root_sock_pid" 2> /dev/null
root_sock_pid=""
# Rootless Docker's socket, a stand-in the account binds in its runtime
# folder: the developer's own connection goes through; a content session's
# is refused under R-017.
setsid runuser -u "$U" -- env -i HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$W/usersock.py" "/run/user/$UID1/docker.sock" > "$OUT/usersock.log" 2>&1 < /dev/null &
user_sock_pid=$!
sleep 7
DCONNECT="python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/user/$UID1/docker.sock\"); print(\"connected\")'; echo rc=\$?"
as_user sh -c "$DCONNECT" > "$OUT/own-docker.out" 2>&1
expect "the developer's own connection to rootless Docker's socket goes through" "$OUT/own-docker.out" "connected"
from=$(lines)
handler sh -c "$DCONNECT" > "$OUT/told-docker.out" 2>&1
if ! has "$OUT/told-docker.out" "connected" && journal_wait record "$from" rule=R-017 would=deny kind=content > "$OUT/told-docker.txt"; then
	ok "told keeps R-017: rootless Docker's socket refused to a content session by Guard's BPF programs"
else
	bad "rootless Docker's socket: $(cat "$OUT/told-docker.out"), $(record "$from" rule=R-017)"
fi
pkill -u "$U" -f "$W/usersock.py" 2> /dev/null
user_sock_pid=""
echo "recorded: guard notify posted $(grep -c 'member=Notify' "$OUT/monitor.log") notifications; its log: $(tail -n 2 "$OUT/notify.log" | tr '\n' ' ')"
pkill -u "$U" -f 'guard notify' 2> /dev/null
pkill -u "$U" dbus-monitor 2> /dev/null
pkill -u "$U" dbus-daemon 2> /dev/null

# ---- a handler's file replaced under it ----
# The stand-in browser waits on a lock the
# developer's own process holds; its file is replaced, as an upgrade does,
# with the same bytes under a new inode, so its program is now
# "/usr/bin/flock (deleted)"; guardd-linux restarts. Once the lock is let
# go, the browser runs its own replaced file again through /proc/self/exe,
# which is its own, in no session, and that runs the shell, a root.
echo "== a handler's file replaced under it, and guardd-linux restarted"
as_user python3 -I -c "import fcntl, time; f = open('/home/$U/lock', 'w'); fcntl.flock(f, fcntl.LOCK_EX); open('/home/$U/locked', 'w').close(); time.sleep(120)" > "$OUT/lock-holder.out" 2>&1 &
i=0
while [ ! -e "/home/$U/locked" ] && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
as_user "$FLOCK" "/home/$U/lock" /proc/self/exe "/home/$U/lock2" sh -c "$READ" > "$OUT/replaced-read.out" 2>&1 &
sleep 1
waiting=$(pgrep -u "$U" -f "^$FLOCK /home/$U/lock /proc/self/exe" | head -n 1)
cp -p "$FLOCK" "$FLOCK.guard-content-check"
mv -f "$FLOCK.guard-content-check" "$FLOCK"
exe_now=$(readlink "/proc/${waiting:-0}/exe" 2> /dev/null)
if [ -n "$waiting" ] && [ "$exe_now" = "$FLOCK (deleted)" ]; then ok "the waiting browser's program is now $FLOCK (deleted)"; else bad "the waiting browser: pid ${waiting:-none}, its program ${exe_now:-unread}"; fi
systemctl restart "$UNIT"
if wait_serving; then ok "guardd-linux restarted under the running browser"; else bad "guardd-linux did not come back"; fi
journal_sync
if journal_now | grep -q -F -e "is not confirmed" -e "HAS NO CONFIRMED IMAGE"; then bad "the new file is not confirmed: $(journal_now | grep -F -e 'is not confirmed' -e 'HAS NO CONFIRMED IMAGE' | head -n 2 | tr '\n' ' ')"; else ok "the browser's new file is confirmed at the restart"; fi
from=$(lines)
pkill -u "$U" -f "fcntl.flock" 2> /dev/null
wait_for "$OUT/replaced-read.out" "rc=" 10
if journal_wait record "$from" rule=R-001 would=log kind=content actor=/usr/bin/cat > "$OUT/replaced-read.txt" && record "$from" event=notify_exec kind=content actor=/usr/bin/dash > /dev/null; then
	ok "what the replaced browser starts after the restart is a content root, its read told"
else
	bad "the replaced browser's child: $(cat "$OUT/replaced-read.out" | tr '\n' ' '), $(record "$from" event=notify_exec)"
fi
if ! record "$from" event=notify_exec kind=content actor="$FLOCK (deleted)" > /dev/null; then
	ok "its own replaced file run again is in no session"
else
	bad "its own replaced file run again is a root: $(record "$from" event=notify_exec kind=content actor="$FLOCK (deleted)")"
fi
records_of "$from" notify_exec | cut -c1-300 | sed 's/^/recorded: after the restart: /'
rm -f "/home/$U/lock" "/home/$U/lock2" "/home/$U/locked"

# ---- refused ----
echo "== refused"
# shellcheck disable=SC2086 # HANDLERS holds whole options, none with a space.
install_as refused --content-sessions refused $HANDLERS
rc=$?
if [ "$rc" = 0 ]; then ok "install with --content-sessions refused exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install-refused.log")"; fi
if wait_serving; then ok "guardd-linux runs with the switch refused"; else bad "guardd-linux is not running"; fi
from=$(lines)
handler sh -c "$READ" > "$OUT/refused-read.out" 2>&1
if ! has "$OUT/refused-read.out" "$MARK" && journal_wait record "$from" event=auth_open rule=R-001 would=deny kind=content > "$OUT/refused-read.txt"; then
	ok "refused: what the handler runs is refused the decoy under R-001"
else
	bad "refused: the read: $(cat "$OUT/refused-read.out"), $(record "$from" rule=R-001)"
fi
from=$(lines)
handler sh -c "$ENV_READ" > "$OUT/refused-env.out" 2>&1
if ! has "$OUT/refused-env.out" "$MARK-env" && journal_wait record "$from" rule=R-022 would=deny kind=content > "$OUT/refused-env.txt"; then
	ok "refused: its .env read refused under R-022"
else
	bad "refused: the .env read: $(cat "$OUT/refused-env.out"), $(record "$from" rule=R-022)"
fi
from=$(lines)
handler sh -c "~/$AGENT_COPY; echo rc=\$?" > "$OUT/refused-agent.out" 2>&1
if grep -q '^rc=[1-9]' "$OUT/refused-agent.out" && journal_wait record "$from" rule=R-012 would=deny kind=content > "$OUT/refused-agent.txt"; then
	ok "refused: an agent's start in a content session refused under R-012, the agent never run"
else
	bad "refused: the agent's start: $(cat "$OUT/refused-agent.out"), $(record "$from" rule=R-012)"
fi
from=$(lines)
as_user sh -c "$READ" > "$OUT/refused-own.out" 2>&1
sleep 1
journal_sync
if has "$OUT/refused-own.out" "$MARK" && no_content "$from"; then ok "refused: the developer's own shell reads the decoy, untouched"; else bad "refused: the developer's own read: $(cat "$OUT/refused-own.out")"; fi

# ---- uninstall ----
echo "== uninstall"
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
installed=no
if [ "$rc" = 0 ] && has "$OUT/uninstall.log" "left: none"; then ok "uninstall exits 0 and leaves nothing"; else bad "uninstall exits $rc: $(tail -n 2 "$OUT/uninstall.log" | tr '\n' ' ')"; fi

echo "content-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
