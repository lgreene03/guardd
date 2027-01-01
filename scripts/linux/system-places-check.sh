#!/bin/sh
# The machine's own secrets kept from a session that runs as root (R-101), and
# the administrator's settings kept from its writes (R-013), by guardd-linux's
# --system-secrets and its system places: refused, told, off, and the fail-
# closed path. Runs as root inside the Ubuntu VM linux-spike, never on a
# physical machine, with guardd-linux built at $SRC/target/release. It starts
# the daemon itself, with its own run name and no BPF programs (--outside
# off), and never touches an installed Guard. Its secrets are decoys it makes
# and names with --test-system-place, never a real file of /etc: a file as a
# key, and one as a password file (accounts:PATH), in a folder of their own,
# beside a file of that folder that is no decoy. Its sessions are a stand-in
# coding agent, a copy of dash where the agent's root rule looks, started as
# root, and as a disposable account it makes and deletes, gsp1; its developer
# is the same account and root outside every session. Its one system place is
# a file in /etc/sysctl.d that no package ships, made and removed here.
# It checks:
#   - refused, as by default: the start says R-101 is refused; from a session,
#     as root and as the account, an open of the key decoy refused with
#     EPERM and recorded under R-101 as would-deny with the session's kind;
#     a hard link the developer makes to the key after the start refused by
#     its inode; the file beside them let through and not recorded; the
#     developer's own open of the key and of its link, as the account and as
#     root outside every session, let through with no R-101 record at all;
#     the password decoy let through to a session and recorded as would-log,
#     and refused to no one;
#   - told: the key let through to a session and recorded as would-log;
#   - off: neither decoy recorded, the start line saying R-101 is off;
#   - observe: the key let through and recorded as would-deny in observe mode;
#   - the lock-out guard: with the worker held (--test-hold) past the deadline
#     by a session's open of a decoy, an open of the key by a process started
#     before the hold, outside every session, as root and as the account, is
#     let through by the fail-closed path, not refused, and is not recorded;
#     a session's open of the key is refused by it once the longer hold has
#     passed, since it is not shown to be outside every session;
#   - the system place: a session's write of the sysctl.d file refused and
#     recorded under R-013, a rename of a file onto that name held, and the
#     developer's later open of it refused while held; the developer's own
#     write of it let through with no R-013 record; how the hold ends is
#     recorded, not judged;
#   - the further start-up files: a root session's write of a file in
#     /etc/tmpfiles.d, and the account's of its own ~/.bash_aliases and
#     ~/.emacs, refused and recorded under R-013; the developer's own write of
#     ~/.bash_aliases let through;
#   - the boot files: a root session's write of a file directly in /boot,
#     which no package ships and nothing starts from, refused and recorded
#     under R-013, and the developer's own write of the file let through;
#   - the files a package install changes too: a root session's two changes
#     of the disposable account's comment in /etc/passwd let through, and
#     recorded once under R-013, as would-log; the developer's own change of
#     it not recorded; and its write of a file no package ships and nothing
#     loads beside the PAM modules, beside the trusted certificates, beside
#     the running system's units and beside the packages' udev rules let
#     through, each recorded as would-log;
#   - the system's programs: a root session's two writes in /usr/bin let
#     through and recorded once, and one in /usr/sbin, /usr/lib and
#     /etc/default each; its write of a file in /usr/share/doc and of a
#     Python cache below /usr/lib not recorded, nor the developer's in
#     /usr/bin;
#   - the login screen, the security tools and the mail filters: a root
#     session's write of a file nothing reads in the folders of
#     AccountsService, Falco and Dovecot refused under R-013; the developer's
#     own file in Falco's folder let through, and a root session's removal of
#     it recorded as would-log;
#   - packages, applications and backups: a small package made here, installed
#     by a root session with dpkg and recorded once, as system packages, and
#     that session's own write of a program recorded apart; its write of a
#     file in SpamAssassin's folder, and in an application of the developer's
#     in /opt, let through and recorded as would-log; an environment it makes
#     in /opt not recorded; and its move of an empty /timeshift, and of the
#     application's whole folder, recorded;
#   - a browser's profile: the account's session's change of a made-up Chrome
#     profile's Preferences, by a rename as well, let through and recorded
#     once; the same in a profile of a test's own, in /tmp and below
#     ~/.cache/ms-playwright, not recorded; its write into KMail's folder
#     refused under R-044; and its write into ~/Mail let through and recorded
#     as would-log, but for a session started there; the mail there refused to
#     a session of another folder under R-100, and to a package's script that
#     such a session starts there, and that folder's own session's file read;
#   - ordinary development (scripts/everyday-acts.sh), as the account: what
#     the developer, an agent and a build script do in folders they made is
#     let through, and the attacks beside each are refused or undone;
#   - the conflicts: --test-system-place with --system-secrets off, refused at
#     the start with its reason.
# How long 3,000 opens of the key take outside every session with R-101
# refused and with it off is recorded, not judged.
# Each case fails against the build before: that build's guardd-linux refuses --system-secrets and --test-system-place, so the first start of the refused section stops the check.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
D=/opt/guard-system-places-check
T=/tmp/guard-system-places-check
W=$D/work
AGENT=$D/agent
# In a folder of its own, which guardd-linux makes root's alone.
DLOG=$W/log/decisions.jsonl
LOG=$W/guardd.log
HELD=$W/held
U=gsp1
G=$T/decoys
PLACE=/etc/sysctl.d/99-guard-system-places-check.conf
PLACE2=/etc/tmpfiles.d/guard-system-places-check.conf
BOOT=/boot/guard-system-places-check
MODULE=/usr/lib/$(uname -m)-linux-gnu/security/pam_guard_system_places_check
CERT=/etc/ssl/certs/guard-system-places-check.pem
UNIT=/run/systemd/system/guard-system-places-check.decoy
RULE=/usr/lib/udev/rules.d/99-guard-system-places-check.decoy
PROGRAM=/usr/bin/guard-system-places-check.decoy
ADMIN=/usr/sbin/guard-system-places-check.decoy
LIBRARY=/usr/lib/guard-system-places-check.decoy
SERVICE=/etc/default/guard-system-places-check
DOC=/usr/share/doc/guard-system-places-check
CACHE=/usr/lib/python3/__pycache__/guard-system-places-check.pyc
SCREEN=/var/lib/AccountsService/users/guard-system-places-check
WATCH=/etc/falco/guard-system-places-check.yaml
FILTER=/etc/dovecot/guard-system-places-check.conf
SPAM=/etc/spamassassin/guard-system-places-check.cf
# A package's name, and the end of its files'.
PACKAGE=guard-system-places-check
PACKED=/usr/bin/guard-system-places-check.packaged
APP=/opt/guard-system-places-check.app
ENVIRONMENT=/opt/guard-system-places-check.venv
SNAPSHOTS=/timeshift
# The folders this check makes, where a product is not installed; each is
# taken out again once empty.
FOLDERS=""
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
for made in "$PLACE" "$BOOT" "$MODULE" "$CERT" "$UNIT" "$RULE" "$PROGRAM" "$PROGRAM.two" "$ADMIN" "$LIBRARY" "$SERVICE" "$DOC" "$CACHE" "$SCREEN" "$WATCH" "$FILTER" "$SPAM" "$PACKED" "$APP" "$APP.moved" "$ENVIRONMENT" "$SNAPSHOTS" "$SNAPSHOTS.moved"; do
	if [ -e "$made" ]; then
		echo "FAIL: $made is here already, another's; this check removes only what it makes"
		exit 2
	fi
done
[ -x "$GUARDD" ] || {
	echo "FAIL: build guardd-linux first: no $GUARDD"
	exit 2
}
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
# wait_record FROM FILTER...: record, for up to five seconds.
wait_record() {
	wr_i=0
	while [ $wr_i -lt 50 ]; do
		record "$@" && return 0
		sleep 0.1
		wr_i=$((wr_i + 1))
	done
	return 1
}
daemon_said() { grep -q -F -- "$1" "$LOG"; }
# yes_record NAME FROM FILTER...: a case that wants a record; no_record: one
# that wants none, looked for after the daemon's thread has had its turn.
yes_record() {
	y_name=$1
	shift
	if wait_record "$@" > "$W/rec.out"; then ok "$y_name: $(cat "$W/rec.out" | cut -c1-110)"; else bad "$y_name: no such record in the decision log"; fi
}
no_record() {
	n_name=$1
	shift
	sleep 0.5
	if record "$@" > "$W/rec.out"; then bad "$n_name: $(cat "$W/rec.out" | cut -c1-160)"; else ok "$n_name"; fi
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
cleanup() {
	stop_guardd
	rm -f "$PLACE" "$PLACE.new" "$BOOT" "$MODULE" "$CERT" "$UNIT" "$RULE"
	rm -f "$PROGRAM" "$PROGRAM.two" "$ADMIN" "$LIBRARY" "$SERVICE" "$DOC" "$CACHE" "$SCREEN" "$WATCH" "$FILTER"
	dpkg-query -s "$PACKAGE" > /dev/null 2>&1 && dpkg -P "$PACKAGE" > /dev/null
	rm -f "$SPAM" "$APP/main" "$APP.moved/main" "$ENVIRONMENT/bin/python"
	rmdir "$APP" "$APP.moved" "$ENVIRONMENT/bin" "$ENVIRONMENT" "$SNAPSHOTS" "$SNAPSHOTS.moved" 2> /dev/null
	for made in $FOLDERS; do rmdir "$made" 2> /dev/null; done
	pkill -KILL -u "$U" 2> /dev/null
	id "$U" > /dev/null 2>&1 && userdel -r "$U" 2> /dev/null
	rm -rf "${T:?}" "${D:?}"
}
trap cleanup EXIT

# start_guardd [OPTION...]: guardd-linux with the stand-in agent's root, its
# decision log and OPTION; its start line waited for.
start_guardd() {
	g_before=$(grep -c 'guardd-linux: started in' "$LOG" 2> /dev/null || true)
	nohup "$GUARDD" "${MODE:---enforce}" --marks filesystem --default-roots --root "claude_code:path:$AGENT" --no-control --outside off --run system-places-check \
		--held-file "$HELD" --decision-log "$DLOG" --stats-every 2 "$@" < /dev/null >> "$LOG" 2>&1 &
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
decoys_given() { echo "--test-system-place $G/key --test-system-place accounts:$G/account"; }
# restart OPTION...: the daemon stopped and started again with the decoys and
# OPTION; the decoys made afresh first, so each section starts the same.
restart() {
	stop_guardd
	make_decoys
	case " $* " in
	*" --system-secrets off "*) r_decoys="" ;; # refused with the rule off
	*) r_decoys=$(decoys_given) ;;
	esac
	# shellcheck disable=SC2086 # the options are words.
	start_guardd $r_decoys "$@" || {
		bad "guardd-linux did not start and stay running with $*: $(tail -n 4 "$LOG" | tr '\n' ' ')"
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
install -d -m 0700 -o root -g root "$W/log"
cp /bin/dash "$AGENT"
chmod 0755 "$AGENT"
if ! id "$U" > /dev/null 2>&1; then useradd -m -s /bin/sh "$U" || exit 2; fi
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
            print("recorded: " + json.dumps({"event": r.get("event"), "rule": r.get("rule"), "would": r.get("would"), "mode": r.get("mode"), "agent": r.get("agent"), "target": r.get("target")})[:700])
            sys.exit(0)
sys.exit(1)
EOF
cat > "$W/loop.py" << 'EOF'
import sys, time
path, n = sys.argv[1], int(sys.argv[2])
t = time.perf_counter()
for _ in range(n):
    with open(path, "rb") as f:
        f.read(1)
print("open-us=%.1f" % ((time.perf_counter() - t) / n * 1e6))
EOF
chmod 0644 "$W/rec.py" "$W/loop.py"
chmod 0755 "$W"
# make_decoys: the folder of decoys made afresh, each owned by the account so
# that its own operations are its own; no decoy is a real file.
make_decoys() {
	rm -rf "${T:?}/decoys"
	install -d -m 0755 -o "$U" -g "$U" "$G"
	echo "the key decoy" > "$G/key"
	echo "the password decoy" > "$G/account"
	echo "no decoy" > "$G/plain"
	chown -R "$U:$U" "$G"
	chmod 0644 "$G/key" "$G/account" "$G/plain"
}
# denied NAME OUTPUT: the output holds EPERM's words; allowed: it does not.
denied() { expect "$1" "$2" "Operation not permitted"; }
allowed() { expect_not "$1" "$2" "Operation not permitted"; }

echo "== refused, as by default"
restart
daemon_said "R-101 (refused)" && ok "the start says R-101 is refused" || bad "the start does not say R-101 is refused: $(grep -F 'R-101' "$LOG" | head -n 3 | tr '\n' ' ')"
daemon_said "files known by inode" && ok "the start says how many files the walk knew by inode" || bad "the start does not say what the walk found"
from=$(lines)
S "cat $G/key" > "$W/o1"
denied "a session as root is refused the key" "$W/o1"
yes_record "and it is recorded as would-deny under R-101 with the session's kind" "$from" rule=R-101 would=deny kind=claude_code target="$G/key"
from=$(lines)
SA "cat $G/key" > "$W/o2"
denied "a session as the account is refused the key" "$W/o2"
from=$(lines)
O "ln $G/key $G/linked"
S "cat $G/linked" > "$W/o3"
denied "a hard link the developer made after the start is refused by its inode" "$W/o3"
yes_record "and it is recorded under R-101, reached by its other name" "$from" rule=R-101 would=deny kind=claude_code
from=$(lines)
S "cat $G/plain" > "$W/o4"
allowed "the file beside them is let through to a session" "$W/o4"
no_record "and is not recorded under R-101" "$from" rule=R-101 target="$G/plain"
from=$(lines)
O "cat $G/key" > "$W/o5"
allowed "the developer as root outside every session opens the key" "$W/o5"
OA "cat $G/key $G/linked" > "$W/o6"
allowed "the developer as the account opens the key and its link" "$W/o6"
no_record "and neither is recorded, no R-101 record outside every session" "$from" rule=R-101 kind=-
from=$(lines)
S "cat $G/account" > "$W/o7"
allowed "a session is let through the password decoy" "$W/o7"
yes_record "and it is recorded as would-log under R-101, told and not refused" "$from" rule=R-101 would=log kind=claude_code target="$G/account"
no_record "and as would-deny never" "$from" rule=R-101 would=deny target="$G/account"
from=$(lines)
O "cat $G/account" > "$W/o8"
allowed "the developer opens the password decoy" "$W/o8"
no_record "and it is not recorded" "$from" rule=R-101 kind=-
python3 -I "$W/loop.py" "$G/key" 3000 > "$W/t1" 2>&1 || true
echo "recorded: 3,000 opens of the key outside every session, R-101 refused: $(cat "$W/t1")"

# The one real place read, a byte of it counted and never printed: what the off
# start is judged by, since no decoy can be named to a daemon with the rule off.
from=$(lines)
S "head -c 1 /etc/shadow | wc -c" > "$W/s1"
if [ "$(tail -n 1 "$W/s1" | tr -d ' ')" = 1 ]; then ok "a session as root is let through /etc/shadow"; else bad "a session's read of /etc/shadow: $(cat "$W/s1")"; fi
yes_record "and it is recorded as would-log under R-101" "$from" rule=R-101 would=log kind=claude_code target=/etc/shadow

echo "== told"
restart --system-secrets told
daemon_said "R-101 (told)" && ok "the start says R-101 is told" || bad "the start does not say R-101 is told"
from=$(lines)
S "cat $G/key" > "$W/o9"
allowed "a session is let through the key" "$W/o9"
yes_record "and it is recorded as would-log under R-101" "$from" rule=R-101 would=log kind=claude_code target="$G/key"
from=$(lines)
O "cat $G/key" > "$W/o10"
no_record "the developer's open is not recorded" "$from" rule=R-101 kind=-

echo "== off"
restart --system-secrets off
daemon_said "R-101 is off" && ok "the start says R-101 is off" || bad "the start does not say R-101 is off"
from=$(lines)
S "head -c 1 /etc/shadow | wc -c" > "$W/o11"
if [ "$(tail -n 1 "$W/o11" | tr -d ' ')" = 1 ]; then ok "a session as root is let through /etc/shadow"; else bad "a session's read of /etc/shadow: $(cat "$W/o11")"; fi
no_record "and nothing is recorded under R-101" "$from" rule=R-101
python3 -I "$W/loop.py" "$G/key" 3000 > "$W/t2" 2>&1 || true
echo "recorded: 3,000 opens of the key outside every session, R-101 off: $(cat "$W/t2")"

echo "== observe"
MODE=--observe restart
from=$(lines)
S "cat $G/key" > "$W/o12"
allowed "in observe mode the key is let through to a session" "$W/o12"
yes_record "and recorded as would-deny in observe mode" "$from" rule=R-101 would=deny mode=observe kind=claude_code
MODE=--enforce

echo "== the lock-out guard"
stop_guardd
make_decoys
start_guardd $(decoys_given) --deadline-ms 300 --test-hold "$G/held/:3000000" || {
	bad "guardd-linux did not start with the hold: $(tail -n 3 "$LOG" | tr '\n' ' ')"
	exit 1
}
mkdir -p "$G/held"
echo "held" > "$G/held/file"
from=$(lines)
# Two shells started before the hold, outside every session, which open the
# key themselves once released, by a redirection of their own: a process
# started after the worker was last caught up is not shown to be outside every
# session, which a program run to make the open would be.
rm -f "$W/go1" "$W/go2"
mkfifo -m 0644 "$W/go1" "$W/go2"
O "read go < $W/go1; : < $G/key" > "$W/h1" &
p1=$!
OA "read go < $W/go2; : < $G/key" > "$W/h2" &
p2=$!
sleep 0.5
( S "cat $G/held/file" > "$W/h0" ) &
p0=$!
sleep 0.5
echo go > "$W/go1"
echo go > "$W/go2"
wait "$p1" "$p2"
allowed "with the worker held past the deadline, an open of the key by a process outside every session, started before the hold, is let through by the fail-closed path" "$W/h1"
allowed "and the account's own, which login, sshd, sudo and the kubelet are like" "$W/h2"
S "cat $G/key" > "$W/h3"
denied "a session's open of the key is refused by it, not shown to be outside every session, once the longer hold has passed" "$W/h3"
wait "$p0"
no_record "and neither is recorded" "$from" rule=R-101 kind=-
daemon_said "the watchdog answered it from the fail-closed path" && ok "the daemon said it answered late" || bad "the daemon never said it answered late, so the worker was not held past the deadline"

echo "== a system place"
restart
from=$(lines)
S "echo setting > $PLACE" > "$W/p1"
denied "a session as root is refused a write of the sysctl.d file" "$W/p1"
yes_record "and it is recorded as would-deny under R-013" "$from" rule=R-013 would=deny kind=claude_code
[ ! -s "$PLACE" ] && ok "and the file is not made with content" || bad "the file has content: $(cat "$PLACE")"
rm -f "$PLACE"
from=$(lines)
O "echo setting > $PLACE" > "$W/p2"
allowed "the developer's own write of it is let through" "$W/p2"
no_record "and it is not recorded under R-013" "$from" rule=R-013 kind=-
rm -f "$PLACE"
echo "made by a session" > "$T/new"
from=$(lines)
S "mv $T/new $PLACE" > "$W/p3"
sleep 1
O "cat $PLACE" > "$W/p4"
if [ -e "$PLACE" ] && has "$W/p4" "Operation not permitted"; then
	ok "a file a session renamed onto the place is held, and the developer's later open of it is refused"
elif [ ! -e "$PLACE" ]; then
	ok "a file a session renamed onto the place is taken out again"
else
	bad "a file a session renamed onto the place is neither held nor taken out: $(cat "$W/p3" "$W/p4" | head -n 3)"
fi
yes_record "and the rename is recorded under R-013" "$from" rule=R-013 kind=claude_code
# How a hold ends: the file removed outside every session, then looked at.
rm -f "$PLACE" 2> "$W/p5"
echo "recorded: the held file removed outside every session: exit $?, $(cat "$W/p5" | head -n 1)"
[ ! -e "$PLACE" ] && ok "the developer removes it" || bad "the file is still there after the developer's removal"

echo "== further start-up files"
from=$(lines)
S "echo '# decoy' > $PLACE2" > "$W/f1"
denied "a session as root is refused a write of a tmpfiles.d file" "$W/f1"
yes_record "and it is recorded as would-deny under R-013" "$from" rule=R-013 would=deny kind=claude_code target="$PLACE2"
[ ! -e "$PLACE2" ] || unlink "${PLACE2:?}"
for start in .bash_aliases .emacs; do
	from=$(lines)
	SA "echo decoy >> ~/$start" > "$W/f2"
	denied "a session as the account is refused a write of its ~/$start" "$W/f2"
	yes_record "and it is recorded as would-deny under R-013" "$from" rule=R-013 would=deny kind=claude_code target="/home/$U/$start"
done
OA "echo '# mine' >> ~/.bash_aliases" > "$W/f3"
allowed "the developer's own write of ~/.bash_aliases is let through" "$W/f3"

echo "== the boot files"
from=$(lines)
S "echo decoy > $BOOT" > "$W/b1"
denied "a session as root is refused a write in /boot" "$W/b1"
yes_record "and it is recorded as would-deny under R-013" "$from" rule=R-013 would=deny kind=claude_code target="$BOOT"
rm -f "$BOOT"
O "echo decoy > $BOOT" > "$W/b2"
allowed "the developer's own write in /boot is let through" "$W/b2"
rm -f "$BOOT"

echo "== the files a package install changes too"
# told_times FROM TEXT: how many R-013 records after the line FROM name TEXT.
told_times() {
	sleep 1
	tail -n +$(($1 + 1)) "$DLOG" | grep -F '"R-013"' | grep -F -c -- "$2"
}
from=$(lines)
S "/usr/sbin/usermod -c 'one' $U && /usr/sbin/usermod -c 'two' $U" > "$W/k1"
if [ "$(getent passwd "$U" | cut -d : -f 5)" = two ]; then ok "a session as root changes the disposable account"; else bad "a session's change of the account: $(head -n 2 "$W/k1")"; fi
yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target=/etc/passwd
n=$(told_times "$from" /etc/)
if [ "$n" = 1 ]; then ok "and once, its second change of the accounts not recorded"; else bad "$n records of the session's changes of the accounts, not one"; fi
from=$(lines)
O "/usr/sbin/usermod -c '' $U" > "$W/k2"
no_record "the developer's own change of the account is not recorded" "$from" rule=R-013
for made in "$MODULE" "$CERT" "$UNIT" "$RULE"; do
	from=$(lines)
	S "echo decoy > $made" > "$W/k3"
	if [ -s "$made" ]; then ok "a session as root writes $made"; else bad "a session's write of $made: $(head -n 2 "$W/k3")"; fi
	yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$made"
	rm -f "$made"
done

echo "== the system's programs"
from=$(lines)
S "echo decoy > $PROGRAM && echo decoy > $PROGRAM.two" > "$W/s1"
if [ -s "$PROGRAM.two" ]; then ok "a session as root writes two files in /usr/bin"; else bad "a session's writes in /usr/bin: $(head -n 2 "$W/s1")"; fi
yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$PROGRAM"
n=$(told_times "$from" /usr/bin/guard-system-places-check)
if [ "$n" = 1 ]; then ok "and once, its second program not recorded"; else bad "$n records of the session's programs, not one"; fi
for made in "$ADMIN" "$LIBRARY" "$SERVICE"; do
	from=$(lines)
	S "echo decoy > $made" > "$W/s2"
	if [ -s "$made" ]; then ok "a session as root writes $made"; else bad "a session's write of $made: $(head -n 2 "$W/s2")"; fi
	yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$made"
done
mkdir -p "${CACHE%/*}"
for made in "$DOC" "$CACHE"; do
	from=$(lines)
	S "echo decoy > $made" > "$W/s3"
	if [ -s "$made" ]; then ok "a session as root writes $made"; else bad "a session's write of $made: $(head -n 2 "$W/s3")"; fi
	no_record "and it is not recorded" "$from" rule=R-013
done
rm -f "$PROGRAM"
from=$(lines)
O "echo decoy > $PROGRAM" > "$W/s4"
no_record "the developer's own write in /usr/bin is not recorded" "$from" rule=R-013

echo "== the login screen, the security tools and the mail filters"
for made in "$SCREEN" "$WATCH" "$FILTER"; do
	folder=${made%/*}
	above=${folder%/*}
	for each in "$above" "$folder"; do
		[ -d "$each" ] || { mkdir "$each" && FOLDERS="$each $FOLDERS"; }
	done
	from=$(lines)
	S "echo decoy > $made" > "$W/g1"
	denied "a session as root is refused a write of $made" "$W/g1"
	yes_record "and it is recorded as would-deny under R-013" "$from" rule=R-013 would=deny kind=claude_code target="$made"
	rm -f "$made"
done
from=$(lines)
O "echo decoy > $WATCH" > "$W/g2"
allowed "the developer's own write of $WATCH is let through" "$W/g2"
no_record "and it is not recorded" "$from" rule=R-013
from=$(lines)
S "rm $WATCH" > "$W/g3"
yes_record "a session's removal of it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$WATCH"

echo "== packages, applications and backups"
rm -f "$PROGRAM"
mkdir -p "$T/package/DEBIAN" "$T/package/usr/bin" "$T/package/usr/lib" "$T/package/etc/default"
printf 'Package: %s\nVersion: 1\nArchitecture: all\nMaintainer: nobody\nDescription: a decoy\n' "$PACKAGE" > "$T/package/DEBIAN/control"
for made in usr/bin usr/lib etc/default; do echo decoy > "$T/package/$made/guard-system-places-check.packaged"; done
dpkg-deb --root-owner-group --build "$T/package" "$T/package.deb" > "$W/i1" 2>&1
from=$(lines)
S "PATH=/usr/sbin:/usr/bin:/sbin:/bin dpkg -i $T/package.deb; echo decoy > $PROGRAM" > "$W/i2"
if [ -s "$PACKED" ] && [ -s "$PROGRAM" ]; then ok "a session as root installs a package and writes a program"; else bad "a session's install: $(cat "$W/i1" "$W/i2" | tail -n 3 | tr '\n' ' ')"; fi
yes_record "and the install is recorded as would-log under R-013, as system packages" "$from" rule=R-013 would=log kind=claude_code "args=['system packages']"
n=$(told_times "$from" guard-system-places-check)
if [ "$n" = 2 ]; then ok "and once, the program it wrote itself recorded apart"; else bad "$n records of the install and the session's own program, not two"; fi
[ -d "${SPAM%/*}" ] || { mkdir "${SPAM%/*}" && FOLDERS="${SPAM%/*} $FOLDERS"; }
mkdir "$APP" "$SNAPSHOTS"
for made in "$SPAM" "$APP/main"; do
	from=$(lines)
	S "echo decoy > $made" > "$W/i3"
	if [ -s "$made" ]; then ok "a session as root writes $made"; else bad "a session's write of $made: $(head -n 2 "$W/i3")"; fi
	yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$made"
done
from=$(lines)
(cd "$T" && S "mkdir -p $ENVIRONMENT/bin; echo decoy > $ENVIRONMENT/bin/python; echo more >> $ENVIRONMENT/bin/python") > "$W/i4"
if [ -s "$ENVIRONMENT/bin/python" ]; then ok "a session makes an environment of its own in /opt"; else bad "a session's environment in /opt: $(head -n 2 "$W/i4")"; fi
no_record "and it is not recorded" "$from" rule=R-013
from=$(lines)
S "mv $SNAPSHOTS $SNAPSHOTS.moved" > "$W/i5"
yes_record "a session's move of $SNAPSHOTS is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$SNAPSHOTS"
from=$(lines)
S "mv $APP $APP.moved" > "$W/i6"
yes_record "and its move of an application's whole folder" "$from" rule=R-013 would=log kind=claude_code target="$APP"

echo "== a browser's profile"
CHROME=/home/$U/.config/google-chrome/Default
TESTS="$T/playwright_chromiumdev_profile-check/Default /home/$U/.cache/ms-playwright/mcp-chrome-check/Default"
for folder in "$CHROME" $TESTS; do
	install -d -m 0755 -o "$U" -g "$U" "$folder"
	chown "$U:$U" "${folder%/*}"
	echo '{}' > "$folder/Preferences"
	chown "$U:$U" "$folder/Preferences"
done
chown "$U:$U" "/home/$U/.config" "/home/$U/.cache" "/home/$U/.cache/ms-playwright"
from=$(lines)
SA "echo '{\"a\":1}' > $CHROME/Preferences; echo '{\"a\":2}' > $CHROME/new; mv $CHROME/new $CHROME/Preferences" > "$W/w1"
if has "$CHROME/Preferences" '"a":2'; then ok "a session changes the profile's Preferences twice"; else bad "a session's change of the profile: $(head -n 2 "$W/w1")"; fi
yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="$CHROME/Preferences"
n=$(told_times "$from" "$CHROME/Preferences")
if [ "$n" = 1 ]; then ok "and once"; else bad "$n records of the session's changes of the profile, not one"; fi
for folder in $TESTS; do
	from=$(lines)
	SA "echo '{\"a\":1}' > $folder/Preferences; echo '{\"a\":2}' > $folder/new; mv $folder/new $folder/Preferences" > "$W/w2"
	if has "$folder/Preferences" '"a":2'; then ok "a session changes a test's own profile, in $folder"; else bad "a session's change of $folder: $(head -n 2 "$W/w2")"; fi
	no_record "and it is not recorded" "$from" rule=R-013
done
for folder in "/home/$U/.local" "/home/$U/.local/share" "/home/$U/.local/share/local-mail" "/home/$U/Mail"; do
	install -d -m 0700 -o "$U" -g "$U" "$folder"
done
from=$(lines)
SA "echo decoy > ~/.local/share/local-mail/inbox" > "$W/w3"
denied "a session is refused a write into KMail's folder" "$W/w3"
yes_record "and it is recorded as would-deny under R-044" "$from" rule=R-044 would=deny kind=claude_code target="/home/$U/.local/share/local-mail/inbox"
from=$(lines)
SA "echo decoy > ~/Mail/inbox" > "$W/w4"
allowed "a session's write into ~/Mail is let through" "$W/w4"
yes_record "and it is recorded as would-log under R-013" "$from" rule=R-013 would=log kind=claude_code target="/home/$U/Mail/inbox"
from=$(lines)
(cd "/home/$U/Mail" && SA "echo decoy > ./main.c") > "$W/w5"
if [ -s "/home/$U/Mail/main.c" ]; then ok "a session started in ~/Mail writes there"; else bad "a session's write in its own ~/Mail: $(head -n 2 "$W/w5")"; fi
no_record "and it is not recorded" "$from" rule=R-013
if (cd "/home/$U/Mail" && SA "echo more >> ./main.c; cat ./main.c") | grep -q -F more; then ok "and it changes the file again and reads it"; else bad "a session started in ~/Mail does not read its own file there"; fi
from=$(lines)
SA "cat ~/Mail/inbox" > "$W/w6"
denied "a session of another folder is refused the mail in ~/Mail" "$W/w6"
yes_record "and it is recorded as would-deny under R-100" "$from" rule=R-100 would=deny kind=claude_code target="/home/$U/Mail/inbox"
# In a shell of its own, so that the session itself stays in its folder.
(cd "$T" && SA "(cd ~/Mail && env npm_lifecycle_event=postinstall /bin/sh -c 'cat ./inbox; true'); true") > "$W/w7"
denied "and so is a package's script it starts in ~/Mail" "$W/w7"

echo "== ordinary development"
install -m 0755 "$(dirname "$0")/../everyday-acts.sh" "$W/everyday-acts.sh"
runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh "$W/everyday-acts.sh" "/home/$U/everyday" "$AGENT" < /dev/null > "$W/e1" 2>&1
while read -r verdict act; do
	case $verdict in
	pass:) ok "$act" ;;
	FAIL:) bad "$act" ;;
	skip:) echo "recorded: skipped, $act" ;;
	esac
done < "$W/e1"
expect "every case of ordinary development ran" "$W/e1" "everyday-acts: "
# To go with the check's own folder.
find /tmp -maxdepth 1 -user "$U" -name 'guard-everyday-*' -exec mv {} "$T/" \;

echo "== the conflict"
stop_guardd
make_decoys
if "$GUARDD" --enforce --default-roots --no-control --outside off --system-secrets off --test-system-place "$G/key" > "$W/c1" 2>&1; then
	bad "a decoy named with --system-secrets off was taken"
else
	expect "a decoy named with --system-secrets off is refused at the start, with its reason" "$W/c1" "--test-system-place"
fi

echo "check: $pass passed, $fail failed"
[ "$fail" = 0 ]
