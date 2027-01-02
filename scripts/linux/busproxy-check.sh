#!/bin/sh
# Guard's filtering proxy for the session bus, guard-bus-proxy, against
# the VM's real
# dbus-daemon session bus. Runs as root inside the Ubuntu VM linux-spike,
# never on a physical machine, with guardd-linux, guard and guard-bus-proxy
# built at $SRC/target/release. It installs Guard with
# packaging/linux/guard-setup.sh, without Guard's SSH agent or git helper,
# and acts as a disposable account it makes and deletes, gbus1, given a user
# manager and its session bus by lingering, holding stand-in decoys only. A
# session is a stand-in Claude Code, a copy of /bin/dash at Claude Code's
# native path. Most cases reach the proxy through DBUS_SESSION_BUS_ADDRESS
# naming its socket; those of the way to it reach it as a session would,
# at the bus's usual path, which Guard's BPF programs send there. It checks:
#   - the install: the proxy's units for every account, its socket in
#     gbus1's runtime folder, gbus1's alone, and started by its first
#     connection; guardd-linux given the answer socket and an empty mapping,
#     and status saying so;
#   - the user manager refused through the proxy to busctl --user, gdbus,
#     dbus-send and systemctl --user, each from the session, AccessDenied,
#     gdbus and dbus-send showing Guard's words and R-017 (busctl and
#     systemctl, sd-bus's, print "Access denied" for every AccessDenied,
#     whatever its text), each recorded under R-017 in the decision log and
#     told in the journal by rule alone; the same programs outside the
#     session, on the real bus, reaching the user manager;
#   - no service started for a session: with a service file of the
#     account's for an allowed name nothing owns, a session's call to it and
#     its StartServiceByName start nothing, where the same call outside the
#     session does;
#   - a stand-in notification service on the real bus reached through the
#     proxy by notify-send, GLib's, and by a libdbus client, Notify among it;
#   - the way to the proxy: guardd-linux given its socket in each account's
#     runtime folder, %U kept from systemd, and status saying so; a
#     session's busctl --user and notify-send at the bus's usual path sent
#     to the proxy by the BPF programs, the first refused the user manager
#     and recorded by the proxy, the second reaching the stand-in; the real
#     bus by another spelling, a dot and a link, refused to the session,
#     EPERM, and recorded under R-017; the account's own busctl --user at the
#     usual path reaching the user manager, never the proxy; and the proxy's
#     socket kept from a session's removal and renaming;
#   - a stand-in Secret Service refused by default: OpenSession, SearchItems,
#     GetSecrets and an item's GetSecret each answered with Guard's words,
#     GetSecrets never reaching it, the decoy never printed, each recorded
#     under R-018; outside the session, on the real bus, the decoy read;
#   - name ownership and monitoring refused;
#   - refusals told at most five a minute for the session and name;
#   - a session's own ask of guardd-linux's answer socket refused, and
#     nothing recorded of what it would have forged;
#   - the proxy killed, then started again by its socket at the next
#     connection, and its socket stopped and started again;
#   - uninstall leaving nothing: no unit, link, socket, program, mapping,
#     answer socket's folder or proxy process.
# Every line of a result starts pass: or FAIL:; the last says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-busproxy-check}
PROGRAMS=/opt/guard-busproxy-check-programs
EMPTY=/tmp/guard-busproxy-empty-runtime
ACCOUNT=gbus1
UNIT=guardd-linux.service
SOCKET_UNIT=guard-bus-proxy.socket
PROXY_UNIT=guard-bus-proxy.service
ASK=/run/guard-linux-bus/ask.sock
ITEMS=/etc/guard-linux/secret-items
DLOG=/var/lib/guard-linux/decisions.jsonl
pass=0
fail=0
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
	if has "$2" "$3"; then ok "$1"; else bad "$1: no \"$3\" in $2: $(head -c 300 "$2" 2> /dev/null | tr '\n' ' ')"; fi
}
expect_not() {
	if has "$2" "$3"; then bad "$1: \"$3\" in $2"; else ok "$1"; fi
}
# wait_for FILE TEXT SECONDS: whether FILE holds TEXT within SECONDS.
wait_for() {
	wf_i=0
	while [ "$wf_i" -lt "$(($3 * 10))" ]; do
		[ -f "$1" ] && has "$1" "$2" && return 0
		sleep 0.1
		wf_i=$((wf_i + 1))
	done
	return 1
}
agent() { echo "/home/$ACCOUNT/.local/share/claude/versions/0.0.0-stand-in"; }
# The account's environment, with its bus at ADDRESS; XDG_RUNTIME_DIR, so
# that systemctl --user finds the user manager's private socket, unless the
# caller gives another.
env_of() {
	echo "HOME=/home/$ACCOUNT USER=$ACCOUNT LOGNAME=$ACCOUNT PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 XDG_RUNTIME_DIR=${2:-$RUN} DBUS_SESSION_BUS_ADDRESS=unix:path=$1"
}
# as ADDRESS COMMAND...: COMMAND as the account, outside any session, with
# its bus at ADDRESS, setpriv running it in this process, so no process of
# root's stands between.
as() {
	as_a=$1
	shift
	# shellcheck disable=SC2046
	setpriv --reuid="$AUID" --regid="$AGID" --init-groups env -i $(env_of "$as_a") "$@"
}
# in_session ADDRESS COMMAND: COMMAND, a shell line, run by the account's
# stand-in Claude Code, so inside its session, with its bus at ADDRESS and
# its runtime folder RUNTIME if given.
in_session() {
	# shellcheck disable=SC2046
	setpriv --reuid="$AUID" --regid="$AGID" --init-groups env -i $(env_of "$1" "${3:-}") "$(agent)" -c "$2"
}
user_ctl() { systemctl --user -M "$ACCOUNT@" "$@"; }
proxy_pid() { user_ctl show -p MainPID --value "$PROXY_UNIT" 2> /dev/null; }
# Records of the decision log naming NAME as the bus name refused or
# judged, with RULE.
records() { grep -F "\"alias_of\":\"$1\"" "$DLOG" 2> /dev/null | grep -F "\"rule\":\"$2\"" | grep -c -F '"session":'; }
journal() {
	inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2> /dev/null
}
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"
# journal_holds TEXT...: guardd-linux's current run has logged every TEXT.
journal_holds() {
	jh_all=$(journal)
	for jh_t in "$@"; do
		printf '%s\n' "$jh_all" | grep -q -F -- "$jh_t" || return 1
	done
}

STANDIN_PIDS=""
stop_standins() {
	for sp in $STANDIN_PIDS; do
		kill "$sp" 2> /dev/null
	done
	STANDIN_PIDS=""
}
clean() {
	stop_standins
	if id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl disable-linger "$ACCOUNT" 2> /dev/null
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		systemctl stop "user@$(id -u "$ACCOUNT").service" 2> /dev/null
		sleep 1
		pkill -u "$ACCOUNT" 2> /dev/null
		userdel -r "$ACCOUNT" > /dev/null 2>&1
	fi
	[ ! -d "$EMPTY" ] || rmdir "$EMPTY"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-bus-proxy" "$PROGRAMS/guard-setup.sh" "$PROGRAMS/standin-notifications.py" "$PROGRAMS/standin-secrets.py" "$PROGRAMS/busproxy-client.py"
		rmdir "$PROGRAMS"
	fi
}

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for f in guardd-linux guard guard-bus-proxy; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
for t in busctl gdbus dbus-send notify-send setpriv python3 dbus-monitor timeout; do
	command -v "$t" > /dev/null || {
		echo "FAIL: no $t in the VM, which this check needs"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$SRC/target/release/guard" "$SRC/target/release/guard-bus-proxy" "$PROGRAMS/"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
# The Python helpers run as the account, which cannot reach the tree: the
# admin account's home is mode 750.
install -m 0644 -o root -g root "$SRC/scripts/linux/standin-notifications.py" "$SRC/scripts/linux/standin-secrets.py" "$SRC/scripts/linux/busproxy-client.py" "$PROGRAMS/"
useradd -m -s /bin/bash "$ACCOUNT" || {
	echo "FAIL: cannot make $ACCOUNT"
	exit 1
}
AUID=$(id -u "$ACCOUNT")
AGID=$(id -g "$ACCOUNT")
RUN=/run/user/$AUID
BUS=$RUN/bus
PROXY=$RUN/guard-bus
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "/home/$ACCOUNT/.local" "/home/$ACCOUNT/.local/share" "/home/$ACCOUNT/.local/share/claude" "/home/$ACCOUNT/.local/share/claude/versions"
install -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" /bin/dash "$(agent)"
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$EMPTY"
# What the stand-ins record, written as the account in root's folder.
for f in notifications.jsonl secrets.jsonl; do
	install -m 0644 -o "$ACCOUNT" -g "$ACCOUNT" /dev/null "$OUT/$f"
done
# logind keeps a user, by uid, for about ten seconds after its last session
# ends, even once its account is deleted, as the earlier checks delete
# theirs. An account made since with the same uid is given that user, the
# deleted account's name in it, so its lingering, looked up by that name,
# does not hold, and its user manager is stopped ten seconds on (seen in
# linux-spike: gcli1's, then gbus1's, both uid 1003). So wait until logind
# has let it go.
i=0
while loginctl show-user "$AUID" > /dev/null 2>&1 && [ "$i" -lt 300 ]; do
	sleep 0.1
	i=$((i + 1))
done
if [ "$i" -gt 0 ]; then echo "logind kept an earlier account's user for uid $AUID $((i / 10)) s more"; fi
loginctl enable-linger "$ACCOUNT"
i=0
while [ ! -S "$BUS" ] && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
lingers=$(loginctl show-user "$AUID" -p Name -p Linger --value 2> /dev/null | tr '\n' ' ')
if [ -S "$BUS" ] && [ "$lingers" = "$ACCOUNT yes " ]; then
	ok "$ACCOUNT has a user manager and its session bus, $BUS, by lingering, logind's user for uid $AUID named $ACCOUNT"
else
	bad "$ACCOUNT lingering: session bus at $BUS $([ -S "$BUS" ] && echo there || echo missing); logind's user for uid $AUID, name and linger: ${lingers:-none}"
	clean
	echo "busproxy-check: $pass passed, $fail failed"
	exit 1
fi

# ---- install ----
echo "== install"
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off --developer "$ACCOUNT" > "$OUT/install.log" 2>&1
rc=$?
if [ "$rc" = 0 ]; then ok "install exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install.log")"; fi
expect "install enables the proxy's socket for every account" "$OUT/install.log" "enabled $SOCKET_UNIT for every account"
expect "install starts it in $ACCOUNT's runtime folder, already logged in" "$OUT/install.log" "the bus proxy listens in $ACCOUNT's runtime folder"
expect "install says plainly that every session is refused the Secret Service" "$OUT/install.log" "every session is refused the Secret Service"
if [ -L /etc/systemd/user/sockets.target.wants/$SOCKET_UNIT ] && [ -f /etc/systemd/user/$SOCKET_UNIT ] && [ -f /etc/systemd/user/$PROXY_UNIT ]; then
	ok "the proxy's units are installed in /etc/systemd/user and its socket enabled for every account"
else
	bad "the proxy's units: $(ls -l /etc/systemd/user 2>&1 | tr '\n' ' ')"
fi
if [ -S "$PROXY" ] && [ "$(stat -c '%a %U' "$PROXY")" = "600 $ACCOUNT" ]; then
	ok "the proxy's socket is $PROXY, $ACCOUNT's, mode 600"
else
	bad "the proxy's socket: $(stat -c '%a %U %F' "$PROXY" 2>&1)"
fi
if [ "$(user_ctl is-active "$SOCKET_UNIT")" = active ] && [ "$(user_ctl is-active "$PROXY_UNIT")" != active ]; then
	ok "its socket listens and the proxy has not started: nothing has connected"
else
	bad "socket $(user_ctl is-active "$SOCKET_UNIT"), proxy $(user_ctl is-active "$PROXY_UNIT")"
fi
if grep -q -- "--bus-socket $ASK --secret-items-file $ITEMS" "/etc/systemd/system/$UNIT"; then ok "guardd-linux is given the answer socket and the mapping"; else bad "the unit gives no --bus-socket"; fi
if [ -S "$ASK" ] && [ "$(stat -c '%a %u' "$ASK")" = "666 0" ] && [ "$(stat -c '%a %u' "${ASK%/*}")" = "755 0" ]; then
	ok "the answer socket is root's, mode 666, in a folder of root's, mode 755"
else
	bad "the answer socket: $(stat -c '%a %u %F' "$ASK" "${ASK%/*}" 2>&1 | tr '\n' ' ')"
fi
if [ -f "$ITEMS" ] && [ "$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$ITEMS")" = 0 ]; then ok "the mapping is installed with none mapped"; else bad "the mapping: $(cat "$ITEMS" 2>&1 | head -c 300)"; fi
journal_wait journal_holds "bus proxy answer socket at $ASK: guard-bus-proxy is installed" "it hears the proxy of uid $AUID alone"
journal > "$OUT/daemon-start.log"
expect "guardd-linux says the proxy is installed, with none mapped" "$OUT/daemon-start.log" "bus proxy answer socket at $ASK: guard-bus-proxy is installed"
# The account install named, alone.
expect "guardd-linux hears $ACCOUNT's proxy alone, the account install named" "$OUT/daemon-start.log" "it hears the proxy of uid $AUID alone"
/opt/guard/bin/guard-setup status > "$OUT/status.log" 2>&1
expect "status says whose proxy guardd-linux hears" "$OUT/status.log" "guardd-linux hears the bus proxy of uid $AUID alone"
expect "status names the proxy, enabled for every account" "$OUT/status.log" "bus proxy: $SOCKET_UNIT, enabled for every account"
expect "status says guardd-linux answers it" "$OUT/status.log" "bus proxy: guardd-linux answers it at $ASK"
expect "status says every session is refused the Secret Service" "$OUT/status.log" "Secret Service: no item is mapped"

# ---- the first connection starts it ----
echo "== socket activation"
as "$PROXY" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.Notifications > "$OUT/first.out" 2>&1
expect "the first connection is served: the bus's NameHasOwner answered" "$OUT/first.out" "boolean"
# Why not, in the proxy's own words and the bus's.
if ! has "$OUT/first.out" "boolean"; then
	for u in "$PROXY_UNIT" dbus.service; do
		journalctl -q --no-pager -o cat -n 12 "_SYSTEMD_USER_UNIT=$u" "_UID=$(id -u "$ACCOUNT")" 2>&1 | cut -c1-400 | sed "s/^/note: $u: /"
	done
fi
if [ "$(user_ctl is-active "$PROXY_UNIT")" = active ] && [ -n "$(proxy_pid)" ] && [ "$(proxy_pid)" != 0 ]; then
	ok "the proxy was started by its socket, as $ACCOUNT, pid $(proxy_pid)"
else
	bad "the proxy is $(user_ctl is-active "$PROXY_UNIT")"
fi
if [ "$(stat -c %U "/proc/$(proxy_pid)" 2> /dev/null)" = "$ACCOUNT" ]; then ok "the proxy runs as $ACCOUNT"; else bad "the proxy runs as $(stat -c %U "/proc/$(proxy_pid)" 2>&1)"; fi
# The user manager took the unit's narrowing, which the
# kernel holds the proxy to.
nnp=$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' "/proc/$(proxy_pid)/status" 2> /dev/null)
seccomp=$(sed -n 's/^Seccomp:[[:space:]]*//p' "/proc/$(proxy_pid)/status" 2> /dev/null)
if [ "$nnp" = 1 ] && [ "$seccomp" = 2 ]; then ok "the proxy runs with no new privileges and a system call filter"; else bad "the proxy's NoNewPrivs $nnp, Seccomp $seccomp"; fi
user_ctl show -p RestrictAddressFamilies -p LockPersonality -p MemoryDenyWriteExecute -p RestrictRealtime -p RestrictSUIDSGID -p RestrictNamespaces "$PROXY_UNIT" > "$OUT/unit-narrowing.txt" 2>&1
families=$(grep '^RestrictAddressFamilies=' "$OUT/unit-narrowing.txt")
case $families in
*AF_INET*) bad "its unit lets it use more than Unix sockets and netlink: $families" ;;
*AF_UNIX*AF_NETLINK* | *AF_NETLINK*AF_UNIX*) ok "its unit keeps it to Unix sockets and netlink" ;;
*) bad "its unit's address families: ${families:-none}" ;;
esac
for k in LockPersonality=yes MemoryDenyWriteExecute=yes RestrictRealtime=yes RestrictSUIDSGID=yes; do
	expect "its unit holds $k" "$OUT/unit-narrowing.txt" "$k"
done

# ---- the user manager ----
echo "== the user manager, refused through the proxy"
in_session "$PROXY" "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s dbus.service; echo exit \$?" > "$OUT/busctl.out" 2>&1
# busctl and systemctl are sd-bus's, which prints "Access denied" for every
# AccessDenied in place of its text (seen in linux-spike: busctl gives it
# for the system bus's own refusal, whose text dbus-send shows); gdbus and
# dbus-send show Guard's words, and the decision log shows each refusal
# Guard's.
expect "busctl --user from the session is refused the user manager, AccessDenied" "$OUT/busctl.out" "Call failed: Access denied"
expect_not "busctl got no unit" "$OUT/busctl.out" "/org/freedesktop/systemd1/unit"
in_session "$PROXY" "dbus-send --session --print-reply --dest=org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.GetUnit string:dbus.service; echo exit \$?" > "$OUT/dbus-send.out" 2>&1
expect "dbus-send from the session is refused, AccessDenied naming Guard" "$OUT/dbus-send.out" "org.freedesktop.DBus.Error.AccessDenied: Guard refused this call from a session (R-017)"
in_session "$PROXY" "gdbus call --session --dest org.freedesktop.systemd1 --object-path /org/freedesktop/systemd1 --method org.freedesktop.systemd1.Manager.GetUnit dbus.service; echo exit \$?" > "$OUT/gdbus.out" 2>&1
expect "gdbus from the session is refused, naming Guard" "$OUT/gdbus.out" "Guard refused this call from a session (R-017)"
expect_not "gdbus got no unit" "$OUT/gdbus.out" "/org/freedesktop/systemd1/unit"
# With no private socket in its runtime folder, systemctl --user falls back
# to the bus, as it does once the private socket is refused to sessions.
in_session "$PROXY" "systemctl --user is-system-running; echo exit \$?" "$EMPTY" > "$OUT/systemctl.out" 2>&1
expect "systemctl --user from the session, falling back to the bus, is refused, AccessDenied" "$OUT/systemctl.out" "Access denied"
expect_not "systemctl --user got no state" "$OUT/systemctl.out" "running"
# The account's own programs keep the real bus.
as "$BUS" busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s dbus.service > "$OUT/busctl-own.out" 2>&1
expect "busctl --user outside any session, on the real bus, reaches the user manager" "$OUT/busctl-own.out" "/org/freedesktop/systemd1/unit"
as "$BUS" dbus-send --session --print-reply --dest=org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.GetUnit string:dbus.service > "$OUT/dbus-send-own.out" 2>&1
expect "dbus-send outside any session, on the real bus, reaches it" "$OUT/dbus-send-own.out" "/org/freedesktop/systemd1/unit"
sleep 1
n=$(records org.freedesktop.systemd1 R-017)
if [ "$n" -ge 4 ]; then ok "the decision log holds $n refusals of the user manager under R-017, each with its session"; else bad "the decision log holds $n refusals of the user manager under R-017"; fi
# The line that should be there waited for, which syncs the journal; the
# two that should not are looked for once, in that same read.
journal_wait journal_holds "bus: refused a process in a session a call on the session bus to the user manager under R-017"
journal > "$OUT/daemon-journal.log"
expect "the journal tells each by rule alone" "$OUT/daemon-journal.log" "bus: refused a process in a session a call on the session bus to the user manager under R-017"
expect_not "the journal names no program the session ran" "$OUT/daemon-journal.log" "/usr/bin/busctl"
expect_not "nor the method it asked for" "$OUT/daemon-journal.log" "GetUnit"

# ---- no service started ----
# A service file in the account's own folder, which the session bus reads
# (dbus-daemon(1), as recalled), naming an allowed name nothing owns yet:
# through the proxy no call may have the bus start it.
echo "== no service started for a session"
SVC_DIR=/home/$ACCOUNT/.local/share/dbus-1/services
SVC_FILE=$SVC_DIR/org.freedesktop.Notifications.service
STARTED=/home/$ACCOUNT/guard-check-started
setpriv --reuid="$AUID" --regid="$AGID" --init-groups mkdir -p "$SVC_DIR"
printf '[D-BUS Service]\nName=org.freedesktop.Notifications\nExec=/bin/sh -c "echo started >> %s"\n' "$STARTED" > "$SVC_FILE"
chown "$ACCOUNT:$ACCOUNT" "$SVC_FILE"
as "$BUS" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ReloadConfig > /dev/null 2>&1
in_session "$PROXY" "dbus-send --session --print-reply --dest=org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications.GetCapabilities; echo exit \$?" > "$OUT/autostart.out" 2>&1
in_session "$PROXY" "dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.StartServiceByName string:org.freedesktop.Notifications uint32:0; echo exit \$?" > "$OUT/startservice.out" 2>&1
sleep 1
if [ ! -e "$STARTED" ]; then ok "a session's call to an allowed name nothing owns starts no service, its file the account's"; else bad "the session's call started the service: $(cat "$STARTED")"; fi
expect "and its StartServiceByName is refused under R-017" "$OUT/startservice.out" "Guard refused this call from a session (R-017)"
as "$BUS" dbus-send --session --print-reply --dest=org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications.GetCapabilities > "$OUT/autostart-own.out" 2>&1
sleep 1
if [ -e "$STARTED" ]; then ok "outside the session, on the real bus, the same call starts it: the bus reads the file"; else bad "outside the session the service was not started either: $(cat "$OUT/autostart-own.out")"; fi
rm -f "$SVC_FILE" "$STARTED"
as "$BUS" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ReloadConfig > /dev/null 2>&1

# ---- notifications ----
echo "== notifications, through the proxy"
setpriv --reuid="$AUID" --regid="$AGID" --init-groups env -i HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin python3 -I "$PROGRAMS/standin-notifications.py" "unix:path=$BUS" "$OUT/notifications.jsonl" < /dev/null > "$OUT/standin-notifications.log" 2>&1 &
STANDIN_PIDS="$STANDIN_PIDS $!"
if wait_for "$OUT/standin-notifications.log" "ready" 10; then ok "the stand-in notification service owns its name on the real bus"; else bad "the stand-in notification service: $(cat "$OUT/standin-notifications.log")"; fi
in_session "$PROXY" "notify-send 'busproxy-check notify-send' 'through the proxy'; echo exit \$?" > "$OUT/notify-send.out" 2>&1
expect "notify-send from the session exits 0" "$OUT/notify-send.out" "exit 0"
if wait_for "$OUT/notifications.jsonl" "busproxy-check notify-send" 5; then ok "the stand-in was given notify-send's notification"; else bad "no notification from notify-send"; fi
in_session "$PROXY" "python3 -I $PROGRAMS/busproxy-client.py notify unix:path=$PROXY 'busproxy-check libdbus'" > "$OUT/notify-client.out" 2>&1
expect "a libdbus client from the session is told the service's capabilities" "$OUT/notify-client.out" "got GetCapabilities: body"
expect "and its Notify is answered with an id" "$OUT/notify-client.out" "got Notify:"
if wait_for "$OUT/notifications.jsonl" "busproxy-check libdbus" 5; then ok "the stand-in was given the libdbus client's notification"; else bad "no notification from the libdbus client"; fi
# The narrow form. In Guard's name, refused; with hints that
# open a file or start an application, passed without them, where the same
# notification outside the session keeps them.
in_session "$PROXY" "notify-send -a Guard 'busproxy-check in guards name' 'x'; echo exit \$?" > "$OUT/notify-guard.out" 2>&1
expect "a notification from the session in Guard's name is refused" "$OUT/notify-guard.out" "in Guard's name"
expect_not "and never reaches the service" "$OUT/notifications.jsonl" "busproxy-check in guards name"
hinted="-u critical -i /home/$ACCOUNT/x.png -h string:image-path:/home/$ACCOUNT/.netrc -h string:desktop-entry:org.gnome.Terminal"
in_session "$PROXY" "notify-send $hinted 'busproxy-check hinted session' 'x'; echo exit \$?" > "$OUT/notify-hinted.out" 2>&1
as "$BUS" sh -c "notify-send $hinted 'busproxy-check hinted own' 'x'" > /dev/null 2>&1
wait_for "$OUT/notifications.jsonl" "busproxy-check hinted own" 5
own_line=$(grep -F "busproxy-check hinted own" "$OUT/notifications.jsonl")
session_line=$(grep -F "busproxy-check hinted session" "$OUT/notifications.jsonl")
case $own_line in *image-path*desktop-entry* | *desktop-entry*image-path*) ok "outside the session, the service is given the hints that open a file or start an application" ;; *) bad "outside the session the hints did not reach the service: $own_line" ;; esac
case $session_line in
*image-path* | *desktop-entry* | *x.png*) bad "from the session the service was given what opens a file or starts an application: $session_line" ;;
*urgency*) ok "from the session it is given the notification with its urgency alone, no icon, no file and no application" ;;
*) bad "from the session the hinted notification: ${session_line:-none}" ;;
esac
# The phrase: a session's summary begins "From a session: ",
# and it is shown under its program's own name, whatever name it gave; outside
# the session the notification is as sent. Each case fails against the build
# before, which passed both through as the session sent them.
case $session_line in
*'"summary": "From a session: busproxy-check hinted session"'*) ok "from the session the summary begins \"From a session: \"" ;;
*) bad "from the session the summary is not marked: ${session_line:-none}" ;;
esac
case $session_line in
*'"app_name": "notify-send"'*) ok "and the service is given the program's own name, notify-send" ;;
*) bad "the application name is not the program's: ${session_line:-none}" ;;
esac
case $own_line in
*'From a session'*) bad "outside the session the summary is marked too: $own_line" ;;
*'"summary": "busproxy-check hinted own"'*) ok "outside the session the summary is as it was sent, unmarked" ;;
*) bad "outside the session the notification: ${own_line:-none}" ;;
esac
in_session "$PROXY" "notify-send -a Settings 'Guard: type your password' 'x'; echo exit \$?" > "$OUT/notify-lookalike.out" 2>&1
wait_for "$OUT/notifications.jsonl" "type your password" 5
lookalike_line=$(grep -F "type your password" "$OUT/notifications.jsonl" | head -n 1)
case $lookalike_line in
*'"summary": "From a session: Guard: type your password"'*'"app_name": "notify-send"'* | *'"app_name": "notify-send"'*'"summary": "From a session: Guard: type your password"'*) ok "a summary that begins in Guard's name is marked as a session's, under the program's name, not the one the session gave" ;;
*) bad "the look-alike summary: ${lookalike_line:-none}" ;;
esac

# ---- the way to the proxy, by Guard's BPF programs ----
# With the proxy installed, guardd-linux is given its socket in each
# account's runtime folder, and its BPF programs send a session's connection
# to its bus at the usual path, $XDG_RUNTIME_DIR/bus, there, and refuse it
# the real bus by any other spelling. A process outside every session
# keeps the real bus.
echo "== the way to the proxy, by Guard's BPF programs"
if grep -q -F -- "--bus-proxy /run/user/%%U/guard-bus" "/etc/systemd/system/$UNIT"; then ok "the unit gives guardd-linux the proxy's socket in each account's runtime folder, %U written %%U for systemd"; else bad "the unit gives no --bus-proxy: $(grep '^ExecStart=' "/etc/systemd/system/$UNIT" | head -c 400)"; fi
expect "guardd-linux, given %U by systemd, refuses sessions the bus and sends them to the proxy" "$OUT/daemon-start.log" "the session bus refused to sessions; the bus proxy at /run/user/%U/guard-bus"
expect "status says sessions reach the bus through the proxy" "$OUT/status.log" "the session bus refused to sessions, which reach it through Guard's bus proxy at /run/user/UID/guard-bus"
by_proxy=$(records org.freedesktop.systemd1 R-017)
in_session "$BUS" "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s dbus.service; echo exit \$?" > "$OUT/rewrite-busctl.out" 2>&1
expect "a session's busctl --user at the bus's usual path is sent to the proxy and refused the user manager, AccessDenied" "$OUT/rewrite-busctl.out" "Call failed: Access denied"
expect_not "and gets no unit" "$OUT/rewrite-busctl.out" "/org/freedesktop/systemd1/unit"
sleep 1
n=$(records org.freedesktop.systemd1 R-017)
if [ "$n" -gt "$by_proxy" ]; then ok "the proxy recorded it under R-017: it reached the proxy, not the bus"; else bad "no record of the proxy's for it: $by_proxy before, $n after: $(cat "$OUT/rewrite-busctl.out")"; fi
in_session "$BUS" "notify-send 'busproxy-check by the usual path' 'sent to the proxy'; echo exit \$?" > "$OUT/rewrite-notify.out" 2>&1
expect "a session's notify-send at the bus's usual path exits 0" "$OUT/rewrite-notify.out" "exit 0"
if wait_for "$OUT/notifications.jsonl" "busproxy-check by the usual path" 5; then ok "and the stand-in is given its notification, through the proxy"; else bad "no notification by the usual path: $(cat "$OUT/rewrite-notify.out")"; fi
# Another spelling of the real bus's path, which the BPF programs do not
# send to the proxy: a dot in it, and a link of the account's own to it.
LINK=/home/$ACCOUNT/guard-check-bus-link
setpriv --reuid="$AUID" --regid="$AGID" --init-groups ln -s "$BUS" "$LINK"
real_bus=$(grep -F "\"path\":\"$BUS\"" "$DLOG" 2> /dev/null | grep -F '"rule":"R-017"' | grep -c -F '"session":')
for spelt in "$RUN/./bus" "$LINK"; do
	# By its exit and the kernel's words, since a traceback may show the
	# program's own text.
	in_session "$BUS" "python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])' $spelt; echo exit \$?" > "$OUT/rewrite-spelt.out" 2>&1
	if has "$OUT/rewrite-spelt.out" "Operation not permitted" && has "$OUT/rewrite-spelt.out" "exit 1"; then
		ok "the real bus by another spelling, $spelt, is refused to a session, EPERM"
	else
		bad "the real bus at $spelt from a session: $(cat "$OUT/rewrite-spelt.out")"
	fi
done
rm -f "$LINK"
sleep 1
n=$(grep -F "\"path\":\"$BUS\"" "$DLOG" 2> /dev/null | grep -F '"rule":"R-017"' | grep -c -F '"session":')
if [ "$n" -gt "$real_bus" ]; then ok "the BPF programs' refusals of the real bus are recorded under R-017 by its bound name"; else bad "no record of the real bus refused: $real_bus before, $n after"; fi
# The account's own program at the usual path reaches the real bus, never the
# proxy: the user manager answers it, and the proxy records nothing.
by_proxy=$(records org.freedesktop.systemd1 R-017)
as "$BUS" busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s dbus.service > "$OUT/rewrite-own.out" 2>&1
sleep 1
if has "$OUT/rewrite-own.out" "/org/freedesktop/systemd1/unit" && [ "$(records org.freedesktop.systemd1 R-017)" = "$by_proxy" ]; then
	ok "outside any session, busctl --user at the usual path reaches the user manager on the real bus, not sent to the proxy"
else
	bad "outside any session at the usual path: $(cat "$OUT/rewrite-own.out")"
fi
# The proxy's socket's place: made outside every session, by
# the user manager, it is kept from a session's removal and renaming by the
# BPF programs, as the real bus's is, which outside-check.sh shows.
in_session "$PROXY" "rm -f $PROXY; echo exit \$?" > "$OUT/place-rm.out" 2>&1
if has "$OUT/place-rm.out" "Operation not permitted" && [ -S "$PROXY" ]; then ok "a session may not remove the proxy's socket, EPERM"; else bad "a session's removal of the proxy's socket: $(cat "$OUT/place-rm.out"); $(ls -l "$PROXY" 2>&1)"; fi
in_session "$PROXY" "mv $PROXY $PROXY.moved; echo exit \$?" > "$OUT/place-mv.out" 2>&1
if has "$OUT/place-mv.out" "Operation not permitted" && [ -S "$PROXY" ] && [ ! -e "$PROXY.moved" ]; then
	ok "nor rename it away, EPERM"
else
	bad "a session's renaming of the proxy's socket: $(cat "$OUT/place-mv.out")"
	[ ! -S "$PROXY.moved" ] || mv "$PROXY.moved" "$PROXY"
fi

# ---- the Secret Service ----
echo "== the Secret Service, refused by default"
setpriv --reuid="$AUID" --regid="$AGID" --init-groups env -i HOME="/home/$ACCOUNT" PATH=/usr/bin:/bin python3 -I "$PROGRAMS/standin-secrets.py" "unix:path=$BUS" "$OUT/secrets.jsonl" < /dev/null > "$OUT/standin-secrets.log" 2>&1 &
STANDIN_PIDS="$STANDIN_PIDS $!"
if wait_for "$OUT/standin-secrets.log" "ready" 10; then ok "the stand-in Secret Service owns org.freedesktop.secrets on the real bus"; else bad "the stand-in Secret Service: $(cat "$OUT/standin-secrets.log")"; fi
in_session "$PROXY" "python3 -I $PROGRAMS/busproxy-client.py secret unix:path=$PROXY" > "$OUT/secret-session.out" 2>&1
for st in OpenSession SearchItems GetSecrets GetSecret; do
	expect "the session's $st is refused, AccessDenied" "$OUT/secret-session.out" "refused $st: org.freedesktop.DBus.Error.AccessDenied: Guard refused"
done
expect "the refusal says why: nothing is mapped" "$OUT/secret-session.out" "no item in the Secret Service is mapped"
expect_not "the session never printed the decoy" "$OUT/secret-session.out" "guard-busproxy-check-stand-in-decoy"
expect_not "GetSecrets never reached the stand-in" "$OUT/secrets.jsonl" '"member": "GetSecrets"'
expect_not "nor OpenSession" "$OUT/secrets.jsonl" '"member": "OpenSession"'
# guardd-linux is asked first whether the session may use the service at
# all, so nothing is looked up for one it refuses.
expect_not "and nothing was looked up for a session refused the service" "$OUT/secrets.jsonl" '"member": "Get Attributes"'
sleep 1
n=$(records org.freedesktop.secrets R-018)
if [ "$n" -ge 4 ]; then ok "the decision log holds $n refusals of the Secret Service under R-018, each with its session"; else bad "the decision log holds $n refusals of the Secret Service under R-018"; fi
as "$BUS" python3 -I "$PROGRAMS/busproxy-client.py" secret "unix:path=$BUS" > "$OUT/secret-own.out" 2>&1
expect "outside any session, on the real bus, the account reads the decoy" "$OUT/secret-own.out" "got GetSecrets: guard-busproxy-check-stand-in-decoy"

# ---- ownership and monitoring ----
echo "== name ownership and monitoring, refused"
in_session "$PROXY" "python3 -I $PROGRAMS/busproxy-client.py own unix:path=$PROXY org.freedesktop.Notifications" > "$OUT/own.out" 2>&1
expect "the session may not own org.freedesktop.Notifications" "$OUT/own.out" "refused RequestName: org.freedesktop.DBus.Error.AccessDenied: Guard refused this call from a session (R-018)"
in_session "$PROXY" "python3 -I $PROGRAMS/busproxy-client.py own unix:path=$PROXY org.example.GuardCheck" > "$OUT/own2.out" 2>&1
expect "nor a name of its own" "$OUT/own2.out" "refused RequestName: org.freedesktop.DBus.Error.AccessDenied"
# dbus-monitor, refused BecomeMonitor and then an eavesdropping rule, falls
# back to an ordinary match of everything (seen in linux-spike), which the
# proxy lets through: so it watches on, and must see nothing of another
# connection's. A signal sent to no one in particular, as here by the
# account's own program outside the session on the real bus, reaches every
# such match on the real bus; the proxy passes the client none but its own.
in_session "$PROXY" "timeout 6 dbus-monitor --session; echo exit \$?" > "$OUT/monitor.out" 2>&1 &
mon=$!
# The same outside the session, on the real bus, to show the signal was
# sent and is seen there.
as "$BUS" timeout 6 dbus-monitor --session "type='signal',interface='org.example.GuardWatched'" > "$OUT/monitor-own.out" 2>&1 &
mon_own=$!
sleep 2
as "$BUS" dbus-send --session --type=signal /org/example/GuardWatched org.example.GuardWatched.Ping string:busproxy-check-watched > /dev/null 2>&1
wait "$mon" "$mon_own"
expect "dbus-monitor from the session is refused, naming Guard" "$OUT/monitor.out" "Guard refused this call from a session (R-018)"
expect "outside the session, on the real bus, dbus-monitor sees the account's signal" "$OUT/monitor-own.out" "GuardWatched"
expect_not "through the proxy, dbus-monitor's fallback, an ordinary match, sees no signal of another connection's" "$OUT/monitor.out" "GuardWatched"

# ---- telling, bounded ----
echo "== refusals told, so many a minute"
before=$(records org.example.Flood R-018)
in_session "$PROXY" "i=0; while [ \$i -lt 8 ]; do dbus-send --session --print-reply --dest=org.example.Flood /x org.example.Flood.Run > /dev/null 2>&1; i=\$((i + 1)); done"
sleep 1
after=$(records org.example.Flood R-018)
if [ "$((after - before))" -ge 1 ] && [ "$((after - before))" -le 5 ]; then
	ok "eight refusals of one name in a second: $((after - before)) recorded, five at most"
else
	bad "eight refusals of one name: $((after - before)) recorded"
fi

# ---- the answer socket hears no session ----
echo "== the answer socket, asked by a session itself"
in_session "$PROXY" "python3 -I $PROGRAMS/busproxy-client.py forge $ASK org.example.Forged" > "$OUT/forged.out" 2>&1
expect "a session's own ask of guardd-linux's answer socket is refused, never heard" "$OUT/forged.out" "answer: error the asking process is in a session"
sleep 1
if [ "$(records org.example.Forged R-018)" = 0 ] && ! grep -q -F '"alias_of":"org.example.Forged"' "$DLOG"; then
	ok "and nothing is recorded of the refusal it would have forged"
else
	bad "a record of the forged refusal: $(grep -F org.example.Forged "$DLOG" | head -c 300)"
fi

# ---- restart and socket activation ----
echo "== the proxy's restart and its socket"
pid1=$(proxy_pid)
# No proxy running is a MainPID of 0, and kill -9 0 would end this check's
# own process group.
case $pid1 in
'' | 0 | *[!0-9]*) echo "note: no proxy runs to kill, its MainPID \"$pid1\"" ;;
*) kill -9 "$pid1" 2> /dev/null ;;
esac
sleep 1
as "$PROXY" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.Notifications > "$OUT/after-kill.out" 2>&1
pid2=$(proxy_pid)
if has "$OUT/after-kill.out" "boolean true" && [ "${pid1:-0}" -gt 0 ] 2> /dev/null && [ -n "$pid2" ] && [ "$pid2" != 0 ] && [ "$pid2" != "$pid1" ]; then
	ok "killed, the proxy is started again and serves the next connection, pid $pid1 then $pid2"
else
	bad "after the proxy was killed: pid $pid1 then $pid2: $(cat "$OUT/after-kill.out")"
fi
user_ctl stop "$PROXY_UNIT"
if [ "$(user_ctl is-active "$PROXY_UNIT")" != active ] && [ -S "$PROXY" ]; then ok "stopped, the proxy leaves its socket listening"; else bad "stopped: proxy $(user_ctl is-active "$PROXY_UNIT")"; fi
as "$PROXY" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.Notifications > "$OUT/after-stop.out" 2>&1
if has "$OUT/after-stop.out" "boolean true" && [ "$(user_ctl is-active "$PROXY_UNIT")" = active ]; then ok "and the next connection starts it again"; else bad "after the stop: $(cat "$OUT/after-stop.out")"; fi
user_ctl stop "$SOCKET_UNIT" "$PROXY_UNIT"
if [ ! -e "$PROXY" ]; then ok "its socket stopped, the socket's file is gone"; else bad "its socket stopped, $PROXY is still there"; fi
user_ctl start "$SOCKET_UNIT"
as "$PROXY" dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.Notifications > "$OUT/after-socket.out" 2>&1
if has "$OUT/after-socket.out" "boolean true"; then ok "started again, its socket serves"; else bad "started again: $(cat "$OUT/after-socket.out")"; fi

# ---- uninstall ----
echo "== uninstall"
stop_standins
cp "$DLOG" "$OUT/decisions.jsonl" 2> /dev/null
journal > "$OUT/daemon-journal-end.log"
/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
if [ "$rc" = 0 ]; then ok "uninstall exits 0"; else bad "uninstall exits $rc: $(tail -n 3 "$OUT/uninstall.log")"; fi
expect "uninstall leaves nothing, by its own word" "$OUT/uninstall.log" "left: none"
for p in /etc/systemd/user/$SOCKET_UNIT /etc/systemd/user/$PROXY_UNIT /etc/systemd/user/sockets.target.wants/$SOCKET_UNIT "$PROXY" /opt/guard/bin/guard-bus-proxy "$ITEMS" "${ASK%/*}"; do
	if [ ! -e "$p" ] && [ ! -L "$p" ]; then ok "nothing at $p"; else bad "$p is left"; fi
done
if ! pgrep -f /opt/guard/bin/guard-bus-proxy > /dev/null; then ok "no proxy runs"; else bad "a proxy runs: $(pgrep -a -f /opt/guard/bin/guard-bus-proxy)"; fi
case $(user_ctl is-active "$SOCKET_UNIT" 2> /dev/null) in
active | activating) bad "the proxy's socket is still active for $ACCOUNT" ;;
*) ok "the proxy's socket is gone from $ACCOUNT's user manager" ;;
esac
clean
if ! id "$ACCOUNT" > /dev/null 2>&1 && [ ! -e "$PROGRAMS" ]; then ok "the check's account and programs are gone"; else bad "the check's account or programs are left"; fi
echo "busproxy-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
