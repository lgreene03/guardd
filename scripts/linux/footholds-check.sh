#!/bin/sh
# Footholds from outside on Linux, the parts that only tell. Runs as root inside
# the Ubuntu VM linux-spike, never on a physical machine, with guardd-linux
# and guard built at $SRC/target/release. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# and acts as two disposable accounts it makes and deletes, gfoot1 and
# gfoot2. Benign by construction: its stand-in listeners are Ubuntu's own
# python3 -m http.server, serving an empty folder, and UDP sockets that read
# nothing, and its login is a loopback SSH login by a key it makes for the
# check alone. It checks:
#   - guard exposure: stand-in listeners on 0.0.0.0, ::, 127.0.0.1
#     and ::1, TCP and UDP, only those beyond loopback listed; port 22 shown
#     as ssh.socket's and sshd's; OpenSSH's server on; each account seeing
#     its own listeners and the system's, root seeing every account's; ufw's
#     state as /etc/ufw/ufw.conf says it; each listing's time recorded;
#     --json; guard coverage's line;
#   - the record of logins: a loopback login by gfoot1 gives one
#     record under R-025 in the decision log, with its address, sshd as its
#     service, logind's session, and the monitor as its actor, logind's
#     leader; and its end on logout;
#   - probe P11 at little cost, recorded and not counted: a stand-in in a
#     network namespace of its own, whether the listing names it and whether
#     /proc/PID/net shows it;
#   - what a session can make the inventory do: a holder of 2,000 sockets started with
#     20,000 arguments, guard exposure answering in time, each account shown
#     at most 512 and the daemon's peak memory growing under 64 MB;
#     66,000 UDP sockets on loopback, the listing saying it read no more,
#     keeping what it read and never saying OpenSSH's server is off; a
#     listener at a path that is not valid UTF-8, listed; a message of
#     5 MiB to the logind follower's connection, recorded, then a login
#     recorded with its end, and a login made while guardd-linux is stopped,
#     recorded as found open once it starts, with its end;
#   - a server forked 600 times, its socket shared by
#     every fork, each with 64 arguments of 1,000 bytes, listed at most 16
#     times and said, the daemon's peak memory, reset first, growing under
#     24 MB; and a login recorded before guardd-linux starts again,
#     not recorded again after;
#     each stand-in, Ubuntu's own python3 as gfoot1, and the login gfoot1's;
#   - uninstall leaving nothing.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-footholds-check}
PROGRAMS=/opt/guard-footholds-check-programs
W=/tmp/guard-footholds-check-work
NETNS=guardfootp11
UNIT=guardd-linux.service
GUARD=/usr/local/bin/guard
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
pass=0
fail=0
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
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
# listening PORT PROTO: whether something listens on PORT, by ss.
listening() {
	case $2 in
	tcp) ss -ltnH "sport = :$1" 2> /dev/null | grep -q . ;;
	*) ss -lunH "sport = :$1" 2> /dev/null | grep -q . ;;
	esac
}
# wait_listening PORT PROTO: whether it listens within five seconds.
wait_listening() {
	wl_i=0
	while [ $wl_i -lt 50 ]; do
		listening "$1" "$2" && return 0
		sleep 0.1
		wl_i=$((wl_i + 1))
	done
	return 1
}
# wait_serving: whether guardd-linux's current run says, within 30 seconds,
# that it serves the report socket.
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
# pid_on PORT PROTO: the pid that holds the port, by ss, as root.
pid_on() {
	case $2 in
	tcp) ss -ltnpH "sport = :$1" 2> /dev/null ;;
	*) ss -lunpH "sport = :$1" 2> /dev/null ;;
	esac | grep -o 'pid=[0-9]*' | head -n 1 | cut -d= -f2
}

clean() {
	for cl_u in gfoot1 gfoot2; do
		id "$cl_u" > /dev/null 2>&1 || continue
		loginctl terminate-user "$cl_u" 2> /dev/null
		pkill -u "$cl_u" 2> /dev/null
		sleep 1
		pkill -9 -u "$cl_u" 2> /dev/null
		userdel -r "$cl_u" > /dev/null 2>&1
	done
	if ip netns list 2> /dev/null | grep -q "^$NETNS\\b"; then
		ip netns pids "$NETNS" 2> /dev/null | xargs -r kill 2> /dev/null
		ip netns delete "$NETNS" 2> /dev/null
	fi
	rm -rf "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
	[ "$ssh_started" != yes ] || systemctl stop ssh.service 2> /dev/null
}

# Whatever ends the check, a signal among them, it takes away what it
# made: dash runs no EXIT trap on a signal it does not trap, so each is
# trapped to an exit.
installed=no
ssh_started=no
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
for u in gfoot1 gfoot2; do
	useradd -m -s /bin/bash "$u" || {
		echo "FAIL: cannot make $u"
		exit 1
	}
	install -d -m 0755 -o "$u" -g "$u" "/home/$u/empty"
done
cat > /home/gfoot1/udp.py << 'EOF'
import socket, time
socks = []
for fam, addr, port in ((socket.AF_INET, "0.0.0.0", 18511), (socket.AF_INET6, "::", 18512), (socket.AF_INET, "127.0.0.1", 18513), (socket.AF_INET6, "::1", 18514)):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    socks.append(s)
time.sleep(600)
EOF
chown gfoot1:gfoot1 /home/gfoot1/udp.py

# ---- install ----
echo "== install"
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off > "$OUT/install.log" 2>&1
rc=$?
installed=yes
if [ "$rc" = 0 ]; then ok "install exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install.log")"; fi
if wait_serving; then ok "guardd-linux serves the report socket"; else bad "guardd-linux did not say it serves $SOCKET"; fi
inv=$(systemctl show -p InvocationID --value "$UNIT")
i=0
while [ $i -lt 50 ] && ! journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2> /dev/null | grep -q -F "remote logins recorded from logind"; do
	sleep 0.1
	i=$((i + 1))
done
journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/daemon-start.log" 2>&1
expect "guardd-linux follows logind on the system bus" "$OUT/daemon-start.log" "remote logins recorded from logind under R-025, through the system bus"

# ---- stand-in listeners ----
echo "== stand-in listeners"
for spec in "0.0.0.0 18501" ":: 18502" "127.0.0.1 18503" "::1 18504"; do
	set -- $spec
	as_user gfoot1 python3 -m http.server --bind "$1" --directory /home/gfoot1/empty "$2" < /dev/null > /dev/null 2>&1 &
done
as_user gfoot1 python3 /home/gfoot1/udp.py < /dev/null > /dev/null 2>&1 &
as_user gfoot2 python3 -m http.server --bind 0.0.0.0 --directory /home/gfoot2/empty 18521 < /dev/null > /dev/null 2>&1 &
up=yes
for p in 18501 18502 18503 18504 18521; do wait_listening "$p" tcp || up="no, $p"; done
for p in 18511 18512 18513 18514; do wait_listening "$p" udp || up="no, $p"; done
if [ "$up" = yes ]; then ok "every stand-in listens"; else bad "the stand-ins: $up"; fi
P1=$(pid_on 18501 tcp)
P2=$(pid_on 18502 tcp)
PU=$(pid_on 18511 udp)
PO=$(pid_on 18521 tcp)
# sshd's listener runs only once ssh.socket has handed it a connection, so
# on a guest just booted port 22 is systemd's alone: started here, so that
# its two holders are there to list, and stopped at the end if it was not
# running before, ssh.socket listening throughout.
if [ "$(systemctl is-active ssh.service 2> /dev/null)" != active ]; then
	systemctl start ssh.service && ssh_started=yes
fi
SSHD=$(ss -ltnpH "sport = :22" | grep -o '"sshd",pid=[0-9]*' | head -n 1 | sed 's/.*pid=//')
echo "recorded: stand-ins gfoot1 TCP $P1 and $P2, UDP $PU; gfoot2 $PO; sshd $SSHD"
ss -ltnupH > "$OUT/ss.txt" 2>&1

# ---- guard exposure ----
echo "== guard exposure, as each account and as root"
as_user gfoot1 "$GUARD" exposure > "$OUT/exposure-gfoot1.txt" 2>&1
rc=$?
if [ "$rc" = 0 ]; then ok "guard exposure as gfoot1 exits 0"; else bad "guard exposure as gfoot1 exits $rc: $(head -n 3 "$OUT/exposure-gfoot1.txt")"; fi
x=$OUT/exposure-gfoot1.txt
expect "TCP on 0.0.0.0 is listed, Python's http.server" "$x" "python3.12 (pid $P1, gfoot1) on TCP 0.0.0.0:18501, every IPv4 address"
expect "TCP on :: is listed" "$x" "python3.12 (pid $P2, gfoot1) on TCP [::]:18502, every address"
expect "the stand-in's risk is said, with its own way to keep it local" "$x" "Python's http.server, which listens on every interface by default; --bind 127.0.0.1 keeps it local."
expect_not "TCP on 127.0.0.1 is not listed" "$x" ":18503"
expect_not "TCP on ::1 is not listed" "$x" ":18504"
expect "UDP on 0.0.0.0 is listed" "$x" "(pid $PU, gfoot1) on UDP 0.0.0.0:18511, every IPv4 address"
expect "UDP on :: is listed" "$x" "(pid $PU, gfoot1) on UDP [::]:18512, every address"
expect_not "UDP on 127.0.0.1 is not listed" "$x" ":18513"
expect_not "UDP on ::1 is not listed" "$x" ":18514"
expect "port 22 on 0.0.0.0 is systemd's, for ssh.socket" "$x" "systemd (pid 1, root) on TCP 0.0.0.0:22, every IPv4 address, for ssh.socket, which starts ssh.service. It is systemd, listening for OpenSSH's server."
expect "port 22 on :: is systemd's, for ssh.socket" "$x" "systemd (pid 1, root) on TCP [::]:22, every address, for ssh.socket, which starts ssh.service."
expect "port 22 on 0.0.0.0 is sshd's too, in ssh.service" "$x" "sshd (pid $SSHD, root) on TCP 0.0.0.0:22, every IPv4 address, in ssh.service, a system unit. It is a package's program, for OpenSSH's server."
expect "port 22 on :: is sshd's too" "$x" "sshd (pid $SSHD, root) on TCP [::]:22, every address, in ssh.service, a system unit."
expect "OpenSSH's server is on, by what listens" "$x" "OpenSSH's server: on (systemd listens on TCP 22 for ssh.socket; sshd holds it, in ssh.service)."
expect_not "gfoot1 is not shown gfoot2's listener" "$x" ":18521"
expect "gfoot1 is told others' listeners are hidden" "$x" "more belong to other accounts, which only root is shown."
case $(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf 2> /dev/null | tr -d '"') in
yes) expect "ufw's state is read: on" "$x" "ufw is on: /etc/ufw/ufw.conf says ENABLED=yes." ;;
no) expect "ufw's state is read: off, as its configuration says" "$x" "ufw is off: /etc/ufw/ufw.conf says ENABLED=no, so it refuses no connection another computer starts." ;;
*) expect "ufw's state is read: not known" "$x" "ufw is not" ;;
esac
# volume-check.sh leaves the kernel's own NFS server listening until the VM
# restarts, and no process holds that socket: the listing has to say so.
kernel_listens=no
grep -qs '2049$' /proc/fs/nfsd/portlist && kernel_listens=yes
case $kernel_listens in
yes) expect "the listing says the kernel's one socket is held by no process" "$x" "This list is not whole. 1 socket that waits is held by no process this listing read." ;;
*) expect_not "the listing is whole" "$x" "This list is not whole." ;;
esac
expect_not "no word names the Mac" "$x" "Mac"
expect "the intro says what is not built for Linux" "$x" "is not built for Linux yet"
t1=$(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$x")
if [ -n "$t1" ]; then ok "the listing's time is said"; else bad "no time said in $x"; fi
echo "recorded: as gfoot1, $t1"

as_user gfoot2 "$GUARD" exposure > "$OUT/exposure-gfoot2.txt" 2>&1
rc=$?
x=$OUT/exposure-gfoot2.txt
if [ "$rc" = 0 ]; then ok "guard exposure as gfoot2 exits 0"; else bad "guard exposure as gfoot2 exits $rc"; fi
expect "a second account sees its own listener" "$x" "python3.12 (pid $PO, gfoot2) on TCP 0.0.0.0:18521, every IPv4 address"
expect_not "a second account is not shown gfoot1's" "$x" ":18501"
expect "a second account sees the system's, systemd's port 22" "$x" "systemd (pid 1, root) on TCP 0.0.0.0:22"
t2=$(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$x")
echo "recorded: as gfoot2, within five seconds of gfoot1's, the listing given again: $t2"

# A fresh listing after the last is stale, as root, who sees every one.
sleep 6
"$GUARD" exposure > "$OUT/exposure-root.txt" 2>&1
rc=$?
x=$OUT/exposure-root.txt
if [ "$rc" = 0 ]; then ok "guard exposure as root exits 0"; else bad "guard exposure as root exits $rc"; fi
if has "$x" ":18501" && has "$x" ":18521"; then ok "root sees every account's listeners"; else bad "root's listing lacks one: $(grep -c 185 "$x")"; fi
expect_not "root is told of no hidden listener" "$x" "more belong to other accounts"
t3=$(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$x")
echo "recorded: as root, a new listing: $t3"

as_user gfoot1 "$GUARD" exposure --json > "$OUT/exposure-gfoot1.json" 2>&1
if python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); t=v["network"][0]["title"]; sys.exit(0 if t.startswith("Listening to the network beyond this machine (") and v["heading"] else 1)' "$OUT/exposure-gfoot1.json"; then
	ok "guard exposure --json gives the same sections as data"
else
	bad "guard exposure --json: $(head -c 300 "$OUT/exposure-gfoot1.json")"
fi
as_user gfoot1 "$GUARD" coverage > "$OUT/coverage-gfoot1.txt" 2>&1
expect "guard coverage says when the last listing ran and what it found" "$OUT/coverage-gfoot1.txt" "The last listing, "
if [ "$kernel_listens" = yes ]; then lists="guard exposure lists them and says why."; else lists="guard exposure lists them."; fi
expect "guard coverage points to guard exposure" "$OUT/coverage-gfoot1.txt" "$lists"

# ---- probe P11, recorded ----
echo "== probe P11: a listener in a network namespace of its own"
if ip netns add "$NETNS" 2> "$OUT/netns.err"; then
	ip netns exec "$NETNS" ip link set lo up
	ip netns exec "$NETNS" python3 -m http.server --bind 0.0.0.0 --directory /home/gfoot1/empty 18531 < /dev/null > /dev/null 2>&1 &
	np=$!
	i=0
	while [ $i -lt 50 ] && ! ip netns exec "$NETNS" ss -ltnH "sport = :18531" 2> /dev/null | grep -q .; do
		sleep 0.1
		i=$((i + 1))
	done
	# Past the five seconds in which the last listing is given again.
	sleep 6
	"$GUARD" exposure > "$OUT/exposure-netns.txt" 2>&1
	if has "$OUT/exposure-netns.txt" ":18531"; then
		echo "recorded: P11, the listing names the stand-in in another network namespace"
	else
		echo "recorded: P11, the listing does not name the stand-in in another network namespace: sock_diag answers for the daemon's own namespace"
	fi
	if grep -q ":$(printf '%04X' 18531) " "/proc/$np/net/tcp" 2> /dev/null; then
		echo "recorded: P11, /proc/$np/net/tcp, of a process in that namespace, lists its socket on port 18531"
	else
		echo "recorded: P11, /proc/$np/net/tcp does not list port 18531: $(head -c 200 "/proc/$np/net/tcp" 2>&1)"
	fi
	echo "recorded: P11, the stand-in's namespace $(readlink "/proc/$np/ns/net"), the daemon's $(readlink "/proc/$(systemctl show -p MainPID --value "$UNIT")/ns/net")"
	kill "$np" 2> /dev/null
	wait "$np" 2> /dev/null
	ip netns delete "$NETNS"
else
	echo "recorded: P11 not run, no network namespace could be made: $(cat "$OUT/netns.err")"
fi

# ---- the record of a login ----
echo "== a loopback login by gfoot1"
ssh-keygen -q -t ed25519 -N '' -C guard-footholds-check -f "$W/key" < /dev/null
install -d -m 0700 -o gfoot1 -g gfoot1 /home/gfoot1/.ssh
install -m 0600 -o gfoot1 -g gfoot1 "$W/key.pub" /home/gfoot1/.ssh/authorized_keys
SSH_O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -i $W/key"
before=$(wc -l < "$DLOG" 2> /dev/null || echo 0)
# shellcheck disable=SC2086
ssh $SSH_O gfoot1@127.0.0.1 'sleep 6' < /dev/null > "$OUT/login.out" 2>&1 &
sp=$!
sid=""
i=0
while [ $i -lt 50 ] && [ -z "$sid" ]; do
	sid=$(loginctl show-user gfoot1 -p Sessions --value 2> /dev/null | awk '{print $1}')
	[ -n "$sid" ] || sleep 0.1
	i=$((i + 1))
done
leader=""
if [ -n "$sid" ]; then
	loginctl show-session "$sid" > "$OUT/session.txt" 2>&1
	leader=$(sed -n 's/^Leader=//p' "$OUT/session.txt")
	echo "recorded: logind's session $sid, $(grep -E '^(Remote|RemoteHost|Service|Leader|Type|Class)=' "$OUT/session.txt" | tr '\n' ' ')"
	echo "recorded: the leader $leader runs $(tr '\0' ' ' < "/proc/$leader/cmdline" 2> /dev/null) as $(stat -c %U "/proc/$leader" 2> /dev/null); its children: $(ps -o pid=,user=,args= --ppid "$leader" 2> /dev/null | tr -s ' ' | tr '\n' ';')"
	ok "the login made a logind session"
else
	bad "no logind session of gfoot1's appeared: $(cat "$OUT/login.out")"
fi
wait "$sp"
src=$?
if [ "$src" = 0 ]; then ok "the login ran its command and ended"; else bad "the login ended $src: $(cat "$OUT/login.out")"; fi
# Its end: logind removes the session, and the daemon records it.
i=0
while [ $i -lt 200 ] && [ -n "$sid" ] && loginctl show-session "$sid" > /dev/null 2>&1; do
	sleep 0.1
	i=$((i + 1))
done
i=0
while [ $i -lt 100 ] && ! tail -n +"$((before + 1))" "$DLOG" 2> /dev/null | grep -q '"notify_openssh_logout"'; do
	sleep 0.1
	i=$((i + 1))
done
tail -n +"$((before + 1))" "$DLOG" 2> /dev/null | grep -F '"R-025"' > "$OUT/r025.jsonl"
cat > "$W/judge.py" << 'EOF'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
sid, leader = sys.argv[2], sys.argv[3]
mine = [r for r in recs if r.get("target", {}).get("user") == "gfoot1"]
def say(name, ok, what):
    print(("pass: " if ok else "FAIL: ") + name + ("" if ok else ": " + what))
logins = [r for r in mine if r["event"] == "notify_openssh_login"]
outs = [r for r in mine if r["event"] == "notify_openssh_logout"]
say("one login record for the login", len(logins) == 1, str(len(logins)))
if logins:
    r = logins[0]
    t = r["target"]
    say("its address, 127.0.0.1", t.get("source") == "127.0.0.1" and t.get("source_kind") == "ipv4", str(t))
    say("sshd as its service", t.get("service") == "sshd", str(t))
    say("logind's session", t.get("session") == sid, str(t))
    say("the monitor as its actor, logind's leader", str(r["actor"]["pid"]) == leader and r["actor"]["path"] == "/usr/sbin/sshd", str(r["actor"]))
    say("told under R-025 and let through", r.get("rule") == "R-025" and r.get("would") == "log" and r.get("sent") == "allow", str(r))
    say("its account and user ID", t.get("uid") is not None and t.get("success") is True and t.get("result") == "auth_success", str(t))
say("one record of its end on logout", len(outs) == 1, str(len(outs)))
if outs:
    t = outs[0]["target"]
    say("the end names the same session and address", t.get("session") == sid and t.get("result") == "logout" and t.get("source") == "127.0.0.1", str(t))
    say("the end's actor is the same leader", str(outs[0]["actor"]["pid"]) == leader, str(outs[0]["actor"]))
for r in mine:
    print("recorded: " + r["event"] + " at " + r["ts"] + ", seq " + str(r["seq"]))
EOF
python3 -I "$W/judge.py" "$OUT/r025.jsonl" "$sid" "$leader" > "$OUT/judge.txt" 2>&1
cat "$OUT/judge.txt"
pass=$((pass + $(grep -c '^pass:' "$OUT/judge.txt")))
fail=$((fail + $(grep -c '^FAIL' "$OUT/judge.txt")))
if [ "$(wc -l < "$OUT/r025.jsonl")" -ge 1 ] && ! grep -q '"agent":{' "$OUT/r025.jsonl"; then ok "no session starts at a login"; else bad "an R-025 record names a session, or there is none"; fi

# ---- what a session can make the inventory do ----
echo "== a holder of many sockets with a long argument list"
# A stand-in holding 2,000 sockets beyond loopback, started again with
# 20,000 arguments, as a session may: the daemon reads it once and keeps
# its arguments bounded, so its peak memory barely grows.
cat > /home/gfoot1/many.py << 'EOF'
import os, resource, socket, sys, time
if sys.argv[-1] != "--run":
    os.execv(sys.executable, [sys.executable, sys.argv[0]] + ["x"] * 20000 + ["--run"])
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
want = 2000
resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, want + 64), hard))
socks = []
for _ in range(want):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    s.listen(1)
    socks.append(s)
with open(sys.argv[0] + ".ready", "w") as f:
    f.write(str(len(socks)))
time.sleep(600)
EOF
chown gfoot1:gfoot1 /home/gfoot1/many.py
hwm() { sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB/\1/p' "/proc/$(systemctl show -p MainPID --value "$UNIT")/status"; }
# The peak reset to what the daemon holds now, so that growth below an
# earlier peak is seen too.
hwm_reset() { echo 5 > "/proc/$(systemctl show -p MainPID --value "$UNIT")/clear_refs"; }
as_user gfoot1 python3 /home/gfoot1/many.py < /dev/null > /dev/null 2>&1 &
i=0
while [ $i -lt 100 ] && [ ! -s /home/gfoot1/many.py.ready ]; do
	sleep 0.1
	i=$((i + 1))
done
echo "recorded: the stand-in holds $(cat /home/gfoot1/many.py.ready 2> /dev/null) sockets, its command line $(tr '\0' '\n' < "/proc/$(pgrep -u gfoot1 -f many.py | head -n 1)/cmdline" 2> /dev/null | wc -l) arguments"
# Past the five seconds in which the last listing is given again.
sleep 6
hwm_reset
hwm_before=$(hwm)
t0=$(date +%s%N)
as_user gfoot1 "$GUARD" exposure > "$OUT/exposure-many.txt" 2>&1
rc=$?
ms=$((($(date +%s%N) - t0) / 1000000))
# The daemon waits 2,500 ms for a listing and, under load, may not have it
# by then: the reply is the one before, saying so. Ask once more, after the
# listing it was making has finished and is given again.
retried=no
if grep -qF "This listing is from before" "$OUT/exposure-many.txt"; then
	retried=yes
	echo "recorded: the first reply, after $ms ms, was the listing from before; asked again after 3 s"
	sleep 3
	as_user gfoot1 "$GUARD" exposure > "$OUT/exposure-many.txt" 2>&1
	rc=$?
fi
# A retry is for a listing that overran the daemon's wait by a little: the
# reply asked for again must be a finished listing, and the listing must have
# been made within 500 ms of the wait. A listing that took 3 s or more is a
# slow one beside a holder a session can make, which a retry must not pass.
expect_not "the reply is a finished listing, not the one from before, asked again as well" "$OUT/exposure-many.txt" "This listing is from before"
listed=$(sed -n 's/.*What listens was listed in \([0-9]*\) ms.*/\1/p' "$OUT/exposure-many.txt" | head -n 1)
echo "recorded: retried: $retried; listed in ${listed:-none said} ms"
if [ -n "$listed" ] && [ "$listed" -lt 3000 ]; then ok "the listing was made in $listed ms, under 3,000 (the daemon's wait is 2,500), beside the holder of 2,000 sockets, retried: $retried"; else bad "the listing's time is not under 3,000 ms: ${listed:-none said}, retried: $retried"; fi
hwm_after=$(hwm)
grow=$(((${hwm_after:-0} - ${hwm_before:-0}) / 1024))
echo "recorded: guard exposure took $ms ms; guardd-linux's peak memory $hwm_before kB before, $hwm_after kB after; $(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$OUT/exposure-many.txt")"
if [ "$rc" = 0 ] && [ "$ms" -lt 6000 ]; then ok "guard exposure answers in time beside a holder of 2,000 sockets with 20,000 arguments"; else bad "guard exposure: exit $rc after $ms ms: $(head -n 3 "$OUT/exposure-many.txt")"; fi
expect "each account is shown at most 512 listeners, and is told how many more there were" "$OUT/exposure-many.txt" "more listeners are not shown: a reply shows at most 512"
if [ -n "$hwm_before" ] && [ -n "$hwm_after" ] && [ "$grow" -lt 64 ]; then ok "guardd-linux's peak memory grew less than 64 MB ($grow MB)"; else bad "guardd-linux's peak memory grew $grow MB ($hwm_before to $hwm_after kB)"; fi
pkill -u gfoot1 -f many.py 2> /dev/null

echo "== a server forked 600 times, its socket shared by every fork"
# Each fork holds the socket and has its parent's 64 arguments of 1,000
# bytes: the daemon reads at most 16 holders of one socket, and drops each
# one's arguments once its sockets are classified.
cat > /home/gfoot1/forks.py << 'EOF'
import os, signal, socket, sys, time
if sys.argv[-1] != "--run":
    os.execv(sys.executable, [sys.executable, sys.argv[0]] + ["y" * 1000] * 64 + ["--run"])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18551))
s.listen(1)
kids = 0
for _ in range(600):
    if os.fork() == 0:
        signal.pause()
        os._exit(0)
    kids += 1
with open(sys.argv[0] + ".ready", "w") as f:
    f.write(str(kids))
time.sleep(600)
EOF
chown gfoot1:gfoot1 /home/gfoot1/forks.py
as_user gfoot1 python3 /home/gfoot1/forks.py < /dev/null > /dev/null 2>&1 &
i=0
while [ $i -lt 300 ] && [ ! -s /home/gfoot1/forks.py.ready ]; do
	sleep 0.1
	i=$((i + 1))
done
echo "recorded: the forking server has $(cat /home/gfoot1/forks.py.ready 2> /dev/null) forks, $(pgrep -c -u gfoot1 -f forks.py) processes in all"
sleep 6
hwm_reset
hwm_before=$(hwm)
as_user gfoot1 "$GUARD" exposure > "$OUT/exposure-forks.txt" 2>&1
hwm_after=$(hwm)
grow=$(((${hwm_after:-0} - ${hwm_before:-0}) / 1024))
lines=$(grep -c ':18551' "$OUT/exposure-forks.txt")
echo "recorded: $lines lines for port 18551; guardd-linux's peak memory $hwm_before kB before, $hwm_after kB after; $(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$OUT/exposure-forks.txt")"
if [ "$lines" -ge 1 ] && [ "$lines" -le 16 ]; then ok "the shared socket is listed for at most 16 of its holders ($lines)"; else bad "the shared socket is listed $lines times"; fi
expect "and the rest are said" "$OUT/exposure-forks.txt" "more processes hold one socket than the 16 a listing reads of each"
if [ -n "$hwm_before" ] && [ -n "$hwm_after" ] && [ "$grow" -lt 24 ]; then ok "guardd-linux's peak memory grew less than 24 MB beside 600 holders' arguments ($grow MB)"; else bad "guardd-linux's peak memory grew $grow MB ($hwm_before to $hwm_after kB)"; fi
pkill -u gfoot1 -f forks.py 2> /dev/null

echo "== more sockets than the listing reads"
# 66,000 UDP sockets bound on loopback addresses, past the 65,536 the
# listing reads: what it read is kept, and it says so.
cat > /home/gfoot1/udpmany.py << 'EOF'
import resource, socket, sys, time
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
want = 66000
resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, want + 64), hard))
socks = []
for i in range(want):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.%d.1" % (1 + i // 25000), 0))
    socks.append(s)
with open(sys.argv[0] + ".ready", "w") as f:
    f.write(str(len(socks)))
time.sleep(600)
EOF
chown gfoot1:gfoot1 /home/gfoot1/udpmany.py
as_user gfoot1 python3 /home/gfoot1/udpmany.py < /dev/null > "$OUT/udpmany.out" 2>&1 &
i=0
while [ $i -lt 300 ] && [ ! -s /home/gfoot1/udpmany.py.ready ]; do
	sleep 0.1
	i=$((i + 1))
done
echo "recorded: the holder of UDP sockets holds $(cat /home/gfoot1/udpmany.py.ready 2> /dev/null) UDP sockets on loopback$(head -c 200 "$OUT/udpmany.out" | tr '\n' ' ')"
sleep 6
x=$OUT/exposure-full.txt
# On a busy machine the listing may not be made in time, and the one before is
# given and said to be: asked again, for the one made since.
i=0
while :; do
	as_user gfoot1 "$GUARD" exposure > "$x" 2>&1
	i=$((i + 1))
	[ "$i" -lt 6 ] && grep -q "This listing is from before" "$x" || break
	sleep 2
done
expect "past its room the listing says more sockets wait than it reads" "$x" "More sockets wait than the listing reads"
expect_not "and does not say OpenSSH's server is off" "$x" "OpenSSH's server: off"
if grep -q -E '^Listening to the network beyond this machine \([1-9]' "$x" || has "$x" "ran out of its time"; then
	ok "and keeps what it read, or says it ran out of its time"
else
	bad "the listing is empty and says nothing of its time: $(grep '^Listening' "$x")"
fi
echo "recorded: with more sockets than it reads, $(grep -o 'What listens was listed in [0-9]* ms, of [0-9]* processes\.' "$x")"
pkill -u gfoot1 -f udpmany.py 2> /dev/null

echo "== a listener at a path that is not valid UTF-8"
bad_path=$(printf '/home/gfoot1/py\377')
cp /usr/bin/python3.12 "$bad_path"
chown gfoot1:gfoot1 "$bad_path"
as_user gfoot1 "$bad_path" -m http.server --bind 0.0.0.0 --directory /home/gfoot1/empty 18541 < /dev/null > /dev/null 2>&1 &
wait_listening 18541 tcp || echo "recorded: the listener at that path did not listen in five seconds"
sleep 6
as_user gfoot1 "$GUARD" exposure > "$OUT/exposure-bytes.txt" 2>&1
expect "a listener whose program's path is not valid UTF-8 is listed" "$OUT/exposure-bytes.txt" ":18541"
echo "recorded: the listener at that path, $(grep ':18541' "$OUT/exposure-bytes.txt" | head -n 1 | cut -c1-200)"

echo "== an oversized message to the follower, then a login"
cat > "$W/big.py" << 'EOF'
import dbus, dbus.lowlevel, sys
bus = dbus.SystemBus()
m = dbus.lowlevel.SignalMessage("/org/example/Big", "org.example.Big", "Big")
m.set_destination(sys.argv[1])
m.append("x" * (5 * 1024 * 1024))
bus.send_message(m)
bus.flush()
print("sent")
EOF
chmod 0644 "$W/big.py"
cp "$W/big.py" /home/gfoot1/big.py
chown gfoot1:gfoot1 /home/gfoot1/big.py
main_pid=$(systemctl show -p MainPID --value "$UNIT")
follower=$(busctl --system --no-legend list 2> /dev/null | awk -v p="$main_pid" '$2 == p && $1 ~ /^:/ { print $1; exit }')
before=$(wc -l < "$DLOG" 2> /dev/null || echo 0)
as_user gfoot1 python3 /home/gfoot1/big.py "$follower" > "$OUT/big.out" 2>&1
# Its sending is recorded, not judged: what is judged is that the follower
# still follows after it, below.
if [ -n "$follower" ] && has "$OUT/big.out" "sent"; then echo "recorded: a message of 5 MiB was sent to the follower's connection, $follower"; else bad "the message was not sent to $follower, so the case cannot judge: $(head -c 300 "$OUT/big.out")"; fi
# shellcheck disable=SC2086
ssh $SSH_O gfoot1@127.0.0.1 'sleep 1' < /dev/null > "$OUT/login-gap.out" 2>&1
i=0
while [ $i -lt 100 ] && [ "$(tail -n +"$((before + 1))" "$DLOG" 2> /dev/null | grep -F '"R-025"' | grep -c -F '"user":"gfoot1"')" -lt 2 ]; do
	sleep 0.1
	i=$((i + 1))
done
tail -n +"$((before + 1))" "$DLOG" 2> /dev/null | grep -F '"R-025"' | grep -F '"user":"gfoot1"' > "$OUT/r025-gap.jsonl"
if [ "$(grep -c '"notify_openssh_login"' "$OUT/r025-gap.jsonl")" = 1 ] && [ "$(grep -c '"notify_openssh_logout"' "$OUT/r025-gap.jsonl")" = 1 ]; then
	ok "a login just after it is recorded, with its end, the follower still following"
else
	bad "after the long message: $(wc -l < "$OUT/r025-gap.jsonl") records of gfoot1's: $(cut -c1-200 "$OUT/r025-gap.jsonl" | tr '\n' ' ')"
fi
inv=$(systemctl show -p InvocationID --value "$UNIT")
# The daemon's line, kept, and waited for.
big_said() {
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/daemon-big.log" 2>&1
	has "$OUT/daemon-big.log" "was too long to read, and was passed over"
}
journal_wait big_said
expect "guardd-linux says the long message was passed over" "$OUT/daemon-big.log" "was too long to read, and was passed over"

echo "== a login made while guardd-linux is stopped"
# sessions_of: gfoot1's sessions now, by logind's ids, space-separated.
sessions_of() { loginctl show-user gfoot1 -p Sessions --value 2> /dev/null; }
# new_sid KNOWN: a session of gfoot1's not among KNOWN, within five seconds.
new_sid() {
	ns_i=0
	while [ $ns_i -lt 50 ]; do
		for ns_s in $(sessions_of); do
			case " $1 " in
			*" $ns_s "*) ;;
			*)
				echo "$ns_s"
				return 0
				;;
			esac
		done
		sleep 0.1
		ns_i=$((ns_i + 1))
	done
}
# r025_of RESULT_OR_EVENT SESSION: how many of the new records are so.
r025_of() { tail -n +"$((before + 1))" "$DLOG" 2> /dev/null | grep -F '"R-025"' | grep -F "\"$1\"" | grep -c -F "\"session\":\"$2\""; }
# wait_r025 RESULT_OR_EVENT SESSION: up to twenty seconds for one.
wait_r025() {
	wr_i=0
	while [ $wr_i -lt 200 ] && [ "$(r025_of "$1" "$2")" -lt 1 ]; do
		sleep 0.1
		wr_i=$((wr_i + 1))
	done
}
before=$(wc -l < "$DLOG" 2> /dev/null || echo 0)
systemctl stop "$UNIT"
known=$(sessions_of)
# shellcheck disable=SC2086
ssh $SSH_O gfoot1@127.0.0.1 'sleep 10' < /dev/null > "$OUT/login-held.out" 2>&1 &
held=$!
sid2=$(new_sid "$known")
systemctl start "$UNIT"
wait_serving || echo "recorded: guardd-linux did not say it serves after its start"
wait_r025 found_open "$sid2"
if [ -n "$sid2" ] && [ "$(r025_of found_open "$sid2")" = 1 ]; then
	ok "a login made while guardd-linux was stopped is recorded once as found open"
else
	bad "session $sid2: $(r025_of found_open "$sid2") found_open records"
fi
wait "$held"
wait_r025 notify_openssh_logout "$sid2"
if [ -n "$sid2" ] && [ "$(r025_of notify_openssh_logout "$sid2")" = 1 ]; then
	ok "and its end is recorded when logind removes it"
else
	bad "no end recorded for session $sid2"
fi

echo "== a login recorded before guardd-linux starts again"
before=$(wc -l < "$DLOG" 2> /dev/null || echo 0)
known=$(sessions_of)
# shellcheck disable=SC2086
ssh $SSH_O gfoot1@127.0.0.1 'sleep 12' < /dev/null > "$OUT/login-kept.out" 2>&1 &
held=$!
sid3=$(new_sid "$known")
wait_r025 notify_openssh_login "$sid3"
systemctl restart "$UNIT"
wait_serving || echo "recorded: guardd-linux did not say it serves after its restart"
# Time for the follower to sign in and read logind's sessions again.
sleep 3
if [ -n "$sid3" ] && [ "$(r025_of notify_openssh_login "$sid3")" = 1 ] && [ "$(r025_of found_open "$sid3")" = 0 ]; then
	ok "a login recorded before guardd-linux started again is not recorded again"
else
	bad "session $sid3: $(r025_of notify_openssh_login "$sid3") login records, $(r025_of found_open "$sid3") of them found open"
fi
wait "$held"
wait_r025 notify_openssh_logout "$sid3"
if [ -n "$sid3" ] && [ "$(r025_of notify_openssh_logout "$sid3")" = 1 ]; then
	ok "and its end is recorded after the restart"
else
	bad "no end recorded for session $sid3"
fi
pkill -u gfoot1 2> /dev/null

# ---- uninstall ----
echo "== uninstall"
pkill -u gfoot1 2> /dev/null
pkill -u gfoot2 2> /dev/null
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
rc=$?
installed=no
if [ "$rc" = 0 ] && has "$OUT/uninstall.log" "left: none"; then ok "uninstall leaves nothing"; else bad "uninstall: exit $rc: $(tail -n 2 "$OUT/uninstall.log")"; fi
if [ ! -e "$GUARD" ] && [ ! -e /opt/guard ] && [ ! -e /run/guard ] && [ ! -e "$DLOG" ] && [ ! -e /sys/fs/bpf/guard-linux ]; then
	ok "no guard command, no /opt/guard, no /run/guard, no decision log and no pin are left"
else
	bad "left: $(ls -ld "$GUARD" /opt/guard /run/guard "$DLOG" /sys/fs/bpf/guard-linux 2>&1 | tr '\n' ' ')"
fi
clean
echo "== footholds-check: $pass pass, $fail FAIL"
[ "$fail" = 0 ]
