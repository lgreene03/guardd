#!/bin/sh
# The network layer on Linux (with the probes that need no
# download), behind guardd-linux's
# --network, off by default, turned on here for this check alone. Runs as
# root inside the Ubuntu VM linux-spike, never on a physical machine, with
# guardd-linux and guard-dns built at $SRC/target/release; guardd-linux runs
# from this check's own folder, never installed, as outside-check.sh runs
# it. Every server is inside the VM: a network namespace, guardnet, joined
# to the VM's by a veth pair, holds stand-in TCP and UDP servers and an
# authoritative DNS server for guard.test, each this check's Python
# (network-check.py), on documentation addresses, 203.0.113.0/24 and
# 2001:db8::/64, with routes to those alone; systemd-resolved sends the test
# domain alone to that DNS server. Nothing is downloaded and no public host
# is reached. Its stand-in agent is a copy of dash at an agent's root; its
# stand-in install script is npm's marker; its account, gnet1, disposable.
# It records:
#   - the probes P1 to P8 where they need no download (P7's relay needs
#     one; P8 is answered by the redirection cases);
# and checks:
#   - the judges: a stand-in agent's TCP and UDP to an unlisted
#     stand-in address told once, to a listed one untold; a stand-in
#     script's to the unlisted refused and the listed let through; the same
#     by io_uring, by sendmmsg, by a UDP send with AF_UNSPEC, by an IPv4
#     address mapped in IPv6 on an IPv6 socket, by IPv6 and by TCP fast
#     open; the developer's own untouched and unrecorded; R-028's SSH port
#     still R-028's; each program in its form, LSM on 7.0 and tracing on
#     6.8; a packet and a raw socket made and closed told in one line for
#     an agent's session and for a script's, a ping's not, nor the
#     developer's own; and a stand-in Codex, Gemini CLI and OpenCode each given its own
#     provider's list: an address admitted for it alone untold to that
#     agent's session, told to Claude Code's and to the next agent's, and
#     refused to a script's; and a stand-in Copilot CLI given none, an
#     address admitted for GitHub's list told to it as to Claude Code's,
#     refused to a script's, and a registry's untold to it;
#   - how much is sent: a stand-in script that sends 3 MiB to a listed
#     address told once with the amount, by a connection closed and by one
#     reset, 10 KiB not told; an agent told of two connections' 12 MB and
#     not of 3 MiB; the developer's own 3 MiB neither told nor recorded;
#   - this machine's listeners: a stand-in agent reaching a server
#     its own session started untold; a stand-in listener of the
#     developer's, on loopback and on the VM's own address, told to the
#     agent and refused to a script, its UDP twin too; a listener held
#     outside every session in guardnet refused to a script there on
#     guardnet's own loopback; a
#     port with no listener left to the kernel's refusal; the table seeded
#     again at a restart;
#   - kinds of service: an agent's connection to a port that makes a service
#     plain told as that, to each session; to a name of a well-known service
#     its lookup gave, told as that, but not to an ordinary name looked up
#     after it at the same address; an address of neither kind told as it
#     was, and this machine's own ports untold;
#   - names: a script resolving registry.guard.test and reaching it,
#     by getaddrinfo and by dig, over UDP and TCP; exfil.guard.test refused,
#     nothing of it reaching the stand-in DNS server by its own log; a
#     script's query sent straight to a server's address redirected, UDP and
#     TCP (P8); 1,000 lookups each followed at once by a connection, none
#     refused; an agent's told line naming the name; the developer's
#     lookups never at the forwarder; the forwarder stopped, a script's
#     lookups failing and an agent's told by address alone, and started
#     again; an admitted address ending after its time to live and grace
#     with the daemon stopped;
#   - failure and cost: --network told under --enforce lets a
#     script's connection through, recorded as one that would have been
#     made, not a plain refusal, and answers and tells its lookup of
#     exfil.guard.test, admitting nothing, the forwarder up or stopped;
#     observe mode answers and tells it too; the
#     admitted map filled to its room
#     leaves a script's next lookup refused, closed, said loudly; 1,000
#     connections to a listed stand-in well under a generous bound, a
#     sanity check alone, no substitute for a real measurement.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded: or probe:; a case that cannot run here, note:; the last
# line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
# The programs run, this tree's unless given: a run on the build before
# names that build's guardd-linux here.
GUARDD=${GUARDD:-$SRC/target/release/guardd-linux}
GUARD_DNS=${GUARD_DNS:-$SRC/target/release/guard-dns}
GUARD_SESSION=${GUARD_SESSION:-$SRC/target/release/guard-session}
OUT=${OUT:-/tmp/guard-network-check}
D=/opt/guard-network-check
W=/tmp/guard-network-check-work
U=gnet1
NS=guardnet
VETH=gnetv0
PEER=gnetv1
DNS_ACCOUNT=guard-dns
DNS_PORT=890
# The forwarder's socket in a folder of this check's own, none of Guard's
# places, which the release check holds each check to leaving as it found
# them.
DNS_DIR=/run/guard-network-check
DNS_SOCKET=$DNS_DIR/dns.sock
# guardd-linux's own report socket, the same way: every start below names
# this check's own folder, never /run/guard, the real one, which stop_guardd
# never unlinked, leaving it for the release check's own left: to find.
REPORT_SOCKET=$DNS_DIR/guardd.sock
PINS=/sys/fs/bpf/guard-linux
# GitHub's hosted runner is not joined to the stand-in
# DNS server the way linux-spike is, and this machine's listeners and names
# are not its concern, so NETWORK_CHECK_GROUP_ONLY=1 runs the group's
# attachment and the judges' own cases alone, with the DNS stand-in, the
# forwarder, the listeners and names left out.
GROUP_ONLY=${NETWORK_CHECK_GROUP_ONLY:-0}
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
note() { echo "note: $*"; }
probe() { echo "probe: $*"; }
recorded() { echo "recorded: $*"; }

[ "$(id -u)" = 0 ] || {
	echo "network-check: run as root"
	exit 2
}
if pgrep -x guardd-linux > /dev/null; then
	echo "network-check: a guardd-linux runs already; stop it first"
	exit 2
fi
if [ -e "$PINS" ]; then
	echo "network-check: $PINS is here already, another's; this check removes only what it makes"
	exit 2
fi
for t in useradd userdel runuser python3 ip resolvectl setpriv; do
	command -v "$t" > /dev/null || {
		echo "network-check: $t is not here"
		exit 2
	}
done

gpid=""
dpid=""
servers=""
listeners=""
made_dns_account=no
# Whether the daemons' default folder for the record of held files was
# there before this check, whose daemon makes it; only one it made is
# removed, as outside-check.sh does.
if [ -e /var/lib/guard-linux ] || [ -L /var/lib/guard-linux ]; then held_before=yes; else held_before=no; fi

# The daemon's log, and how many of its lines hold every TEXT.
lines_with() {
	lw_f=$1
	shift
	lw_out=$(cat "$lw_f" 2> /dev/null)
	for lw_t in "$@"; do
		lw_out=$(printf '%s\n' "$lw_out" | grep -F -- "$lw_t")
	done
	if [ -z "$lw_out" ]; then echo 0; else printf '%s\n' "$lw_out" | wc -l | tr -d ' '; fi
}
# wait_logged TEXT...: whether a line of the daemon's log holds every TEXT
# within 5 s, the records being told after their verdicts.
wait_logged() {
	wl_i=0
	while [ "$(lines_with "$W/guardd.log" "$@")" = 0 ]; do
		[ $wl_i -lt 50 ] || return 1
		sleep 0.1
		wl_i=$((wl_i + 1))
	done
	return 0
}
# wait_more COUNT TEXT...: whether guardd.log comes to have more than COUNT
# lines holding every TEXT within 5 s.
wait_more() {
	wm_had=$1
	shift
	wm_i=0
	while [ "$(lines_with "$W/guardd.log" "$@")" -le "$wm_had" ]; do
		[ $wm_i -lt 50 ] || return 1
		sleep 0.1
		wm_i=$((wm_i + 1))
	done
	return 0
}
# settled: the records the daemon has to tell, told, before a look for a
# line that should NOT be there.
settled() { sleep 1.5; }

# wait_recvfd_sock: whether $W/recvfd.sock, a hand-in server's own, appears
# within 10 s.
wait_recvfd_sock() {
	wrs_i=0
	while [ ! -S "$W/recvfd.sock" ] && [ $wrs_i -lt 100 ]; do
		sleep 0.1
		wrs_i=$((wrs_i + 1))
	done
	[ -S "$W/recvfd.sock" ]
}

setup_remove_pins() {
	(
		BPF_PINS=$PINS
		say() { printf 'guard-setup: %s\n' "$*"; }
		eval "$(sed -n '/^remove_pins() {$/,/^}$/p' "$SRC/packaging/linux/guard-setup.sh")"
		remove_pins
	)
}

stop_guardd() {
	[ -n "$gpid" ] || return 0
	kill -TERM "$gpid" 2> /dev/null
	sg_i=0
	while kill -0 "$gpid" 2> /dev/null && [ $sg_i -lt 100 ]; do
		sleep 0.1
		sg_i=$((sg_i + 1))
	done
	kill -KILL "$gpid" 2> /dev/null
	wait "$gpid" 2> /dev/null
	gpid=""
}

stop_dns() {
	[ -n "$dpid" ] || return 0
	kill -TERM "$dpid" 2> /dev/null
	wait "$dpid" 2> /dev/null
	dpid=""
}

cleanup() {
	stop_dns
	stop_guardd
	for c_p in $servers $listeners; do
		kill -KILL "$c_p" 2> /dev/null
	done
	pkill -f "$D/net.py" 2> /dev/null
	if [ -d "$PINS" ]; then
		setup_remove_pins > /dev/null 2>&1 || echo "network-check: $PINS could not be removed"
	fi
	if id "$U" > /dev/null 2>&1; then
		loginctl terminate-user "$U" 2> /dev/null
		pkill -KILL -u "$U" 2> /dev/null
		sleep 0.2
		userdel -r "$U" > /dev/null 2>&1 || echo "network-check: $U could not be removed"
	fi
	if [ "$made_dns_account" = yes ] && id "$DNS_ACCOUNT" > /dev/null 2>&1; then
		pkill -KILL -u "$DNS_ACCOUNT" 2> /dev/null
		userdel "$DNS_ACCOUNT" > /dev/null 2>&1 || echo "network-check: $DNS_ACCOUNT could not be removed"
	fi
	resolvectl revert "$VETH" 2> /dev/null
	ip link del "$VETH" 2> /dev/null
	ip netns del "$NS" 2> /dev/null
	rm -f "$DNS_SOCKET" "$REPORT_SOCKET" "$DNS_DIR/blocks.jsonl" "$DNS_DIR/blocks.jsonl.1" "$DNS_DIR/logins-told" "$DNS_DIR/logins-told.new"
	rmdir "$DNS_DIR" 2> /dev/null
	if [ "$held_before" = no ] && ! pgrep -x guardd-linux > /dev/null; then
		rm -f /var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed
		rmdir /var/lib/guard-linux 2> /dev/null
	fi
	mkdir -p "$OUT"
	cp "$W/guardd.log" "$OUT/guardd.log" 2> /dev/null
	cp "$W/dns.log" "$OUT/guard-dns.log" 2> /dev/null
	cp "$W/standin-dns.log" "$OUT/standin-dns.log" 2> /dev/null
	rm -rf "${W:?}" "${D:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# ---- setup ----
mkdir -p "$OUT"
rm -rf "$W" "$D"
install -d -m 0755 -o root -g root "$D" "$W" "$DNS_DIR"
install -m 0644 "$SRC/scripts/linux/network-check.py" "$D/net.py"
cp /bin/dash "$D/agent"
chmod 0755 "$D/agent"
# One more stand-in agent for each of the four whose own provider has a list
# of its own: Codex, Gemini CLI, Copilot CLI and OpenCode.
for a in codex gemini copilot opencode; do
	cp /bin/dash "$D/$a"
	chmod 0755 "$D/$a"
done
# S CMD: CMD in the stand-in agent's session; R CMD: in a stand-in install
# script's, by npm's marker; O CMD: as the account, outside every session;
# A NAME CMD: in the session of the stand-in agent NAME (codex, gemini,
# copilot or opencode).
NET="python3 -I $D/net.py"
S() { runuser -u "$U" -- env HOME="/home/$U" USER="$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$D/agent" -c "$1" < /dev/null 2>&1; }
A() { runuser -u "$U" -- env HOME="/home/$U" USER="$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$D/$1" -c "$2" < /dev/null 2>&1; }
R() { runuser -u "$U" -- env HOME="/home/$U" USER="$U" PATH=/usr/bin:/bin LANG=C.UTF-8 npm_lifecycle_event=postinstall /bin/sh -c "$1" < /dev/null 2>&1; }
O() { runuser -u "$U" -- env HOME="/home/$U" USER="$U" PATH=/usr/bin:/bin LANG=C.UTF-8 /bin/sh -c "$1" < /dev/null 2>&1; }

useradd -m -s /bin/sh "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
if ! id "$DNS_ACCOUNT" > /dev/null 2>&1; then
	useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$DNS_ACCOUNT" || {
		echo "FAIL: cannot make $DNS_ACCOUNT"
		exit 1
	}
	made_dns_account=yes
fi
ADDR=$(ip -4 -o addr show scope global | awk '$2 != "'"$VETH"'" { sub(/\/.*/, "", $4); print $4; exit }')
recorded "the VM's own address beyond loopback: ${ADDR:-none}"

# The stand-in network: guardnet, its end of the veth pair holding the
# stand-ins' addresses, this side 203.0.113.1 and 2001:db8::1.
ip netns add "$NS"
ip link add "$VETH" type veth peer name "$PEER"
ip link set "$PEER" netns "$NS"
ip addr add 203.0.113.1/24 dev "$VETH"
ip -6 addr add 2001:db8::1/64 dev "$VETH" nodad
ip link set "$VETH" up
ip netns exec "$NS" ip link set lo up
for a in 203.0.113.10 203.0.113.11 203.0.113.21 203.0.113.22 203.0.113.23 203.0.113.24 203.0.113.53 203.0.113.66 203.0.113.67 203.0.113.68 203.0.113.69 203.0.113.70; do
	ip netns exec "$NS" ip addr add "$a/24" dev "$PEER"
done
for a in 2001:db8::10 2001:db8::53 2001:db8::66 2001:db8::67; do
	ip netns exec "$NS" ip -6 addr add "$a/64" dev "$PEER" nodad
done
ip netns exec "$NS" ip link set "$PEER" up
ip netns exec "$NS" $NET serve 203.0.113.10 443 203.0.113.11 203.0.113.21 203.0.113.22 203.0.113.23 203.0.113.24 203.0.113.66 203.0.113.67 203.0.113.68 203.0.113.69 203.0.113.70 2001:db8::10 2001:db8::66 > "$W/serve.log" 2>&1 &
servers="$servers $!"
ip netns exec "$NS" $NET serve 203.0.113.66 8443 > "$W/serve-8443.log" 2>&1 &
servers="$servers $!"
# Each its own port, for the cases of a socket handed in unconnected,
# MPTCP's and pidfd_getfd's, never sharing one a told or refused line
# already stands for.
for p in 8444 8445 8446; do
	ip netns exec "$NS" $NET serve 203.0.113.66 "$p" > "$W/serve-$p.log" 2>&1 &
	servers="$servers $!"
done
for a in 203.0.113.11 203.0.113.66; do
	ip netns exec "$NS" $NET sink "$a" 8451 8452 8453 8454 8455 > "$W/sink-$a.log" 2>&1 &
	servers="$servers $!"
done
if [ "$GROUP_ONLY" != 1 ]; then
	ip netns exec "$NS" $NET dns "$W/standin-dns.log" 2 203.0.113.53 2001:db8::53 > "$W/dns-server.log" 2>&1 &
	servers="$servers $!"
	resolvectl dns "$VETH" 203.0.113.53
	resolvectl domain "$VETH" '~test' '~pastebin.com' '~hooks.slack.com' '~guard-check.s3.eu-west-1.amazonaws.com'
fi
sleep 1
if timeout 10 python3 -I "$D/net.py" tcp 203.0.113.66 443 | grep -q '^done'; then ok "the stand-in servers answer inside the VM"; else bad "the stand-in servers do not answer"; fi
if [ "$GROUP_ONLY" != 1 ]; then
	if getent ahostsv4 registry.guard.test | grep -q '203.0.113.10'; then ok "systemd-resolved sends the test domain to the stand-in DNS server"; else bad "registry.guard.test does not resolve through resolved: $(getent hosts registry.guard.test)"; fi
else
	note "the DNS stand-in and systemd-resolved's routing left out: GROUP_ONLY, the names' cases alone need them"
fi

# ---- the probes, as the VM is ----
probe "P1 /etc/nsswitch.conf hosts: $(grep '^hosts:' /etc/nsswitch.conf)"
probe "P1 /etc/resolv.conf is $(readlink /etc/resolv.conf 2> /dev/null || echo 'no link'), naming $(grep '^nameserver' /etc/resolv.conf | tr '\n' ' ')"
if command -v strace > /dev/null; then
	strace -f -e trace=network -o "$W/p1.trace" getent hosts other.guard.test > /dev/null 2>&1
	probe "P1 getent's lookup, by its network calls: $(grep -o -e 'sin_port=htons([0-9]*)' -e 'sun_path="[^"]*"' "$W/p1.trace" | sort -u | tr '\n' ' ')"
else
	probe "P1 strace is not installed, so no lookup is traced; libnss_resolve is $(ls /usr/lib/*/libnss_resolve.so.2 2> /dev/null || echo 'not installed')"
fi
# The kernel's DNS resolver upcall, which an
# ordinary account's request for a dns_resolver key starts, as root, where
# the helpers are here; read, never started, since it would ask the
# machine's resolver.
upcall_rule=$(grep -h -s 'dns_resolver' /etc/request-key.conf /etc/request-key.d/* | head -n 1)
probe "P1 the kernel's DNS resolver upcall: $(grep -h '^CONFIG_DNS_RESOLVER=' "/boot/config-$(uname -r)" 2> /dev/null || echo 'its configuration unread'); /sbin/request-key $( [ -x /sbin/request-key ] && echo present || echo absent); /sbin/key.dns_resolver $( [ -x /sbin/key.dns_resolver ] && echo present || echo absent); its rule: ${upcall_rule:-none}"
probe "P2 net.ipv4.ping_group_range = $(sysctl -n net.ipv4.ping_group_range 2> /dev/null | tr '\t' ' '); ping's file capabilities: $(getcap "$(command -v ping 2> /dev/null || echo /usr/bin/ping)" 2> /dev/null || echo 'getcap not here')"
probe "P3 an ordinary account's SCTP socket: $(runuser -u "$U" -- python3 -I -c 'import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132); print("made")
except OSError as e: print("refused:", e)' 2>&1)"
probe "P4 /dev/vsock: $([ -e /dev/vsock ] && echo present || echo absent); an AF_VSOCK socket: $(python3 -I -c 'import socket
try:
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); print("made, local CID", socket.VMADDR_CID_LOCAL if hasattr(socket, "VMADDR_CID_LOCAL") else "?")
except Exception as e: print("refused:", e)' 2>&1)"
probe "P5 the unified hierarchy: $(grep ' /sys/fs/cgroup ' /proc/self/mounts | cut -d' ' -f1-3)"
probe "P6 IPv6 on loopback: $(ip -6 -o addr show dev lo | awk '{print $4}' | tr '\n' ' '); on the veth: $(ip -6 -o addr show dev "$VETH" | awk '{print $4}' | tr '\n' ' ')"
probe "P7 kernel.apparmor_restrict_unprivileged_userns = $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2> /dev/null); profiles that allow userns: $(grep -l 'userns' /etc/apparmor.d/* 2> /dev/null | wc -l) of $(ls /etc/apparmor.d/ 2> /dev/null | wc -l); the rootless relay needs a download, not made"

# ---- the build ----
for f in "$GUARDD:guardd-linux" "$GUARD_DNS:guard-dns"; do
	[ -x "${f%%:*}" ] || {
		bad "no ${f%%:*}; build with cargo build --release -p linux-client"
		echo "network-check: $pass passed, $fail failed"
		exit 1
	}
	install -m 0755 "${f%%:*}" "$D/${f##*:}"
done
# guard-session, for the one case that needs guard-session's own exit
# code and control socket, not just a connection's; optional, so an
# older tree missing it only loses that one case, named as it is found.
if [ -x "$GUARD_SESSION" ]; then
	install -m 0755 "$GUARD_SESSION" "$D/guard-session"
fi
if ! "$D/guardd-linux" --help 2>&1 | grep -q -- '--network off|told|on'; then
	bad "this guardd-linux knows no --network: the network layer is not in this build"
	echo "network-check: $pass passed, $fail failed"
	exit 1
fi
ok "guardd-linux knows --network"

# start_guardd [OPTION...]: guardd-linux with the stand-in agent's root, the
# network layer on, registry.guard.test npm's registry and the stand-in
# agent's provider, two stand-in addresses admitted by the check itself,
# each admission's grace 3 s, and OPTION.
start_guardd() {
	sg_before=$(lines_with "$W/guardd.log" 'started in')
	nohup "$D/guardd-linux" --enforce --marks filesystem --default-roots --root "claude_code:path:$D/agent" \
		--root "codex:path:$D/codex" --root "gemini_cli:path:$D/gemini" --root "copilot_cli:path:$D/copilot" --root "opencode:path:$D/opencode" --no-control --run network-check \
		--report-socket "$REPORT_SOCKET" --stats-every 5 --network on --network-host npm=registry.guard.test --network-host anthropic=registry.guard.test \
		--network-dns-port "$DNS_PORT" --network-dns-socket "$DNS_SOCKET" --network-dns-account "$DNS_ACCOUNT" \
		--test-admit npm=203.0.113.11 --test-admit anthropic=203.0.113.11 \
		--test-admit openai=203.0.113.21 --test-admit google=203.0.113.22 --test-admit github=203.0.113.23 --test-admit opencode=203.0.113.24 \
		--test-admit-grace-s 3 "$@" < /dev/null >> "$W/guardd.log" 2>&1 &
	gpid=$!
	sg_i=0
	while [ "$(lines_with "$W/guardd.log" 'started in')" = "$sg_before" ] && [ $sg_i -lt 300 ]; do
		sleep 0.1
		sg_i=$((sg_i + 1))
	done
}

# start_dns: Guard's forwarder as its account, given the right to bind its
# ports below 1024 alone, as its unit would.
start_dns() {
	setpriv --reuid="$DNS_ACCOUNT" --regid="$DNS_ACCOUNT" --init-groups --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
		"$D/guard-dns" --daemon-socket "$DNS_SOCKET" < /dev/null >> "$W/dns.log" 2>&1 &
	dpid=$!
}

start_guardd
if [ -n "$gpid" ] && kill -0 "$gpid" 2> /dev/null; then ok "guardd-linux runs with --network on"; else bad "guardd-linux did not start: $(tail -n 5 "$W/guardd.log" | tr '\n' ' ')"; fi
start_line=$(grep -F 'starts outside the session refused by' "$W/guardd.log" | tail -n 1)
missing=""
for p in netconn netsend netbind4 netbind6 netlistn netownlsn netbus netrecv netubus netbsend netrsctp netstop netfree netopt netsock netassoc dnsconn4 dnsconn6 dnssend4 dnssend6 dnsrecv4 dnsrecv6 dnspeer4 dnspeer6 netclose netcut; do
	printf '%s' "$start_line" | grep -q -w -- "$p" || missing="$missing $p"
done
if [ -z "$missing" ]; then ok "every program of the layer's attached"; else bad "not attached:$missing; $(grep -e 'NOT JUDGED' -e 'NOT IN PLACE' "$W/guardd.log" | head -n 2 | cut -c1-400)"; fi
forms=$(grep -F "Guard's BPF programs run" "$W/guardd.log" | tail -n 1)
recorded "$(printf '%s' "$forms" | cut -c1-700)"
as_lsm=$(printf '%s' "$forms" | sed 's/ as BPF LSM programs.*//')
as_tracing=$(printf '%s' "$forms" | sed -n 's/.*; \(.*\) as tracing programs.*/\1/p')
recorded "the kernel: $(uname -r); its LSMs: $(cat /sys/kernel/security/lsm 2> /dev/null)"
if grep -q -w bpf /sys/kernel/security/lsm 2> /dev/null; then
	if printf '%s' "$as_lsm" | grep -q -w netconn && printf '%s' "$as_lsm" | grep -q -w netsend && printf '%s' "$as_lsm" | grep -q -w netfree; then ok "the judges and netfree run as BPF LSM programs where the kernel runs the bpf LSM"; else bad "the judges' form: $forms"; fi
else
	if printf '%s' "$as_tracing" | grep -q -w netconn && printf '%s' "$as_tracing" | grep -q -w netsend; then ok "the judges run as tracing programs where the kernel does not run the bpf LSM"; else bad "the judges' form: $forms"; fi
fi
if wait_logged 'R-023: the listeners table seeded'; then ok "the listeners table seeded at the start"; else bad "no seed of the listeners table said"; fi
if [ "$GROUP_ONLY" != 1 ]; then
	start_dns
	if wait_logged "Guard's forwarder of names answers"; then ok "guard-dns, as its own account, answers and guardd-linux says so"; else bad "the forwarder does not answer: $(tail -n 3 "$W/dns.log" | tr '\n' ' ')"; fi
else
	note "guard-dns, the forwarder, left out: GROUP_ONLY, the names' cases alone need it"
fi

# ---- the judges ----
# expect_out CODE TEXT DESCRIPTION: the last output's exit was CODE.
judge_rc() {
	if [ "$1" = "$2" ]; then ok "$3"; else bad "$3: exit $1, $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"; fi
}

out=$(S "$NET tcp 203.0.113.66 443")
judge_rc $? 0 "an agent's TCP connection to an unlisted address goes through"
if wait_logged 'told of the connection' 'tcp:203.0.113.66:443' 'R-023'; then ok "and is told under R-023"; else bad "no told line for the agent's connection"; fi
n0=$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.66:443')
out=$(S "$NET tcp 203.0.113.66 443; $NET tcp 203.0.113.66 443")
judge_rc $? 0 "another agent session's two connections there go through"
settled
n=$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.66:443')
if [ "$n" = $((n0 + 1)) ]; then ok "told once for the session and destination"; else bad "told $((n - n0)) times for one session"; fi
out=$(S "$NET tcp 203.0.113.11 443")
judge_rc $? 0 "an agent's connection to a listed address goes through"
settled
if [ "$(lines_with "$W/guardd.log" 'tcp:203.0.113.11:443')" = 0 ]; then ok "untold"; else bad "a listed address told: $(grep -F 'tcp:203.0.113.11:443' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
out=$(S "$NET udp 203.0.113.66 443")
judge_rc $? 0 "an agent's UDP send to an unlisted address goes through"
if wait_logged 'told of the send' 'udp:203.0.113.66:443'; then ok "and is told"; else bad "no told line for the agent's send"; fi
out=$(S "$NET tcp 2001:db8::66 443")
judge_rc $? 0 "an agent's IPv6 connection to an unlisted address goes through"
if wait_logged 'told of the connection' 'tcp:[2001:db8::66]:443'; then ok "and is told"; else bad "no told line for the IPv6 connection"; fi
out=$(S "$NET uring 203.0.113.67 443")
rc=$?
if [ "$rc" = 3 ]; then note "io_uring cannot be set up here"; else judge_rc "$rc" 0 "an agent's io_uring connection goes through"; fi

# Each of three agents has its own provider's list beside the registries: an
# address admitted for that list alone is untold to a session of that agent,
# told to Claude Code's and to the next agent's, and refused to a script's.
# provider_case AGENT DESCRIBED ADDRESS NEXT NEXT-DESCRIBED
provider_case() {
	out=$(A "$1" "$NET tcp $3 443")
	judge_rc $? 0 "$2's connection to its own provider's address goes through"
	settled
	if [ "$(lines_with "$W/guardd.log" "tcp:$3:443")" = 0 ]; then ok "and is untold"; else bad "$2's own provider told: $(grep -F "tcp:$3:443" "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
	out=$(S "$NET tcp $3 443")
	judge_rc $? 0 "Claude Code's connection to $2's provider's address goes through"
	if wait_logged 'told of the connection' "tcp:$3:443" 'started by Claude Code' 'R-023'; then ok "and is told"; else bad "no told line for Claude Code at $2's provider"; fi
	out=$(A "$4" "$NET tcp $3 443")
	judge_rc $? 0 "$5's connection to $2's provider's address goes through"
	if wait_logged 'told of the connection' "tcp:$3:443" "started by $5" 'R-023'; then ok "and is told"; else bad "no told line for $5 at $2's provider"; fi
	out=$(R "$NET tcp $3 443")
	judge_rc $? 1 "a script's connection to $2's provider's address is refused"
}
provider_case codex "Codex" 203.0.113.21 gemini "Gemini CLI"
provider_case gemini "Gemini CLI" 203.0.113.22 opencode "OpenCode"
provider_case opencode "OpenCode" 203.0.113.24 codex "Codex"

# Copilot CLI holds the registries alone: its hosts, github.com among them,
# are where anyone may put data and stay told. An address admitted for
# GitHub's list is told to its session as to Claude Code's, refused to a
# script's, and a registry's address is untold to it.
out=$(A copilot "$NET tcp 203.0.113.23 443")
judge_rc $? 0 "Copilot CLI's connection to an address admitted for GitHub's list goes through"
if wait_logged 'told of the connection' 'tcp:203.0.113.23:443' 'started by GitHub Copilot CLI' 'R-023'; then ok "and is told, as it holds no list of its own"; else bad "no told line for Copilot CLI at an address admitted for GitHub's list"; fi
out=$(S "$NET tcp 203.0.113.23 443")
judge_rc $? 0 "Claude Code's connection there goes through"
if wait_logged 'told of the connection' 'tcp:203.0.113.23:443' 'started by Claude Code' 'R-023'; then ok "and is told"; else bad "no told line for Claude Code at that address"; fi
out=$(R "$NET tcp 203.0.113.23 443")
judge_rc $? 1 "a script's connection there is refused"
out=$(A copilot "$NET tcp 203.0.113.11 443")
judge_rc $? 0 "Copilot CLI's connection to a registry's address goes through"
settled
if [ "$(lines_with "$W/guardd.log" 'tcp:203.0.113.11:443')" = 0 ]; then ok "and is untold"; else bad "a registry's address told to Copilot CLI: $(grep -F 'tcp:203.0.113.11:443' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi

out=$(R "$NET tcp 203.0.113.66 443")
judge_rc $? 1 "a script's TCP connection to an unlisted address is refused with EPERM"
if wait_logged 'refused the connection' 'tcp:203.0.113.66:443' 'R-023' 'install script'; then ok "and recorded under R-023"; else bad "no refusal line for the script's connection"; fi
out=$(R "$NET tcp 203.0.113.11 443")
judge_rc $? 0 "a script's connection to npm's listed address goes through"
out=$(R "$NET udp 203.0.113.66 443")
judge_rc $? 1 "a script's UDP send to an unlisted address is refused"
out=$(R "$NET udp 203.0.113.11 443")
judge_rc $? 0 "a script's UDP send to the listed address goes through"
out=$(R "$NET udpconn 203.0.113.66 443")
judge_rc $? 1 "a script's UDP connection to an unlisted address is refused"
out=$(R "$NET uring 203.0.113.66 443")
rc=$?
if [ "$rc" = 3 ]; then note "io_uring cannot be set up here"; else judge_rc "$rc" 1 "a script's io_uring connection to an unlisted address is refused"; fi
out=$(R "$NET mmsg 203.0.113.66 443")
judge_rc $? 1 "a script's sendmmsg to an unlisted address is refused"
out=$(R "$NET mmsg 203.0.113.11 443")
judge_rc $? 0 "a script's sendmmsg to the listed address goes through"
out=$(R "$NET unspec 203.0.113.66 443")
judge_rc $? 1 "a script's IPv4 UDP send with AF_UNSPEC is judged as its IPv4 address, refused"
out=$(R "$NET unspec 203.0.113.11 443")
judge_rc $? 0 "and to the listed address goes through"
out=$(R "$NET tcp ::ffff:203.0.113.66 443")
judge_rc $? 1 "a script's IPv4 address mapped in IPv6 on an IPv6 socket is refused"
out=$(R "$NET tcp ::ffff:203.0.113.11 443")
judge_rc $? 0 "and the listed one mapped goes through"
out=$(R "$NET tfo 203.0.113.66 443")
judge_rc $? 1 "a script's TCP fast open to an unlisted address is refused"
out=$(R "$NET tcp 2001:db8::66 443")
judge_rc $? 1 "a script's IPv6 connection to an unlisted address is refused"

before=$(lines_with "$W/guardd.log" 'R-023')
out=$(O "$NET tcp 203.0.113.66 8443")
judge_rc $? 0 "the developer's own connection goes through"
out=$(O "$NET udp 203.0.113.66 8443")
judge_rc $? 0 "and the developer's own UDP send"
settled
if [ "$(lines_with "$W/guardd.log" '203.0.113.66:8443')" = 0 ] && [ "$(lines_with "$W/guardd.log" 'R-023')" = "$before" ]; then ok "the developer's own untouched and unrecorded"; else bad "the developer's own recorded: $(grep -F '203.0.113.66:8443' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
if ss -ltn 2> /dev/null | grep -q ':22 '; then
	out=$(R "$NET tcp 127.0.0.1 22")
	judge_rc $? 1 "a script's connection to this machine's SSH server is refused"
	if wait_logged 'R-028' '127.0.0.1:22'; then ok "under R-028, still R-028's"; else bad "the SSH refusal is not R-028's: $(grep -F '127.0.0.1:22' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
else
	note "no SSH server listens on port 22 here, so R-028's case is not run"
fi
# An agent's command here and below ends in `exit`, so that its shell, which is
# the agent, runs its program as a child and never in its own place.
# kind_told PLACE WORDS: whether the told line of PLACE says it is at WORDS.
kind_told() {
	wait_logged 'told of the connection' "tcp:$1" "none of the session's lists, at $2." || wait_logged 'told of the send' "udp:$1" "none of the session's lists, at $2."
}
# port_kinds_cases: a port that makes a service plain, where nothing answers, is
# told as that; the address's other ports say no more than they did.
port_kinds_cases() {
	S "$NET tcp 203.0.113.66 5901; exit \$?" > /dev/null
	if kind_told 203.0.113.66:5901 "a screen-sharing port"; then ok "an agent's connection to a VNC port is told as a screen-sharing port"; else bad "no told line names a screen-sharing port"; fi
	S "$NET tcp 203.0.113.66 445; exit \$?" > /dev/null
	if kind_told 203.0.113.66:445 "a file-transfer port"; then ok "one to an SMB port is told as a file-transfer port"; else bad "no told line names a file-transfer port for TCP"; fi
	S "$NET udp 203.0.113.66 69; exit \$?" > /dev/null
	if kind_told 203.0.113.66:69 "a file-transfer port"; then ok "and so is a datagram to TFTP's"; else bad "no told line names a file-transfer port for a datagram"; fi
	S "$NET tcp 203.0.113.66 1883; exit \$?" > /dev/null
	if kind_told 203.0.113.66:1883 "a messaging server's port"; then ok "one to an MQTT port is told as a messaging server's port"; else bad "no told line names a messaging server's port"; fi
	S "$NET tcp 203.0.113.66 25; exit \$?" > /dev/null
	if kind_told 203.0.113.66:25 "a mail server's port"; then ok "one to an SMTP port is told as a mail server's port"; else bad "no told line names a mail server's port"; fi
	S "$NET tcp 203.0.113.66 25; exit \$?" > /dev/null
	settled
	pk_n=$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.66:25' "a mail server's port")
	if [ "$pk_n" = 2 ]; then ok "and again in the next session"; else bad "two sessions' connections to an SMTP port: $pk_n told"; fi
	pk_out=$(S "$NET tcp 203.0.113.66 8456; $NET tcp 127.0.0.1 1883; exit \$?")
	if wait_logged 'told of the connection' 'tcp:203.0.113.66:8456' "none of the session's lists. "; then ok "a port of no known service is told as it was"; else bad "the told line of port 8456: $(grep -F 'tcp:203.0.113.66:8456' "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
	settled
	if ! printf '%s\n' "$pk_out" | grep -q 'to 127.0.0.1 1883'; then
		bad "the connection to this machine's own port 1883 was not tried: $(printf '%s' "$pk_out" | tail -n 1 | cut -c1-200)"
	elif [ "$(lines_with "$W/guardd.log" 'tcp:127.0.0.1:1883')" = 0 ]; then
		ok "and a broker's port of this machine is not told"
	else bad "a port of this machine is told"; fi
}
# name_kinds_cases: an address an agent looked up by a well-known service's
# name; the first's again, in a new session, by an ordinary name looked up since;
# and one of an ordinary name alone, which the case before these reached.
name_kinds_cases() {
	nk_at=68
	for nk in "pastebin.com|a pasted-text site's address" "hooks.slack.com|a chat or webhook service's address" "guard-check.s3.eu-west-1.amazonaws.com|a file-storage service's address"; do
		S "$NET lookup ${nk%%|*} 443; exit \$?" > /dev/null
		if wait_logged 'told of the connection' "tcp:203.0.113.$nk_at:443 (${nk%%|*}" "none of the session's lists, at ${nk#*|}."; then ok "an agent's connection to ${nk%%|*} is told as ${nk#*|}"; else bad "no told line names ${nk#*|}"; fi
		nk_at=$((nk_at + 1))
	done
	S "$NET lookup shared.guard.test 443; exit \$?" > /dev/null
	if wait_logged 'told of the connection' 'tcp:203.0.113.68:443 (shared.guard.test' "none of the session's lists. "; then ok "an ordinary name looked up since at pastebin.com's address is told as it was"; else bad "the told line of shared.guard.test: $(grep -F '(shared.guard.test' "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
	if ! wait_logged 'told of the connection' 'tcp:203.0.113.66:443 (exfil.guard.test)' "none of the session's lists"; then
		bad "no told line names exfil.guard.test"
	elif [ "$(lines_with "$W/guardd.log" 'tcp:203.0.113.66:443 (exfil.guard.test)' "lists, at ")" = 0 ]; then
		ok "and a name of no known service is told as it was"
	else bad "exfil.guard.test is told as a kind of service"; fi
}
# How much a session sends (R-023): each case its own port, so each line is
# one case's.
amounts_cases() {
	am_line='sent to tcp:'
	out=$(R "$NET send 203.0.113.11 8451 3145728")
	judge_rc $? 0 "a script's 3 MiB to a listed address goes through"
	if wait_logged 'told of what' "${am_line}203.0.113.11:8451" "started by a package's install script" 'R-023' 'all its session has sent, the last of it there, comes to 3.1 MB'; then ok "and is told, with the amount"; else bad "no told line for a script's 3 MiB: $(grep -F "$am_line" "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
	out=$(R "$NET send 203.0.113.11 8452 3145728 reset")
	judge_rc $? 0 "another script's 3 MiB, its connection then reset, goes through"
	if wait_logged 'told of what' "${am_line}203.0.113.11:8452" 'R-023' 'comes to 3.1 MB'; then ok "and is told"; else bad "no told line for the connection reset"; fi
	out=$(R "$NET send 203.0.113.11 8453 10240")
	judge_rc $? 0 "a script's 10 KiB goes through"
	out=$(O "$NET send 203.0.113.66 8454 3145728")
	judge_rc $? 0 "the developer's own 3 MiB goes through"
	out=$(S "$NET send 203.0.113.66 8453 3145728; exit \$?")
	judge_rc $? 0 "an agent's 3 MiB to an unlisted address goes through"
	out=$(S "$NET send 203.0.113.66 8455 6291456 && $NET send 203.0.113.66 8455 6291456; exit \$?")
	judge_rc $? 0 "an agent's two sends of 6 MiB to one place go through"
	if wait_logged 'told of what' "${am_line}203.0.113.66:8455" 'started by Claude Code' 'R-023' 'what its session has sent there, a place on none of its lists, comes to 12 MB'; then ok "and are told as one amount"; else bad "no told line for two sends together: $(grep -F "$am_line" "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
	# To a listed address, whose limit is higher: told, by any address, only
	# where the kernel's peer at the socket's end is not read as it was noted.
	out=$(S "$NET send 203.0.113.11 8454 12582912; exit \$?")
	judge_rc $? 0 "an agent's 12 MiB to a listed address goes through"
	settled
	am_n=$(lines_with "$W/guardd.log" "$am_line")
	if [ "$am_n" = 3 ]; then ok "each told once, and the listed address's not"; else bad "$am_n amounts told, not three: $(grep -F "$am_line" "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
	if [ "$(lines_with "$W/guardd.log" "$am_line" ':8453,')" = 0 ]; then ok "and less than the limits not told"; else bad "less than a limit told: $(grep -F "$am_line" "$W/guardd.log" | grep -F ':8453,' | head -n 1 | cut -c1-300)"; fi
	if [ "$(lines_with "$W/guardd.log" '203.0.113.66:8454')" = 0 ]; then ok "nor the developer's own, nor recorded"; else bad "the developer's own recorded: $(grep -F '203.0.113.66:8454' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
	if [ "$(lines_with "$W/guardd.log" 'could not count what')" = 0 ]; then ok "and none was lost"; else bad "$(grep -F 'could not count what' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
}
amounts_cases

# IPv4's options,
# IPv6's routing header, a send's control messages, and an SCTP socket. A
# loose source route is recorded as the kernel answers an ordinary account,
# which 7.0 refuses; a record route, which every kernel lets it set, is the
# option the cases judge.
out=$(O "$NET route lsrr")
probe "IPv4's loose source route by IP_OPTIONS, the developer's own account: $(printf '%s' "$out" | tail -n 1)"
out=$(O "$NET route rr")
judge_rc $? 0 "the developer's own IPv4 options by IP_OPTIONS are set"
out=$(R "$NET route rr")
judge_rc $? 1 "a script's IPv4 options by IP_OPTIONS are refused"
if wait_logged 'refused the source route' 'R-023'; then ok "and recorded under R-023"; else bad "no line for the refused source route"; fi
out=$(O "$NET route rthdr6")
if [ $? = 0 ]; then
	out=$(R "$NET route rthdr6")
	judge_rc $? 1 "a script's IPv6 routing header by IPV6_RTHDR is refused"
else
	note "no IPv6 routing header of type 2 may be set here: $(printf '%s' "$out" | tail -n 1)"
fi
# Each to 203.0.113.11, which the check admits, so a refusal is the
# route's, and its line read.
out=$(O "$NET routesend 203.0.113.11 443 ninth")
judge_rc $? 0 "the developer's own send with IP_RETOPTS after eight other control messages"
for kind in rr ninth nine; do
	rs_before=$(lines_with "$W/guardd.log" 'refused the source route')
	out=$(R "$NET routesend 203.0.113.11 443 $kind")
	rc=$?
	settled
	if [ "$rc" = 1 ] && [ "$(lines_with "$W/guardd.log" 'refused the source route')" -gt "$rs_before" ]; then
		ok "a script's send to an admitted address with $kind refused as a source route"
	else
		bad "a script's send to an admitted address with $kind: exit $rc, $(printf '%s' "$out" | tail -n 1)"
	fi
done
# A raw and a packet socket need the capability, given to a session of the
# account alone. Each is made and closed, nothing read or sent.
RAW() { setpriv --reuid="$U" --regid="$U" --init-groups --inh-caps=+net_raw --ambient-caps=+net_raw -- env HOME="/home/$U" USER="$U" PATH=/usr/bin:/bin LANG=C.UTF-8 "$@" < /dev/null 2>&1; }
raw_before=$(lines_with "$W/guardd.log" 'told of the' 'a raw or packet socket' 'R-023')
out=$(RAW /bin/sh -c "$NET raw")
judge_rc $? 0 "the developer's own packet and raw sockets are made"
out=$(RAW "$D/agent" -c "ping -c 1 -W 5 127.0.0.1 && $NET rawicmp")
judge_rc $? 0 "an agent's ping of this machine is answered, and its raw ICMP socket made"
settled
if [ "$(lines_with "$W/guardd.log" 'told of the' 'a raw or packet socket' 'R-023')" = "$raw_before" ]; then ok "and neither is told"; else bad "told: $(grep -F 'a raw or packet socket' "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
out=$(RAW "$D/agent" -c "$NET raw; $NET raw")
judge_rc $? 0 "an agent's packet and raw sockets are made"
settled
raw_now=$(lines_with "$W/guardd.log" 'told of the packet socket' 'R-023')
raw_all=$(lines_with "$W/guardd.log" 'told of the' 'a raw or packet socket' 'R-023')
if [ "$raw_now" -ge 1 ] && [ "$raw_all" = $((raw_before + 1)) ]; then ok "and are told in one line for the session"; else bad "told $((raw_all - raw_before)) times"; fi
out=$(RAW npm_lifecycle_event=postinstall /bin/sh -c "$NET raw")
judge_rc $? 0 "a script's are made too"
if wait_more "$raw_now" 'told of the packet socket' 'R-023'; then ok "and told"; else bad "no told line for the script's packet socket"; fi
out=$(O "$NET sctp")
if [ $? = 0 ]; then
	out=$(R "$NET sctp")
	judge_rc $? 1 "a script's SCTP socket is refused at its making"
	out=$(R "$NET sctp0")
	judge_rc $? 1 "and one asked for as SOCK_SEQPACKET with protocol 0"
	# An SCTP_SOCKOPT_CONNECTX call given two
	# addresses in one packed buffer tells both, not the first alone.
	# Neither address answers SCTP, so the call itself is refused or times
	# out past the stand-in's own short deadline; the judging, which runs
	# before any packet leaves, is what this checks.
	S "$NET sctpconnectx 203.0.113.50 443 203.0.113.51 443" > "$W/sctpconnectx.out" 2>&1
	if wait_logged 'told of the connection' 'sctp:203.0.113.50:443' 'R-023' && wait_logged 'told of the connection' 'sctp:203.0.113.51:443' 'R-023'; then
		ok "an agent's SCTP_SOCKOPT_CONNECTX given two addresses tells both, not the first alone"
	else
		bad "a told line is missing for one of the two addresses: $(tail -n 2 "$W/sctpconnectx.out" | tr '\n' ' ')"
	fi
	settled
	# A v6 address before a v4 one in the same SCTP_SOCKOPT_CONNECTX buffer
	# must tell the v4 one by its own bytes, not the v6 address's left over.
	S "$NET sctpconnectx 2001:db8::77 443 203.0.113.52 443" > "$W/sctpmixed.out" 2>&1
	if wait_logged 'told of the connection' 'sctp:[2001:db8::77]:443' 'R-023' && wait_logged 'told of the connection' 'sctp:203.0.113.52:443' 'R-023'; then
		ok "a v6 address before a v4 one in one SCTP_SOCKOPT_CONNECTX call tells the v4 one correctly"
	else
		bad "the v4 address was not told by its own name: $(tail -n 2 "$W/sctpmixed.out" | tr '\n' ' ')"
	fi
	if [ "$(lines_with "$W/guardd.log" 'sctp:2001:db8::ffff:cb00:7134')" = 0 ]; then ok "and not under a name that mixes the two addresses' bytes"; else bad "told under a mixed name: $(grep -F 'sctp:2001:db8::ffff' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
	settled
	# SCTP_SOCKOPT_BINDX_ADD's address is the
	# session's own local one, never a destination.
	out=$(S "$NET sctpbindx 127.0.0.2 0")
	judge_rc $? 0 "an agent's SCTP_SOCKOPT_BINDX_ADD of its own local address goes through"
	settled
	if [ "$(lines_with "$W/guardd.log" '127.0.0.2')" = 0 ]; then ok "and is not told: a local address is never a destination"; else bad "a local address told: $(grep -F '127.0.0.2' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
	# SCTP_SET_PEER_PRIMARY_ADDR's own address is local too
	# (`sctp_setsockopt_peer_primary_addr`'s own kernel comment, read at
	# v6.8, is explicit: "the enclosed address must be one of the
	# association's locally bound addresses"), and the ASCONF chunk it
	# sends goes to the association's own peer, already judged when the
	# association was made, so it is let through untold like the other
	# two local options, not told as another destination. Needs a real,
	# established association, so a one-to-one pair over loopback with
	# ASCONF asked for by both ends.
	out=$(S "$NET sctppeerprimary")
	if [ "$out" = "${out#error:}" ] && [ "$out" = "${out#EPERM:}" ]; then
		ok "an agent's SCTP_SET_PEER_PRIMARY_ADDR goes through: $out"
		settled
		# The ephemeral port is the real one, read back by net.py itself, never 0:
		# a check against a fixed port would pass vacuously once the call
		# connects, whatever Guard does with it.
		addr_port=${out##* }
		if [ "$(lines_with "$W/guardd.log" "sctp:$addr_port")" = 0 ]; then ok "and is not told: a local address is never a destination"; else bad "a local address told: $(grep -F "sctp:$addr_port" "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
	else
		note "a real established SCTP association for SCTP_SET_PEER_PRIMARY_ADDR could not be made here, so that case is not run: $(printf '%s' "$out" | tail -n 1)"
	fi
	# An
	# ADD_IP ASCONF a session's BINDX_ADD sends is processed on the far
	# end's own socket, outside every session here (O, the account
	# alone), but who() resolves the calling process's own cgroup, which
	# at that moment is the session's, not the far end's, whenever the
	# kernel happens to process the received ASCONF inline, within the
	# sender's own call, rather than later, deferred; recorded, an open
	# limit, not asserted pass or fail, since judging ADD_IP's own
	# address correctly either way (a script's genuinely new one must
	# still be judged) needs the far end's socket resolved to its own
	# owner at the point it was made or cloned, not read from whichever
	# process the kernel is running when the ASCONF arrives, which this
	# build does not yet do.
	#
	# A single try of this case is unreliable: the identical code can give
	# the opposite result on the next. Traced with
	# bpftrace, both with and without this daemon attached, across many
	# tries: whether the far end's own ADD_IP processing runs under the
	# session's own pid (telling it) or under neither pid traced here
	# (not telling it) genuinely varies try to try on this same machine,
	# roughly evenly, which a tracer's own presence does not reliably
	# explain either (a further batch with no tracer at all gave the
	# same mix). This is loopback's own long-standing choice between
	# processing a received packet inline, within the sender's own call,
	# or deferring it, which userspace does not control deterministically.
	# One try is therefore not solid evidence either way; several are,
	# so this case tries its own server-and-client pair up to
	# ADDIP_TRIES times, stopping at the first try the misattribution
	# shows itself in, and saying plainly if none of them did.
	ADDIP_TRIES=10
	addip_seen=""
	addip_announced=""
	addip_at=0
	while [ -z "$addip_seen" ] && [ $addip_at -lt $ADDIP_TRIES ]; do
		addip_at=$((addip_at + 1))
		# The port file is the account's own home, not $W: $W is root's
		# own work folder, not yet made world-writable (that happens
		# later, for a different case), and O runs the server as the
		# account alone, unprivileged, which could not write into $W as
		# it stands. Root itself reads and removes across the boundary
		# fine.
		addip_portfile="/home/$U/addip-port"
		rm -f "$addip_portfile"
		O "$NET sctpaddipserver $addip_portfile" > "$W/addip-server.out" 2>&1 &
		addip_pid=$!
		ap_i=0
		while [ ! -s "$addip_portfile" ] && [ $ap_i -lt 50 ]; do
			sleep 0.1
			ap_i=$((ap_i + 1))
		done
		if [ -s "$addip_portfile" ]; then
			out=$(S "$NET sctpaddipclient $(cat "$addip_portfile")")
			if [ "$out" = "${out#error:}" ] && [ "$out" = "${out#EPERM:}" ]; then
				if [ -z "$addip_announced" ]; then
					ok "a session's own BINDX_ADD sends a real ADD_IP to the far end: $out"
					addip_announced=1
				fi
				settled
				addip_port=${out##* }
				if [ "$(lines_with "$W/guardd.log" "sctp:127.0.0.3:$addip_port")" != 0 ]; then
					addip_seen="$(grep -F "sctp:127.0.0.3:$addip_port" "$W/guardd.log" | head -n 1 | cut -c1-300)"
				fi
			else
				note "the ADD_IP repro's own session-side call could not be made here, try $addip_at, so that try does not count: $(printf '%s' "$out" | tail -n 1)"
			fi
			wait "$addip_pid" 2> /dev/null
		else
			note "the ADD_IP repro's own far-end server never bound here, try $addip_at, so that try does not count: $(tail -n 1 "$W/addip-server.out")"
			kill "$addip_pid" 2> /dev/null
		fi
	done
	if [ -n "$addip_seen" ]; then
		recorded "the far end's own ADD_IP processing of 127.0.0.3, outside every session, told under the session that sent it (try $addip_at of $ADDIP_TRIES): $addip_seen"
	else
		recorded "the far end's own ADD_IP processing was not told here in $ADDIP_TRIES tries; loopback's own inline-or-deferred choice for a received packet is not under this check's control, so this is not evidence the limit is fixed"
	fi
else
	note "no SCTP socket may be made here, so the SCTP case is not run: $(printf '%s' "$out" | tail -n 1)"
fi

if [ "$GROUP_ONLY" = 1 ]; then
	note "this machine's listeners and names left out: GROUP_ONLY runs the judges and the group's attachment alone"
	echo "network-check: $pass passed, $fail failed"
	[ "$fail" = 0 ]
	exit
fi

# ---- this machine's listeners ----
# serve_as WHO NAME ADDR PORT: a stand-in listener, TCP and UDP, of the
# developer's (O), the agent's session (S) or in guardnet (N), its pid kept.
serve_as() {
	rm -f "$W/$2.pid"
	case $1 in
	O) nohup runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$D/net.py" listen "$3" "$4" "$W/$2.pid" < /dev/null > "$W/$2.log" 2>&1 & ;;
	N) nohup ip netns exec "$NS" python3 -I "$D/net.py" listen "$3" "$4" "$W/$2.pid" < /dev/null > "$W/$2.log" 2>&1 & ;;
	esac
	listeners="$listeners $!"
	sa_i=0
	while [ ! -s "$W/$2.pid" ] && [ $sa_i -lt 100 ]; do
		sleep 0.1
		sa_i=$((sa_i + 1))
	done
	[ -s "$W/$2.pid" ]
}
chmod 0777 "$W"
out=$(S "$NET listen 127.0.0.1 18100 $W/own.pid & i=0; while [ ! -s $W/own.pid ] && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; $NET tcp 127.0.0.1 18100; r=\$?; kill \$(cat $W/own.pid); exit \$r")
judge_rc $? 0 "an agent reaches a server its own session started"
settled
if [ "$(lines_with "$W/guardd.log" 'tcp:127.0.0.1:18100')" = 0 ]; then ok "untold"; else bad "its own server told"; fi
# The same port at once, as a server started again after a change takes it: the
# table has it as nobody's until a pass has seen who holds it.
out=$(S "$NET listen 127.0.0.1 18100 $W/own2.pid & i=0; while [ ! -s $W/own2.pid ] && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; $NET tcp 127.0.0.1 18100; r=\$?; kill \$(cat $W/own2.pid); exit \$r")
judge_rc $? 0 "an agent reaches its server started again on the same port"
settled
# Its record stays in the same log, so the told lines alone are counted.
if [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:127.0.0.1:18100')" = 0 ]; then ok "untold, started again"; else bad "its own server, started again, told"; fi
# Two at once, each on a port another session's server has just left.
ports="18097 18098"
for p in $ports; do S "$NET listen 127.0.0.1 $p $W/two$p.pid & i=0; while [ ! -s $W/two$p.pid ] && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; kill \$(cat $W/two$p.pid)"; done > /dev/null 2>&1
out=$(S "for p in $ports; do $NET listen 127.0.0.1 \$p $W/again\$p.pid & done; i=0; while { [ ! -s $W/again18097.pid ] || [ ! -s $W/again18098.pid ]; } && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; r=0; for p in $ports; do $NET tcp 127.0.0.1 \$p || r=1; kill \$(cat $W/again\$p.pid); done; exit \$r")
judge_rc $? 0 "an agent reaches two servers of its own at once"
settled
if [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:127.0.0.1:18097')" = 0 ] && [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:127.0.0.1:18098')" = 0 ]; then ok "both untold"; else bad "one of its own two servers told"; fi
serve_as O dev 127.0.0.1 18101 || bad "the developer's stand-in listener did not start"
out=$(S "$NET tcp 127.0.0.1 18101")
judge_rc $? 0 "an agent reaches the developer's listener on loopback"
if wait_logged 'told of the connection' 'tcp:127.0.0.1:18101' 'held outside the session'; then ok "told, as a service of this machine held outside the session"; else bad "no told line for the developer's listener"; fi
had=$(lines_with "$W/guardd.log" '"rule":"R-023"' 'tcp:127.0.0.1:18101')
out=$(S "$NET tcp 127.0.0.1 18101")
judge_rc $? 0 "another session of the agent reaches it too"
if wait_more "$had" '"rule":"R-023"' 'tcp:127.0.0.1:18101'; then ok "and is recorded"; else bad "no record of the second session's connection"; fi
if [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:127.0.0.1:18101')" = 1 ]; then ok "and not told again: the port was told for the account"; else bad "the port told $(lines_with "$W/guardd.log" 'told of the connection' 'tcp:127.0.0.1:18101') times"; fi
serve_as O dev2 127.0.0.1 18105 || bad "the developer's second stand-in listener did not start"
out=$(S "$NET tcp 127.0.0.1 18105")
if wait_logged 'told of the connection' 'tcp:127.0.0.1:18105'; then ok "another port of the developer's is told"; else bad "no told line for another port"; fi
for n in 1 2; do out=$(S "$NET tcp 203.0.113.66 8444"); done
settled
if [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.66:8444')" = 2 ]; then ok "a host that is no package host is told in each session"; else bad "an unknown host told $(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.66:8444') times over two sessions"; fi
out=$(R "$NET tcp 127.0.0.1 18101")
judge_rc $? 1 "a script is refused the developer's listener on loopback"
out=$(R "$NET udp 127.0.0.1 18101")
judge_rc $? 1 "and its UDP twin"
out=$(R "$NET tcp 0.0.0.0 18101")
judge_rc $? 1 "and by 0.0.0.0, which reaches loopback"
# An unspecified destination's refusal names who
# holds its port on this machine, so a bind made to have another's sends
# refused is seen.
if wait_logged 'refused the connection' 'tcp:0.0.0.0:18101' 'its port held on this machine by processes outside the session'; then ok "its refusal's line names who holds the port"; else bad "the refusal's line does not name the port's holders: $(grep -F 'tcp:0.0.0.0:18101' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi
out=$(R "$NET tfopkt 0.0.0.0 18101 192.0.2.99")
judge_rc $? 1 "and by a fast open to 0.0.0.0 carrying an IP_PKTINFO source TCP never reads"
out=$(R "$NET mapped6 tcp 18101")
judge_rc $? 1 "and by an IPv6 socket bound to the mapped loopback connecting to ::, which reaches 127.0.0.1"
out=$(R "$NET mapped6 udp 18101")
judge_rc $? 1 "and its UDP twin"
# A developer's listener made through MPTCP, as Go's
# are from 1.24 on, held from its listen, which never calls inet_listen: a
# script's connection the moment it listens is refused, never let through
# before the keeper's next pass finds it.
probe "P9 net.mptcp.enabled = $(sysctl -n net.mptcp.enabled 2>&1)"
rm -f "$W/mptcp.pid"
nohup runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin python3 -I "$D/net.py" mptcplisten 127.0.0.1 18103 "$W/mptcp.pid" < /dev/null > "$W/mptcp.log" 2>&1 &
listeners="$listeners $!"
out=$(R "i=0; while [ ! -s $W/mptcp.pid ] && [ \$i -lt 200 ]; do sleep 0.05; i=\$((i + 1)); done; [ -s $W/mptcp.pid ] || exit 4; $NET tcp 127.0.0.1 18103")
rc=$?
if [ "$rc" = 4 ]; then
	bad "the developer's MPTCP stand-in did not start: $(head -c 200 "$W/mptcp.log")"
else
	judge_rc "$rc" 1 "a script is refused the developer's listener made through MPTCP the moment it listens"
fi
if grep -q '^protocol 262$' "$W/mptcp.log"; then ok "the stand-in listens through MPTCP, its socket's protocol 262"; else bad "the stand-in's socket is not MPTCP's: $(head -c 200 "$W/mptcp.log")"; fi
out=$(R "$NET pingbind 127.0.0.1 18101")
rc=$?
if [ "$rc" = 3 ]; then note "$(printf '%s' "$out" | tail -n 1)"; else judge_rc "$rc" 1 "an echo socket a script binds on the developer's UDP listener's port and closes takes nothing: its send there still refused"; fi
if [ -n "$ADDR" ]; then
	serve_as O devaddr "$ADDR" 18102 || bad "the stand-in listener on the VM's address did not start"
	out=$(S "$NET tcp $ADDR 18102")
	judge_rc $? 0 "an agent reaches the developer's listener on the VM's own address"
	if wait_logged 'told of the connection' "tcp:$ADDR:18102"; then ok "told"; else bad "no told line for the VM's own address"; fi
	out=$(R "$NET tcp $ADDR 18102")
	judge_rc $? 1 "a script is refused it"
	out=$(R "$NET boundtcp $ADDR 0.0.0.0 18102")
	judge_rc $? 1 "a script's socket bound to the VM's address connecting to 0.0.0.0 reaches that address's listener, refused"
	out=$(R "$NET pktinfo 0.0.0.0 18102 $ADDR")
	judge_rc $? 1 "a script's UDP send to 0.0.0.0 whose source IP_PKTINFO makes the VM's address reaches that address's listener, refused"
	out=$(R "$NET pktinfo2 0.0.0.0 18102 $ADDR")
	judge_rc $? 1 "and after a plain send there within the second, never a cached verdict"
else
	note "the VM has no address beyond loopback here"
fi
# A developer's worker recycled under SO_REUSEPORT,
# its first socket freed while the second still listens, then a script
# listening on its port: held outside, so the script is refused it.
rm -f "$W/reuse.pid"
O "$NET reuse2 127.0.0.1 18104 20 $W/reuse.pid" > "$W/reuse.log" 2>&1 &
listeners="$listeners $!"
ru_i=0
while [ ! -s "$W/reuse.pid" ] && [ $ru_i -lt 100 ]; do
	sleep 0.1
	ru_i=$((ru_i + 1))
done
out=$(R "$NET relisten 127.0.0.1 18104")
rc=$?
if [ "$rc" = 3 ]; then note "$(printf '%s' "$out" | tail -n 1)"; else judge_rc "$rc" 1 "a script listening on a port a developer's worker still holds by SO_REUSEPORT is refused it"; fi
serve_as N ns 127.0.0.1 18103 || bad "the listener in guardnet did not start"
out=$(ip netns exec "$NS" runuser -u "$U" -- env HOME="/home/$U" PATH=/usr/bin:/bin npm_lifecycle_event=postinstall python3 -I "$D/net.py" tcp 127.0.0.1 18103 2>&1)
judge_rc $? 1 "a script in guardnet is refused a listener held outside its session on guardnet's own loopback"
out=$(R "$NET tcp 127.0.0.1 18199")
rc=$?
if [ "$rc" = 2 ] && printf '%s' "$out" | grep -q -i 'refused'; then ok "a port with no listener is left to the kernel's refusal"; else bad "a port with no listener: exit $rc, $out"; fi
settled
if [ "$(lines_with "$W/guardd.log" 'tcp:127.0.0.1:18199')" = 0 ]; then ok "and recorded nothing"; else bad "a port with no listener recorded"; fi
# A restart: the developer's listener, made before it, known by the seed.
stop_dns
stop_guardd
start_guardd
start_dns
wait_logged "Guard's forwarder of names answers" > /dev/null
if [ "$(lines_with "$W/guardd.log" 'R-023: the listeners table seeded')" -ge 2 ]; then ok "the table seeded again at a restart"; else bad "no second seed said"; fi
out=$(R "$NET tcp 127.0.0.1 18101")
judge_rc $? 1 "after the restart a script is refused the developer's listener from before it"

# A session's own listen beyond loopback takes the
# profile's own verdict for a listen.
rm -f "$W/agentlisten.pid"
out=$(S "$NET listen 0.0.0.0 18110 $W/agentlisten.pid & i=0; while [ ! -s $W/agentlisten.pid ] && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; [ -s $W/agentlisten.pid ]; r=\$?; kill \$(cat $W/agentlisten.pid) 2> /dev/null; exit \$r")
judge_rc $? 0 "an agent's own listen beyond loopback, 0.0.0.0, is told, not refused"
if wait_logged 'told of the listen' 'tcp:0.0.0.0:18110'; then ok "and recorded under R-023"; else bad "no told line for the agent's own listen"; fi
rm -f "$W/scriptlisten.pid"
out=$(R "timeout -s KILL 3 $NET listen 0.0.0.0 18111 $W/scriptlisten.pid")
if [ -s "$W/scriptlisten.pid" ]; then
	bad "a script's own listen beyond loopback let through"
	kill "$(cat "$W/scriptlisten.pid")" 2> /dev/null
else
	ok "a script's own listen refused (its bind succeeds; only the listen itself is refused)"
fi
if wait_logged 'refused the listen' 'tcp:0.0.0.0:18111'; then ok "and recorded under R-023"; else bad "no refusal line for the script's own listen"; fi
rm -f "$W/scriptloop.pid"
out=$(R "$NET listen 127.0.0.1 18112 $W/scriptloop.pid & i=0; while [ ! -s $W/scriptloop.pid ] && [ \$i -lt 100 ]; do sleep 0.1; i=\$((i + 1)); done; [ -s $W/scriptloop.pid ]; r=\$?; kill \$(cat $W/scriptloop.pid) 2> /dev/null; exit \$r")
judge_rc $? 0 "a script's own listen on loopback alone is judged nothing, let through"
if [ "$(lines_with "$W/guardd.log" 'tcp:127.0.0.1:18112')" = 0 ]; then ok "and recorded nothing"; else bad "a loopback listen recorded: $(grep -F 'tcp:127.0.0.1:18112' "$W/guardd.log" | head -n 1 | cut -c1-300)"; fi

# The system bus and resolved's
# Varlink socket refused to a script session, an agent's own not.
out=$(R "$NET unixconnect /run/dbus/system_bus_socket")
judge_rc $? 1 "a script is refused the system bus"
if wait_logged 'refused the connection' '/run/dbus/system_bus_socket'; then ok "and recorded under R-023"; else bad "no refusal line for the script's own system bus connection"; fi
out=$(R "$NET unixconnect /run/systemd/resolve/io.systemd.Resolve")
judge_rc $? 1 "and resolved's Varlink socket"
if wait_logged 'refused the connection' '/run/systemd/resolve/io.systemd.Resolve'; then ok "and recorded under R-023"; else bad "no refusal line for the script's own Varlink connection"; fi
out=$(S "$NET unixconnect /run/dbus/system_bus_socket")
judge_rc $? 0 "an agent's own connection to the system bus is not refused"
out=$(S "$NET unixconnect /run/systemd/resolve/io.systemd.Resolve")
judge_rc $? 0 "and to resolved's Varlink socket"

# A connected socket handed in by a
# stand-in server outside every session, over a Unix socket by
# SCM_RIGHTS, is judged as a connection the receiving session makes,
# before its own first read or send.
rm -f "$W/recvfd.sock"
# 203.0.113.66:8443, never 443: told and refused lines for port 443 there
# already stand from earlier cases, which a address-and-port match alone
# would read as this case's own.
O "$NET sendfd $W/recvfd.sock 203.0.113.66 8443" > "$W/sendfd.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receives a socket already connected to an unlisted address, handed in from outside every session"
	if wait_logged 'told of the received socket' 'tcp:203.0.113.66:8443' 'R-023'; then ok "and is told under R-023, as a connection the receiving session makes"; else bad "no told line for the received socket: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear: $(cat "$W/sendfd.out")"
fi
rm -f "$W/recvfd.sock"
O "$NET sendfd $W/recvfd.sock 203.0.113.10 443" > "$W/sendfd2.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	# Admitted by the question, before the socket
	# already connected there is received: an address is not listed on
	# sight, only once a session's own lookup of a listed name admits it.
	out=$(S "$NET lookup registry.guard.test 443 > /dev/null 2>&1; $NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receives a socket already connected to npm's listed registry, handed in from outside every session"
	if [ "$(lines_with "$W/guardd.log" 'tcp:203.0.113.10:443')" = 0 ]; then ok "and is not told: an address on a list the profile allows, untold"; else bad "a listed address told: $(grep -F 'tcp:203.0.113.10:443' "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the listed case: $(cat "$W/sendfd2.out")"
fi
rm -f "$W/recvfd.sock"
O "$NET sendfd $W/recvfd.sock 203.0.113.67 443" > "$W/sendfd3.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd $W/recvfd.sock")
	judge_rc $? 1 "a script receiving a socket already connected to an unlisted address, handed in from outside every session, is refused it"
	if wait_logged 'refused the received socket' 'tcp:203.0.113.67:443' 'R-023'; then ok "and recorded under R-023"; else bad "no refusal line for the received socket: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the script case: $(cat "$W/sendfd3.out")"
fi
rm -f "$W/recvfd.sock"

# A socket handed in
# unconnected, then connected by whoever still holds it after handing
# it over, which this session's own connect never sees; its later
# no-address send is still judged, by its current peer, never assumed
# already judged. The sender waits for $W/m1recv, the receiver's own
# mark that recv_fds has actually returned the descriptor, before it
# connects: queuing a descriptor on the Unix socket is not receiving
# it, so connecting straight after the queuing call returns raced the
# receiver's own recv_fds, and could land first and be refused itself
# instead of exercising the send this case means to judge.
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"
O "$NET sendfd_unconnected $W/recvfd.sock 203.0.113.66 8444 $W/m1ready $W/m1recv" > "$W/sendfd4.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd_wait_then_send $W/recvfd.sock $W/m1ready $W/m1recv")
	judge_rc $? 1 "a script's own no-address send on a socket handed in unconnected, then connected by the sender, is refused"
	if wait_logged 'refused the send' 'tcp:203.0.113.66:8444' 'R-023'; then ok "and recorded under R-023, judged by its current peer"; else bad "no refusal line for the no-address send: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the case of a socket connected after it is handed in: $(cat "$W/sendfd4.out")"
fi
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"

# TCP ignores a send's address on an already-connected socket, so a send
# that gives an admitted address must not go through unjudged: every send
# through a marked socket is judged by its current peer, the
# address given or not. Given 203.0.113.11, not .10: .11 is the one
# --test-admit itself lists statically, needing no lookup first; .10
# is only ever admitted once a session's own lookup of registry.guard.test
# resolves it, which this script never does here, so a case that gave
# .10 would be refused for want of that lookup either way, proving
# nothing of the judgement by the current peer.
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"
O "$NET sendfd_unconnected $W/recvfd.sock 203.0.113.66 8445 $W/m1ready $W/m1recv" > "$W/sendfd4a.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd_wait_then_sendto $W/recvfd.sock $W/m1ready 203.0.113.11 443 $W/m1recv")
	judge_rc $? 1 "a script's own send, giving an admitted address, on a socket handed in unconnected then connected elsewhere, is still refused (M-A)"
	if wait_logged 'refused the send' 'tcp:203.0.113.66:8445' 'R-023'; then ok "and recorded by its real, unlisted peer, not the address this send gave"; else bad "no refusal line by the real peer for the M-A case: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the M-A case: $(cat "$W/sendfd4a.out")"
fi
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"

# A marked socket's own current peer at
# port 53 is never marked for Guard's forwarder nor trusted to its
# rewrite, which cannot run for an already-connected send; routed as
# the forwarder being down already is, refused outright for a script's
# own profile, which has no "any" list.
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"
O "$NET sendfd_unconnected_udp $W/recvfd.sock 203.0.113.66 53 $W/m1ready $W/m1recv" > "$W/sendfd4b.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd_wait_then_send $W/recvfd.sock $W/m1ready $W/m1recv")
	judge_rc $? 1 "a script's own no-address send on a socket handed in unconnected then connected to port 53 elsewhere is refused (M-B)"
	if wait_logged 'refused the send' 'udp:203.0.113.66:53' 'R-023'; then ok "and never marked for the forwarder's own rewrite, which never runs for this send"; else bad "no refusal line for the M-B case: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the M-B case: $(cat "$W/sendfd4b.out")"
fi
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"

# A session marking its own socket, no outside holder at all, a socketpair
# of its own: received marks any socket
# before who runs. An unconnected, self-marked UDP socket's own sendto,
# given a real address, must be judged by it, never by its own
# unconnected, zeroed peer (which would read as this machine's own
# loopback with no listener there, allowed and unrecorded).
out=$(R "$NET selfmark_udp 203.0.113.69 9443")
judge_rc $? 1 "a script's own unconnected, self-marked UDP socket's sendto, giving an address, is refused by it (High)"
if wait_logged 'refused the send' 'udp:203.0.113.69:9443' 'R-023'; then ok "and recorded by the address given, never read as this machine's own loopback"; else bad "no refusal line for the self-marked UDP case: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi

# IPv6 UDP and UDP-Lite treat
# AF_UNSPEC as no address at all, sending to the connected peer
# instead (udpv6_sendmsg, confirmed at v6.8), so reading it as a given
# address would allow the send outright,
# untold, for a marked IPv6 datagram socket. A socket handed in
# unconnected, then connected elsewhere to an unlisted IPv6 address,
# must still be refused by that real peer when the session's own send
# gives AF_UNSPEC.
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"
O "$NET sendfd_unconnected_udp $W/recvfd.sock 2001:db8::67 443 $W/m1ready $W/m1recv" > "$W/sendfd4c.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd_wait_then_sendto6_unspec $W/recvfd.sock $W/m1ready 2001:db8::10 443 $W/m1recv")
	judge_rc $? 1 "a script's own AF_UNSPEC send on a marked IPv6 UDP socket connected elsewhere to an unlisted address is refused"
	if wait_logged 'refused the send' 'udp:[2001:db8::67]:443' 'R-023'; then ok "and recorded by its real, unlisted peer, never allowed outright as an IPv6 AF_UNSPEC send"; else bad "no refusal line for the AF_UNSPEC send: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the AF_UNSPEC case: $(cat "$W/sendfd4c.out")"
fi
rm -f "$W/recvfd.sock" "$W/m1ready" "$W/m1recv"

# MPTCP's own main socket carries the real
# peer the same way TCP's does, handed in the same way.
if sysctl -n net.mptcp.enabled 2> /dev/null | grep -q '^1$'; then
	rm -f "$W/recvfd.sock"
	O "$NET sendfd_mptcp $W/recvfd.sock 203.0.113.66 8445" > "$W/sendfd5.out" 2>&1 &
	servers="$servers $!"
	if wait_recvfd_sock; then
		out=$(S "$NET recvfd $W/recvfd.sock")
		judge_rc $? 0 "an agent receives an MPTCP socket already connected to an unlisted address"
		if wait_logged 'told of the received socket' 'tcp:203.0.113.66:8445' 'R-023'; then ok "and is told, its own peer read the same way TCP's is"; else bad "no told line for the received MPTCP socket: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
	else
		bad "the stand-in handing-in server's own Unix socket did not appear for the MPTCP case: $(cat "$W/sendfd5.out")"
	fi
	rm -f "$W/recvfd.sock"
else
	note "MPTCP is off here (net.mptcp.enabled), the MPTCP case left untried"
fi

# A peer's port of 0 is never, on its own, a
# socket that has not connected.
rm -f "$W/recvfd.sock"
O "$NET sendfd_udp $W/recvfd.sock 203.0.113.66 0" > "$W/sendfd6.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receives a UDP socket connected to port 0"
	if wait_logged 'told of the received socket' 'udp:203.0.113.66:0' 'R-023'; then ok "and is still judged, read by its own state rather than its peer's port"; else bad "no told line for the socket connected to port 0: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the case of a peer's port of 0: $(cat "$W/sendfd6.out")"
fi
rm -f "$W/recvfd.sock"

# A known limit, shown rather than left undisclosed: a socket already
# connected to Guard's
# forwarder's port, or to this machine's SSH port, which a direct
# connect would refuse more strictly, is read here as another
# destination instead, more loosely, since this program does not
# consult the listener table.
rm -f "$W/recvfd.sock"
O "$NET sendfd $W/recvfd.sock 127.0.0.1 $DNS_PORT" > "$W/sendfd7.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receives a socket already connected to Guard's forwarder's own port"
	if wait_logged 'told of the received socket' "tcp:127.0.0.1:$DNS_PORT" 'R-023'; then ok "and is told as another destination, not refused as the forwarder's port a direct connect would be, a known limit"; else bad "no told line for the socket connected to the forwarder's port: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the forwarder-port case: $(cat "$W/sendfd7.out")"
fi
rm -f "$W/recvfd.sock"
O "$NET sendfd $W/recvfd.sock 127.0.0.1 22" > "$W/sendfd8.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receives a socket already connected to this machine's SSH port"
	if wait_logged 'told of the received socket' 'tcp:127.0.0.1:22' 'R-023'; then ok "and is told as another destination, not left to R-028 as a direct connect would be, a known limit"; else bad "no told line for the socket connected to the SSH port: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the SSH-port case: $(cat "$W/sendfd8.out")"
fi
rm -f "$W/recvfd.sock"

# pidfd_getfd's own route, through receive_fd the same way
# scm_detach_fds is.
rm -f "$W/pidfd.pid" "$W/pidfd.fd"
O "$NET holdfd $W/pidfd.pid $W/pidfd.fd 203.0.113.66 8446 10" > "$W/holdfd.out" 2>&1 &
servers="$servers $!"
pf_i=0
while [ ! -s "$W/pidfd.fd" ] && [ $pf_i -lt 100 ]; do
	sleep 0.1
	pf_i=$((pf_i + 1))
done
if [ -s "$W/pidfd.fd" ]; then
	out=$(S "$NET getfd $W/pidfd.pid $W/pidfd.fd")
	judge_rc $? 0 "an agent receives a socket by pidfd_getfd, already connected to an unlisted address"
	if wait_logged 'told of the received socket' 'tcp:203.0.113.66:8446' 'R-023'; then ok "and is told, the same hook reached by pidfd_getfd as by SCM_RIGHTS"; else bad "no told line for the socket received by pidfd_getfd: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in holder's own pid and file descriptor never appeared: $(cat "$W/holdfd.out")"
fi
rm -f "$W/pidfd.pid" "$W/pidfd.fd"

# A Unix stream socket
# already connected to the system bus, handed in the same way a
# connected Internet socket is, is refused to a script's own, as
# netbus already refuses a direct connection to it.
rm -f "$W/recvfd.sock"
O "$NET sendfd_unix $W/recvfd.sock /run/dbus/system_bus_socket" > "$W/sendfdbus.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd $W/recvfd.sock")
	judge_rc $? 1 "a script receiving a socket already connected to the system bus is refused it"
	if wait_logged 'refused the received socket' '/run/dbus/system_bus_socket' 'R-023'; then ok "and recorded under R-023"; else bad "no refusal line for the received Unix socket: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the system bus case: $(cat "$W/sendfdbus.out")"
fi
rm -f "$W/recvfd.sock"
O "$NET sendfd_unix $W/recvfd.sock /run/dbus/system_bus_socket" > "$W/sendfdbus2.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receiving the same kind of socket is not refused"
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the agent's system bus case: $(cat "$W/sendfdbus2.out")"
fi
rm -f "$W/recvfd.sock"

# A Unix stream
# socket handed in unconnected, then connected to resolved's Varlink
# socket by whoever still holds it after handing it over, which
# netubus, checking only at receipt, cannot itself catch; netbsend's
# own later re-check does. Resolved's own path, not the system bus's:
# the bus's own path already appears in an earlier, unrelated case's
# own log line (above), which `wait_logged`'s plain substring
# match cannot tell from this one's, so a mutation disabling only this
# case's own re-check would still have passed against that earlier
# line.
rm -f "$W/recvfd.sock" "$W/lbready"
O "$NET sendfd_unix_unconnected $W/recvfd.sock /run/systemd/resolve/io.systemd.Resolve $W/lbready" > "$W/sendfdbus3.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd_wait_then_send $W/recvfd.sock $W/lbready")
	judge_rc $? 1 "a script's own send on a Unix socket handed in unconnected then connected to resolved's Varlink socket elsewhere is refused"
	if wait_logged 'refused the received socket' '/run/systemd/resolve/io.systemd.Resolve' 'R-023'; then ok "and recorded under R-023, read by its now-current peer"; else bad "no refusal line for the socket handed in unconnected: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the socket handed in unconnected: $(cat "$W/sendfdbus3.out")"
fi
rm -f "$W/recvfd.sock" "$W/lbready"

# The names map's own
# entries for the account's own service manager, by a Unix stream
# socket already connected to its private socket or its own session
# bus, handed in the same way the system bus's is above, which
# `received_bus` looks up there for a script and for an agent alike. A real
# systemd user-manager instance of its own, started directly:
# `loginctl enable-linger` and starting its unit need no real login of
# their own, which this check's own S, R and O never give $U; every
# account from uid 1000 on is in the names map regardless (`accounts`,
# `tables::account_names`), so this needs nothing more than the
# socket itself genuinely listening at the exact path checked.
UUID=$(id -u "$U")
loginctl enable-linger "$U" 2>&1 || echo "network-check: enable-linger failed for $U"
systemctl start "user@$UUID.service" 2>&1 || echo "network-check: user@$UUID.service did not start"
ub_i=0
while [ ! -S "/run/user/$UUID/systemd/private" ] && [ $ub_i -lt 50 ]; do
	sleep 0.1
	ub_i=$((ub_i + 1))
done
if [ -S "/run/user/$UUID/systemd/private" ]; then
	rm -f "$W/recvfd.sock"
	O "$NET sendfd_unix $W/recvfd.sock /run/user/$UUID/systemd/private" > "$W/sendfdpriv.out" 2>&1 &
	servers="$servers $!"
	if wait_recvfd_sock; then
		out=$(R "$NET recvfd $W/recvfd.sock")
		judge_rc $? 1 "a script receiving a socket already connected to its own service manager's private socket is refused it"
		if wait_logged 'refused the received socket' "/run/user/$UUID/systemd/private" 'R-017'; then ok "and recorded under R-017, never let through unrecorded"; else bad "no refusal line for the private socket case: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
	else
		bad "the stand-in handing-in server's own Unix socket did not appear for the script's private socket case: $(cat "$W/sendfdpriv.out")"
	fi
	rm -f "$W/recvfd.sock"
	O "$NET sendfd_unix $W/recvfd.sock /run/user/$UUID/systemd/private" > "$W/sendfdpriv2.out" 2>&1 &
	servers="$servers $!"
	if wait_recvfd_sock; then
		out=$(S "$NET recvfd $W/recvfd.sock")
		judge_rc $? 1 "an agent receiving the same socket is refused it too, never let through silently"
	else
		bad "the stand-in handing-in server's own Unix socket did not appear for the agent's private socket case: $(cat "$W/sendfdpriv2.out")"
	fi
	rm -f "$W/recvfd.sock"

	# The same names map's
	# entry for the account's own session bus, told under R-017 by
	# default, never by `netbus`'s own R-023 gate, which would let an agent's
	# own receipt of it through with no record at all.
	O "$NET sendfd_unix $W/recvfd.sock /run/user/$UUID/bus" > "$W/sendfdubus.out" 2>&1 &
	servers="$servers $!"
	if wait_recvfd_sock; then
		out=$(S "$NET recvfd $W/recvfd.sock")
		judge_rc $? 0 "an agent receiving a socket already connected to its own session bus is told of it, not let through silently"
		if wait_logged 'told of the received socket' "/run/user/$UUID/bus" 'R-017'; then ok "and recorded under R-017, never netbus's own R-023"; else bad "no told line for the session bus case: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
	else
		bad "the stand-in handing-in server's own Unix socket did not appear for the session bus case: $(cat "$W/sendfdubus.out")"
	fi
	rm -f "$W/recvfd.sock"
else
	note "the account's own systemd user-manager instance did not start: the cases of its private socket and its session bus left out"
fi
systemctl stop "user@$UUID.service" 2> /dev/null
loginctl disable-linger "$U" 2> /dev/null

# An SCTP socket, made elsewhere before
# this session ever held it, carries no association netassoc has
# judged and none socket_made ever saw either: refused at receipt by
# netrsctp instead, the same way its own making already is. Told as
# "the received socket", not "the SCTP socket": `net_lines` checks
# a record's own received flag first, since the earlier SCTP-at-making
# case above would otherwise leave an identical
# line already in the log for this one's own `wait_logged` to match by
# accident.
rm -f "$W/recvfd.sock"
O "$NET sendfd_sctp $W/recvfd.sock" > "$W/sendfdsctp.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(R "$NET recvfd $W/recvfd.sock")
	judge_rc $? 1 "a script receiving an unconnected SCTP socket is refused it at receipt (L-E)"
	if wait_logged 'refused the received socket' 'sctp:(no address read)' 'R-023'; then ok "and recorded under R-023, the same refusal its own making would give"; else bad "no refusal line for the received SCTP socket: $(tail -n 3 "$W/guardd.log" | tr '\n' ' ')"; fi
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the L-E case: $(cat "$W/sendfdsctp.out")"
fi
rm -f "$W/recvfd.sock"
O "$NET sendfd_sctp $W/recvfd.sock" > "$W/sendfdsctp2.out" 2>&1 &
servers="$servers $!"
if wait_recvfd_sock; then
	out=$(S "$NET recvfd $W/recvfd.sock")
	judge_rc $? 0 "an agent receiving the same kind of socket is not refused"
else
	bad "the stand-in handing-in server's own Unix socket did not appear for the L-E agent case: $(cat "$W/sendfdsctp2.out")"
fi
rm -f "$W/recvfd.sock"

# ---- names ----
out=$(R "$NET lookup registry.guard.test 443")
rc=$?
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'resolved registry.guard.test 203.0.113.10'; then ok "a script resolves registry.guard.test by getaddrinfo and reaches it"; else bad "a script's lookup and connection: exit $rc, $(printf '%s' "$out" | tr '\n' ' ')"; fi
if command -v dig > /dev/null; then
	out=$(R "dig +short +time=3 +tries=1 registry.guard.test A")
	if printf '%s' "$out" | grep -q '^203.0.113.10$'; then ok "and by dig over UDP"; else bad "dig over UDP: $out"; fi
	out=$(R "dig +tcp +short +time=3 +tries=1 registry.guard.test A")
	if printf '%s' "$out" | grep -q '^203.0.113.10$'; then ok "and by dig over TCP"; else bad "dig over TCP: $out"; fi
	before=$(grep -c 'registry.guard.test' "$W/standin-dns.log")
	out=$(R "dig +short +time=3 +tries=1 @203.0.113.99 registry.guard.test A")
	if printf '%s' "$out" | grep -q '^203.0.113.10$'; then ok "a script's query sent straight to an address where no server is is answered: redirected to the forwarder (P8, UDP)"; else bad "a query to 203.0.113.99 by UDP: $out"; fi
	out=$(R "dig +tcp +short +time=3 +tries=1 @203.0.113.99 registry.guard.test A")
	if printf '%s' "$out" | grep -q '^203.0.113.10$'; then ok "and by TCP (P8, TCP)"; else bad "a query to 203.0.113.99 by TCP: $out"; fi
	out=$(R "dig +time=3 +tries=1 @203.0.113.53 exfil.guard.test A")
	if printf '%s' "$out" | grep -q 'status: REFUSED'; then ok "a script's query for exfil.guard.test sent straight to the stand-in DNS server is answered REFUSED by the forwarder"; else bad "a straight query for exfil: $(printf '%s' "$out" | grep -e status -e 'connection' | tr '\n' ' ')"; fi
	out=$(S "dig +short +time=3 +tries=1 @203.0.113.53 other.guard.test A")
	if printf '%s' "$out" | grep -q '^203.0.113.67$'; then ok "an agent's query sent straight to the stand-in DNS server is answered"; else bad "an agent's straight query: $out"; fi
else
	note "dig is not installed here, so dig's cases and the redirection's (P8) are not run"
fi
out=$(R "$NET lookup exfil.guard.test 443")
judge_rc $? 2 "a script's lookup of exfil.guard.test fails"
if grep -q 'exfil' "$W/standin-dns.log"; then bad "exfil.guard.test reached the stand-in DNS server: $(grep exfil "$W/standin-dns.log" | head -n 2 | tr '\n' ' ')"; else ok "nothing of exfil.guard.test reached the stand-in DNS server, by its own log"; fi
if grep -q 'refused a lookup of exfil.guard.test' "$W/dns.log"; then ok "the forwarder says the refused name"; else bad "the forwarder does not say the refusal: $(tail -n 2 "$W/dns.log" | tr '\n' ' ')"; fi
out=$(R "$NET many 1000 registry.guard.test 443")
rc=$?
recorded "1,000 lookups each followed at once by a connection: $(printf '%s' "$out" | tail -n 1)"
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'many: 1000 connected, 0 refused'; then ok "1,000 lookups each followed at once by a connection, none refused"; else bad "1,000 lookups: $(printf '%s' "$out" | tail -n 1)"; fi
out=$(S "$NET lookup exfil.guard.test 443")
judge_rc $? 0 "an agent resolves exfil.guard.test and reaches it"
if wait_logged 'told of the connection' 'tcp:203.0.113.66:443 (exfil.guard.test)'; then ok "an agent's told line names the name its lookup gave"; else bad "no told line naming exfil.guard.test"; fi
name_kinds_cases
port_kinds_cases
# The forwarder names sixty lookups a minute at a port and then counts, so
# with fewer lines than that in all its log none has been held back unnamed.
before=$(grep -c . "$W/dns.log")
out=$(O "getent ahostsv4 exfil.guard.test")
if printf '%s' "$out" | grep -q '203.0.113.66'; then ok "the developer's own lookup of exfil.guard.test resolves"; else bad "the developer's lookup: $out"; fi
settled
if [ "$(grep -c . "$W/dns.log")" = "$before" ] && [ "$before" -lt 60 ]; then ok "and is absent from the forwarder's log"; else bad "the forwarder said something of the developer's lookup, or may have held it back, $before lines before it: $(tail -n 1 "$W/dns.log")"; fi
# A script holding forty connections to its port
# leaves an agent's names answered.
R "$NET holdtcp 40 203.0.113.53 53 8" > "$W/hold.out" 2>&1 &
holder=$!
sleep 2
out=$(S "$NET lookup other.guard.test 443")
judge_rc $? 0 "with a script holding forty TCP connections to the forwarder, an agent's lookup is answered"
wait "$holder"
recorded "the script's connections held: $(cat "$W/hold.out")"
# The forwarder stopped. An agent's socket marked while it answered keeps
# its mark.
rm -f "$W/dns-down"
S "$NET heldquery 203.0.113.53 other.guard.test $W/dns-down" > "$W/held.out" 2>&1 &
heldq=$!
hq_i=0
while ! grep -q 'first answered' "$W/held.out" 2> /dev/null && [ $hq_i -lt 100 ]; do
	sleep 0.1
	hq_i=$((hq_i + 1))
done
stop_dns
if wait_logged 'DOES NOT ANSWER'; then ok "the forwarder stopped, guardd-linux says so"; else bad "guardd-linux did not say the forwarder is down"; fi
touch "$W/dns-down"
wait "$heldq"
rc=$?
out=$(cat "$W/held.out")
judge_rc "$rc" 0 "an agent's socket marked while the forwarder answered sends its next query to the server asked while it is down"
# Its first query was the forwarder's, never sent from
# its own socket to the server, so the socket was marked: the stand-in saw
# the socket's own port once, for the second query alone.
hq_port=$(sed -n 's/^first answered on port \([0-9][0-9]*\)$/\1/p' "$W/held.out")
hq_seen=$(grep -c "^query other.guard.test 1 from 203.0.113.1 ${hq_port:-none}\$" "$W/standin-dns.log")
if [ -n "$hq_port" ] && [ "$hq_seen" = 1 ]; then ok "its first query went through the forwarder, the stand-in seeing its own port for the second alone"; else bad "the held query's socket, port ${hq_port:-unknown}, reached the stand-in $hq_seen times: $(head -c 200 "$W/held.out")"; fi
out=$(R "$NET lookup registry.guard.test 443")
judge_rc $? 2 "with the forwarder down a script's lookup fails, closed"
n0=$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.67:443')
out=$(S "$NET lookup down.guard.test 443")
judge_rc $? 0 "and an agent's lookup goes to the server it asked, and its connection through"
settled
if [ "$(lines_with "$W/guardd.log" 'told of the connection' 'tcp:203.0.113.67:443')" -gt "$n0" ]; then
	if [ "$(lines_with "$W/guardd.log" 'down.guard.test')" = 0 ]; then ok "told without the name it looked up, which no forwarder gave"; else bad "told with a name while the forwarder was down"; fi
else
	bad "no told line for the agent's connection with the forwarder down"
fi
start_dns
if wait_logged "Guard's forwarder of names answers"; then ok "the forwarder started again, guardd-linux says so"; else bad "the forwarder's return not said"; fi
out=$(R "$NET lookup registry.guard.test 443")
judge_rc $? 0 "and a script's lookup and connection go through again"
# An admission's end with the daemon stopped: the stand-in's time to live
# is 2 s and the check's grace 3 s. The script's session is made while the
# daemon runs, since only the daemon makes sessions.
R "sleep 9; $NET tcp 203.0.113.10 443" > "$W/expiry.out" 2>&1 &
expiry=$!
sleep 2
stop_guardd
wait "$expiry"
rc=$?
out=$(cat "$W/expiry.out")
judge_rc "$rc" 1 "with guardd-linux stopped, an admitted address is refused once its time to live and grace are over, the pinned programs judging on"

# ---- failure and cost ----
# Each of these cases starts from maps genuinely its own, not
# ones reused by pin from every case before it in this whole script: a
# map a real admission already put something in, or one a prior case
# already filled towards its own room, would make the next case's own
# count wrong without this, found the hard way (a script's lookup past
# what looked like a full map still went through, since the map a
# restart reused was not the empty one this step's own case meant to
# fill).
stop_dns
stop_guardd
setup_remove_pins

# `attached_cleanly`: whether the network group's own judges attached
# and nothing of this layer's own warnings (the programs not running,
# the way to the forwarder not in place) is in the log since BEFORE,
# the one sign that a group meant to attach actually did; and whether
# guardd-linux started at all, and runs, since one that ended at its options
# leaves no warning either.
attached_cleanly() {
	ac_before=$1
	[ "$(lines_with "$W/guardd.log" 'started in')" -gt "$sg_before" ] && kill -0 "$gpid" 2> /dev/null || return 1
	[ "$(lines_with "$W/guardd.log" 'NOT JUDGED')" = "$(printf '%s' "$ac_before" | cut -d' ' -f1)" ] &&
		[ "$(lines_with "$W/guardd.log" 'NOT IN PLACE')" = "$(printf '%s' "$ac_before" | cut -d' ' -f2)" ]
}
warn_before() { printf '%s %s' "$(lines_with "$W/guardd.log" 'NOT JUDGED')" "$(lines_with "$W/guardd.log" 'NOT IN PLACE')"; }

# --network told, under --enforce: every refusal of this layer alone is
# let through, recorded as one that would have been made, the daemon
# otherwise enforcing every other rule; start_guardd's own
# --network on is fixed, so this is its own start, not an OPTION of it.
# Its control socket is kept (no --no-control) so guard-session's own
# session and refusal count, not just the connection and the decision
# log's record, can be driven for real below.
wb=$(warn_before)
sg_before=$(lines_with "$W/guardd.log" 'started in')
nohup "$D/guardd-linux" --enforce --marks filesystem --default-roots --root "claude_code:path:$D/agent" --run network-check \
	--report-socket "$REPORT_SOCKET" --network-dns-socket "$DNS_SOCKET" --network-dns-account "$DNS_ACCOUNT" \
	--stats-every 5 --network told --network-host npm=registry.guard.test --network-dns-port "$DNS_PORT" < /dev/null >> "$W/guardd.log" 2>&1 &
gpid=$!
sg_i=0
while [ "$(lines_with "$W/guardd.log" 'started in')" = "$sg_before" ] && [ $sg_i -lt 300 ]; do
	sleep 0.1
	sg_i=$((sg_i + 1))
done
if attached_cleanly "$wb"; then ok "guardd-linux started with --network told, the group attached"; else bad "the group did not attach cleanly: $(tail -c 1000 "$W/guardd.log")"; fi
if wait_logged 'control socket at'; then ok "its control socket is up"; else bad "no control socket: $(tail -c 500 "$W/guardd.log")"; fi
out=$(R "$NET tcp 203.0.113.66 443")
judge_rc $? 0 "a script's connection to an unlisted address, under --network told while the daemon enforces, goes through, not refused"
if wait_more 0 '"rule":"R-023"' '"mode":"observe"' '"sent":"allow"' '"would":"deny"'; then
	ok "and its own record takes observe mode's own shape, not a plain refusal's"
else
	bad "no R-023 record with mode observe, sent allow, would deny: $(grep -F '"rule":"R-023"' "$W/guardd.log" | tail -n 1 | cut -c1-300)"
fi
# A name off the script's lists, which --network on refuses above: answered
# and told, and its address admitted to no list, so that the connection is
# told too.
up_before=$(lines_with "$W/guardd.log" "Guard's forwarder of names answers")
start_dns
if wait_more "$up_before" "Guard's forwarder of names answers"; then ok "guard-dns answers under --network told"; else bad "the forwarder's start not said: $(tail -n 3 "$W/dns.log" | tr '\n' ' ')"; fi
would_before=$(lines_with "$W/guardd.log" '"rule":"R-023"' '"would":"deny"' '203.0.113.66')
out=$(R "$NET lookup exfil.guard.test 443")
judge_rc $? 0 "under --network told a script's lookup of exfil.guard.test is answered, and what it names reached"
if wait_logged "told of a session's lookup of exfil.guard.test" 'let through'; then ok "guardd-linux tells it as a lookup let through"; else bad "the lookup is not told: $(grep -F 'lookup' "$W/guardd.log" | tail -n 2 | cut -c1-300 | tr '\n' ' ')"; fi
if grep -q 'let through a lookup of exfil.guard.test' "$W/dns.log"; then ok "and the forwarder says it"; else bad "the forwarder does not say the name let through: $(tail -n 2 "$W/dns.log" | tr '\n' ' ')"; fi
if wait_more "$would_before" '"rule":"R-023"' '"would":"deny"' '203.0.113.66'; then ok "the address it gave is admitted to no list: the script's connection there is recorded as one that would have been refused"; else bad "no new record of the script's connection to 203.0.113.66 after its lookup"; fi
# The forwarder stopped, as for an agent's socket above: neither a socket
# marked while it answered nor a new one is refused its query.
rm -f "$W/dns-down-told"
R "$NET heldquery 203.0.113.53 other.guard.test $W/dns-down-told" > "$W/held-told.out" 2>&1 &
heldq=$!
hq_i=0
while ! grep -q 'first answered' "$W/held-told.out" 2> /dev/null && [ $hq_i -lt 100 ]; do
	sleep 0.1
	hq_i=$((hq_i + 1))
done
down_before=$(lines_with "$W/guardd.log" 'DOES NOT ANSWER' 'would have been refused')
stop_dns
if wait_more "$down_before" 'DOES NOT ANSWER' 'would have been refused'; then ok "the forwarder stopped, guardd-linux says lookups go to the server asked"; else bad "guardd-linux did not say so of the forwarder down: $(grep -F 'DOES NOT ANSWER' "$W/guardd.log" | tail -n 1 | cut -c1-300)"; fi
touch "$W/dns-down-told"
wait "$heldq"
rc=$?
out=$(cat "$W/held-told.out")
judge_rc "$rc" 0 "under --network told a script's socket marked while the forwarder answered sends its next query to the server asked while it is down"
out=$(R "$NET lookup exfil.guard.test 443")
judge_rc $? 0 "and a new socket's lookup of exfil.guard.test is answered while it is down"
# guard-session's own step, through the control socket, does not fail
# on-block here.
# A CI job's step itself, kind ci_step, is never profiled by this layer
# at all, so the command guard-session wraps
# here is not the bare step itself but an install script's own shape
# nested inside it (npm_lifecycle_event set, as R() already uses for a
# plain script session above): that nested script IS judged, by its own
# stricter profile, the same as any install script's own session is
# (model::origin::held_within). Under --network on, this same command
# would be refused outright; under --network told it goes through, and
# must not fail the step on-block, since the connection went through.
# A host test proves net_counts_as_refusal and
# control::Sessions directly, but it
# calls them itself rather than through tell_net's own call site, so
# reverting that call site alone would leave it green; this case is
# what actually proves the call site, end to end, through
# guard-session's own exit code, which is what a real CI step's
# on-block setting reads.
if [ -x "$D/guard-session" ]; then
	out=$("$D/guard-session" --user "$U" --on-block fail -- env npm_lifecycle_event=postinstall sh -c "$NET tcp 203.0.113.66 443" 2>&1)
	gs_rc=$?
	if [ "$gs_rc" = 0 ]; then
		ok "guard-session's own step exits cleanly under --network told: the nested install script's connection went through, and the step is not failed for it"
	else
		bad "guard-session's own step under --network told wrongly failed though the connection went through: exit $gs_rc, $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-500)"
	fi
else
	note "guard-session is not in this build; left out"
fi
stop_guardd
setup_remove_pins
# This is the one case in this whole check that starts guardd-linux with
# its control socket kept (no --no-control, above): /run/guard-linux and
# its steps file are meant to survive an ordinary restart, by design, so
# guardd-linux itself never removes them on a clean stop; this VM run is
# disposable, so this check's own teardown removes them here instead,
# the same way session-check.sh's own cleanup already does for the same
# folder, rather than leaving them for the release check's own closing
# left: to find.
rm -f /run/guard-linux/control.sock /run/guard-linux/steps /run/guard-linux/steps.new \
	/run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new
rmdir /run/guard-linux 2> /dev/null

# --observe with --network on: the look-up --network on
# refuses above is answered and told, as under --network told.
wb=$(warn_before)
sg_before=$(lines_with "$W/guardd.log" 'started in')
nohup "$D/guardd-linux" --observe --marks filesystem --default-roots --root "claude_code:path:$D/agent" --no-control --run network-check \
	--report-socket "$REPORT_SOCKET" --stats-every 5 --network on --network-host npm=registry.guard.test \
	--network-dns-port "$DNS_PORT" --network-dns-socket "$DNS_SOCKET" --network-dns-account "$DNS_ACCOUNT" < /dev/null >> "$W/guardd.log" 2>&1 &
gpid=$!
sg_i=0
while [ "$(lines_with "$W/guardd.log" 'started in')" = "$sg_before" ] && [ $sg_i -lt 300 ]; do
	sleep 0.1
	sg_i=$((sg_i + 1))
done
if attached_cleanly "$wb"; then ok "guardd-linux started in observe mode with --network on, the group attached"; else bad "the group did not attach cleanly in observe mode: $(tail -c 1000 "$W/guardd.log")"; fi
up_before=$(lines_with "$W/guardd.log" "Guard's forwarder of names answers")
start_dns
if wait_more "$up_before" "Guard's forwarder of names answers"; then ok "guard-dns answers in observe mode"; else bad "the forwarder's start not said: $(tail -n 3 "$W/dns.log" | tr '\n' ' ')"; fi
told_before=$(lines_with "$W/guardd.log" "told of a session's lookup of exfil.guard.test" 'let through')
out=$(R "$NET lookup exfil.guard.test 443")
judge_rc $? 0 "in observe mode a script's lookup of exfil.guard.test is answered, and what it names reached"
if wait_more "$told_before" "told of a session's lookup of exfil.guard.test" 'let through'; then ok "and guardd-linux tells it as a lookup let through"; else bad "the lookup is not told in observe mode: $(grep -F 'lookup' "$W/guardd.log" | tail -n 2 | cut -c1-300 | tr '\n' ' ')"; fi
stop_dns
stop_guardd
setup_remove_pins

# The admitted map full (ADMITTED_MAX, 4,096): pre-filled with synthetic
# addresses no session asks for, so the one real admission a script's
# lookup of npm's registry needs has no room. A BPF hash map full on an
# insert of a new key answers E2BIG, "Argument list too long", the
# kernel's own wording for it, not ENOSPC; read correctly rather than
# taken for an unrelated fault (checked directly, the same message with
# maps genuinely empty first and a single admission going through
# clean).
admits=""
tai=0
while [ $tai -lt 4096 ]; do
	tab=$((tai / 256))
	tac=$((tai % 256))
	admits="$admits --test-admit npm=240.1.$tab.$tac"
	tai=$((tai + 1))
done
# shellcheck disable=SC2086
set -- $admits
wb=$(warn_before)
sg_before=$(lines_with "$W/guardd.log" 'started in')
nohup "$D/guardd-linux" --enforce --marks filesystem --default-roots --root "claude_code:path:$D/agent" --no-control --run network-check \
	--report-socket "$REPORT_SOCKET" --stats-every 5 --network on --network-host npm=registry.guard.test \
	--network-dns-port "$DNS_PORT" --network-dns-socket "$DNS_SOCKET" --network-dns-account "$DNS_ACCOUNT" \
	"$@" < /dev/null >> "$W/guardd.log" 2>&1 &
gpid=$!
sg_i=0
while [ "$(lines_with "$W/guardd.log" 'started in')" = "$sg_before" ] && [ $sg_i -lt 300 ]; do
	sleep 0.1
	sg_i=$((sg_i + 1))
done
if attached_cleanly "$wb"; then ok "guardd-linux started with the admitted map pre-filled to 4,096 of its own room, the group attached"; else bad "the 4,096 synthetic admissions alone filled the map before it could attach: $(tail -c 1000 "$W/guardd.log")"; fi
start_dns
if wait_logged "Guard's forwarder of names answers"; then ok "guard-dns answers"; else bad "the forwarder's start not said: $(tail -n 3 "$W/dns.log" | tr '\n' ' ')"; fi
out=$(R "$NET lookup registry.guard.test 443")
rc=$?
if [ "$rc" != 0 ] && printf '%s' "$out" | grep -q -i 'fail'; then ok "with the admitted map full, a script's lookup of a destination not already admitted fails, closed"; else bad "a script's lookup past the full map: exit $rc, $out"; fi
if wait_logged 'THE ADMITTED MAP IS FULL'; then ok "guardd-linux says the admitted map is full, loudly"; else bad "no loud word of the full map: $(tail -c 1500 "$W/guardd.log")"; fi
stop_dns
stop_guardd
setup_remove_pins

# A cheap bound on the group's own added cost, a real measurement's to
# prove precisely, not this: 1,000 connections to
# the listed stand-in, a script's own session, judged and admitted
# already, well under a bound generous enough to catch nothing but a
# gross regression, hundreds of times the cost measured in linux-spike
# (11.2 us a connection, group loaded).
wb=$(warn_before)
start_guardd
if attached_cleanly "$wb"; then ok "guardd-linux started clean for the cost bound, the group attached"; else bad "the group did not attach cleanly before the cost bound: $(tail -c 1000 "$W/guardd.log")"; fi
out=$(R "$NET cost 203.0.113.11 443 1000")
rc=$?
if [ "$rc" = 0 ] && [ "$out" -lt 2000 ] 2> /dev/null; then
	ok "1,000 connections to a listed stand-in, judged and admitted, take $out ms, well under the 2,000 ms bound"
else
	bad "1,000 connections took too long or failed: exit $rc, ${out}ms"
fi
stop_guardd

echo "network-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
