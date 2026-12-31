#!/bin/sh
# The network layer's default on Linux, in the Ubuntu VM linux-spike, as root,
# never on a physical machine: guard-setup.sh install with no network flag
# makes the layer told, with Guard's forwarder of names, and what that does
# and does not do to a session and to the developer.
#
# Each case fails against the installer before the default, which installs
# with the layer off: setup.conf records off, the unit has no --network, no
# forwarder's account or service is made, `guard status` and `guard coverage`
# say the layer is off, and no connection of a session is recorded. The cases
# that count no record (the developer's own flows, an install that stays off)
# also need the counts of their own run to be as they say, so that a run that
# recorded nothing at all is not read as a pass.
#
#   install     with no --network: exit 0, setup.conf records network=told,
#               the unit gives guardd-linux --network told and the forwarder's
#               account, port and socket, guard-dns's account is made and its
#               service active, `guard-setup.sh status` says the layer is
#               told, the forwarder answers and guardd-linux says none of it
#               does not
#   coverage    `guard status` says the layer is told and refuses nothing, and
#               `guard coverage` says Told, not refused (R-023), never
#               Enforced
#   sessions    a stand-in agent's connection to an unlisted address goes
#               through and is told under R-023; a stand-in install script's
#               goes through too, the layer being told, and is recorded as a
#               refusal that would have been made (sent allow, would deny)
#   developer   the developer's own connection to a server of the same
#               address, outside every session, goes through, and no record
#               of R-023 is made of it, the count of R-023 records the same
#               before and after
#   upgrade     an upgrade keeps told; an install with --network off that
#               fails puts the forwarder back; one that does not is off,
#               has no flag in the unit and makes no forwarder; an upgrade
#               from off stays off; an install over a record that names no
#               choice, as an older install left it, is told, and its upgrade
#               is off
#   uninstall   guard-dns's account, service and socket, the unit, the record
#               and the folders are gone, `left: none`
#
# Not here, each by the check that has it: the package's default, in
# deb-check.sh's network_shipped; each agent kind's own provider untold for
# its kind and told for the others, and the cost of the layer on both kernels,
# in network-check.sh; a packet capture of Guard's own traffic.
#
# Benign: stand-in servers on documentation addresses in a network namespace
# of their own inside the VM, one account of the check's own, a copy of dash
# as the stand-in agent; nothing is downloaded, and nothing is deleted by a
# recursive removal but the check's own folder. Each case prints "pass:" or
# "FAIL:", the last line counts them against the floor, the number of the
# cases below.
# Usage, as root: netdefault-check.sh; SRC names the repository, default
# /home/admin/guard-src, with guardd-linux, guard and guard-dns built in
# release.
set -u
SRC=${SRC:-/home/admin/guard-src}
W=/opt/guard-netdefault-check
ACCOUNT=gnetdef
NS=gnetdef
VETH=vgnd0
PEER=vgnd1
LOGD=/var/lib/guard-linux
LOG=$LOGD/decisions.jsonl
CONF=/etc/guard-linux/setup.conf
UNIT=/etc/systemd/system/guardd-linux.service
DNS_UNIT=guard-dns.service
DNS_ACCOUNT=guard-dns
DNS_SOCKET=/run/guard/dns.sock
NETPY=$SRC/scripts/linux/network-check.py
STAND_IN=203.0.113.66
FLOOR=35
pass=0
fail=0

ok() {
	printf 'pass: %s\n' "$1"
	pass=$((pass + 1))
}
bad() {
	printf 'FAIL: %s\n' "$1"
	fail=$((fail + 1))
}
# judge STATUS DESCRIPTION: a pass if the status is 0, else a failure with
# what the case saw.
judge() {
	if [ "$1" = 0 ]; then
		ok "$2"
	else
		bad "$2: $(printf '%s' "${out:-}" | tail -n 3 | tr '\n' ' ')"
	fi
}
finish() {
	echo "netdefault-check: $pass passed, $fail failed, at least $FLOOR wanted"
	[ "$fail" = 0 ] && [ "$pass" -ge "$FLOOR" ]
	exit $?
}
refuse() {
	echo "netdefault-check: $1"
	exit 2
}

# The refusals to run, before anything is made.
[ "$(id -u)" = 0 ] || refuse "run as root"
command -v systemd-detect-virt > /dev/null && systemd-detect-virt --quiet --vm || refuse "this is not a virtual machine, or it cannot be told; run it in the VM linux-spike, never on a physical machine"
systemd-detect-virt --quiet --container && refuse "this is a container, not the virtual machine linux-spike"
if pgrep -x guardd-linux > /dev/null || [ -e /opt/guard ] || [ -e /etc/guard-linux ] || [ -e "$W" ] || getent passwd "$DNS_ACCOUNT" > /dev/null; then
	refuse "a guardd-linux, /opt/guard, /etc/guard-linux, $W or the account $DNS_ACCOUNT is already here; remove it first"
fi
for f in guardd-linux guard guard-dns; do
	[ -x "$SRC/target/release/$f" ] || refuse "build $f first (cargo build --release -p linux-client -p guard)"
done
[ -f "$SRC/packaging/linux/guard-setup.sh" ] || refuse "$SRC/packaging/linux/guard-setup.sh is not here"
[ -f "$NETPY" ] || refuse "$NETPY is not here"
for t in useradd userdel runuser python3 ip systemctl journalctl getent dpkg-query; do
	command -v "$t" > /dev/null || refuse "$t is not here"
done

made_ns=no
made_user=no
sid=""
setup() { sh "$W/bin/guard-setup.sh" "$@" > "$W/last.out" 2>&1; }
cleanup() {
	trap '' INT TERM HUP
	# shellcheck disable=SC2086 # two pids.
	[ -n "$sid" ] && kill $sid 2> /dev/null
	if [ -x /opt/guard/bin/guard-setup ] || [ -e /etc/guard-linux ]; then
		sh "$W/bin/guard-setup.sh" uninstall > "$W/cleanup-uninstall.out" 2>&1
	fi
	[ "$made_ns" = yes ] && {
		ip netns del "$NS" 2> /dev/null
		ip link del "$VETH" 2> /dev/null
	}
	if [ "$made_user" = yes ] && id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
		userdel -r "$ACCOUNT" > /dev/null 2>&1
	fi
	rm -rf "${W:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# The programs, in a folder of root's alone; the account, its agent and
# the namespace of stand-in servers.
install -d -m 0755 -o root -g root "$W" "$W/bin"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$SRC/target/release/guard" "$SRC/target/release/guard-dns" "$SRC/packaging/linux/guard-setup.sh" "$W/bin/"
install -m 0644 -o root -g root "$NETPY" "$W/net.py"
useradd -m -s /bin/sh "$ACCOUNT" || refuse "cannot make $ACCOUNT"
made_user=yes
usermod -p '*' "$ACCOUNT"
H=$(getent passwd "$ACCOUNT" | cut -d: -f6)
AGENT=$H/.local/share/claude/versions/0.0.0-stand-in
runuser -u "$ACCOUNT" -- mkdir -p "$(dirname "$AGENT")"
cp /bin/dash "$AGENT"
chown "$ACCOUNT:$ACCOUNT" "$AGENT"
chmod 0755 "$AGENT"
ip netns add "$NS" && made_ns=yes
ip link add "$VETH" type veth peer name "$PEER"
ip link set "$PEER" netns "$NS"
ip addr add 203.0.113.1/24 dev "$VETH"
ip link set "$VETH" up
ip netns exec "$NS" ip addr add "$STAND_IN/24" dev "$PEER"
ip netns exec "$NS" ip link set "$PEER" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" python3 -I "$W/net.py" serve "$STAND_IN" 443 > "$W/serve.log" 2>&1 &
sid=$!
ip netns exec "$NS" python3 -I "$W/net.py" serve "$STAND_IN" 8443 > "$W/serve-8443.log" 2>&1 &
sid="$sid $!"
sleep 1
as_user() { runuser -u "$ACCOUNT" -- "$@"; }
agent() { as_user "$AGENT" -c "$*"; }
script() { as_user env npm_lifecycle_event=postinstall /bin/sh -c "$*"; }
developer() { as_user /bin/sh -c "$*"; }
# The decision log's lines holding every TEXT, counted, and waited for.
records() {
	rc_n=$(cat "$LOG" 2> /dev/null)
	for rc_t in "$@"; do
		rc_n=$(printf '%s\n' "$rc_n" | grep -F -- "$rc_t")
	done
	if [ -z "$rc_n" ]; then echo 0; else printf '%s\n' "$rc_n" | wc -l | tr -d ' '; fi
}
wait_record() {
	wr_i=0
	while [ "$(records "$@")" = 0 ] && [ "$wr_i" -lt 50 ]; do
		sleep 0.1
		wr_i=$((wr_i + 1))
	done
	[ "$(records "$@")" != 0 ]
}

# ---- the default install ----
setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT"
rc=$?
out=$(tail -n 5 "$W/last.out")
judge "$rc" "install with no --network exits 0"
grep -q '^network=told$' "$CONF"
judge $? "setup.conf records network=told"
grep -q -e '--network told' "$UNIT" && grep -q -e '--network-dns-socket' "$UNIT" && grep -q -e '--network-dns-account guard-dns' "$UNIT"
judge $? "guardd-linux's unit is given --network told and the forwarder's account, port and socket"
getent passwd "$DNS_ACCOUNT" > /dev/null
judge $? "guard-dns's account is made"
systemctl is-active --quiet "$DNS_UNIT" && systemctl is-enabled --quiet "$DNS_UNIT"
judge $? "guard-dns's service is active and enabled"
systemctl is-active --quiet guardd-linux.service
judge $? "guardd-linux is active"
[ -S "$DNS_SOCKET" ]
judge $? "the forwarder's socket is there"
out=$(sh "$W/bin/guard-setup.sh" status 2>&1)
printf '%s\n' "$out" | grep -q 'the network layer: told, agents'"'"' other destinations told'
judge $? "guard-setup.sh status says the network layer is told, agents' other destinations told"
printf '%s\n' "$out" | grep -q 'cut short'
[ $? != 0 ]
judge $? "and says no install was cut short"
printf '%s\n' "$out" | grep -q "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER"
[ $? != 0 ]
judge $? "and guardd-linux does not say its forwarder is silent"
sh "$W/bin/guard-setup.sh" status > /dev/null 2>&1
judge $? "status exits 0"

# ---- guard status and guard coverage ----
out=$("$W/bin/guard" status 2>&1)
printf '%s\n' "$out" | grep -q 'The network layer (R-023): TOLD, not refused'
judge $? "guard status says the network layer is told, not refused"
printf '%s\n' "$out" | grep -q 'redirected to Guard'"'"'s forwarder'
[ $? != 0 ]
judge $? "and not that it enforces"
out=$("$W/bin/guard" coverage 2>&1)
printf '%s\n' "$out" | grep -q 'Told, not refused (R-023)'
judge $? "guard coverage says Told, not refused (R-023)"
printf '%s\n' "$out" | grep -q 'Enforced (R-023)'
[ $? != 0 ]
judge $? "and never Enforced"

# ---- a session's connections, and the developer's ----
before=$(records '"rule":"R-023"')
out=$(agent "python3 -I $W/net.py tcp $STAND_IN 443")
printf '%s\n' "$out" | grep -q '^done'
judge $? "a stand-in agent's connection to an unlisted address goes through"
wait_record '"rule":"R-023"' "tcp:$STAND_IN:443"
judge $? "and is told under R-023, in the decision log"
out=$(script "python3 -I $W/net.py tcp $STAND_IN 443")
printf '%s\n' "$out" | grep -q '^done'
judge $? "a stand-in install script's connection to it goes through, the layer being told"
wait_record '"rule":"R-023"' '"sent":"allow"' '"would":"deny"' "tcp:$STAND_IN:443"
judge $? "and is recorded as a refusal that would have been made: sent allow, would deny"
mid=$(records '"rule":"R-023"')
[ "$mid" -gt "$before" ]
judge $? "the session's connections made records of R-023: $before, then $mid"
out=$(developer "python3 -I $W/net.py tcp $STAND_IN 8443")
printf '%s\n' "$out" | grep -q '^done'
judge $? "the developer's own connection to a server of the same address goes through"
sleep 1.5
[ "$(records "tcp:$STAND_IN:8443")" = 0 ] && [ "$(records '"rule":"R-023"')" = "$mid" ]
judge $? "and leaves no record, the count of R-023's records as it was: $mid"

# ---- upgrade, --network off, an older record ----
setup upgrade --programs "$W/bin"
rc=$?
out=$(tail -n 3 "$W/last.out")
judge "$rc" "an upgrade exits 0"
grep -q '^network=told$' "$CONF" && grep -q -e '--network told' "$UNIT"
judge $? "and keeps told: the record and the unit"
# The same programs, but for a guardd-linux that answers --help and never starts.
install -d -m 0755 -o root -g root "$W/ends"
cp -p "$W/bin/"* "$W/ends/"
cat > "$W/ends/guardd-linux" << STAND_IN_DAEMON
#!/bin/sh
case "\$*" in
--help) exec $W/bin/guardd-linux --help ;;
esac
exit 1
STAND_IN_DAEMON
cp "$CONF" "$W/told.conf"
setup install --programs "$W/ends" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network off
rc=$?
out=$(tail -n 6 "$W/last.out")
[ "$rc" = 1 ] && grep -q "the Guard that ran before is put back, and runs" "$W/last.out" && cmp -s "$W/told.conf" "$CONF" && grep -q -e '--network told' "$UNIT"
judge $? "an install with --network off that fails: exit 1, the record and the unit as they were"
getent passwd "$DNS_ACCOUNT" > /dev/null && systemctl is-active --quiet "$DNS_UNIT" && systemctl is-enabled --quiet "$DNS_UNIT"
judge $? "and the forwarder runs again, with its account"
setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network off
rc=$?
out=$(tail -n 3 "$W/last.out")
judge "$rc" "an install with --network off exits 0"
grep -q '^network=off$' "$CONF" && ! grep -q -e '--network' "$UNIT"
judge $? "and records off, the unit with no --network"
! getent passwd "$DNS_ACCOUNT" > /dev/null && ! systemctl is-active --quiet "$DNS_UNIT" && [ ! -e "$DNS_SOCKET" ]
judge $? "and the forwarder's account, service and socket are gone"
setup upgrade --programs "$W/bin"
grep -q '^network=off$' "$CONF" && ! grep -q -e '--network' "$UNIT" && ! getent passwd "$DNS_ACCOUNT" > /dev/null
judge $? "an upgrade from off stays off"
sed '/^network/d' "$CONF" > "$W/old.conf"
cat "$W/old.conf" > "$CONF"
setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT"
grep -q '^network=told$' "$CONF"
judge $? "an install over a record that names no choice is told"
sed '/^network/d' "$CONF" > "$W/old.conf"
cat "$W/old.conf" > "$CONF"
setup upgrade --programs "$W/bin"
grep -q '^network=off$' "$CONF" && ! grep -q -e '--network' "$UNIT"
judge $? "and an upgrade over such a record is off"

# ---- uninstall ----
setup uninstall
rc=$?
out=$(tail -n 5 "$W/last.out")
judge "$rc" "uninstall exits 0"
grep -q '^guard-setup: left: none' "$W/last.out"
judge $? "and says left: none"
! getent passwd "$DNS_ACCOUNT" > /dev/null && [ ! -e "/etc/systemd/system/$DNS_UNIT" ] && [ ! -e "$DNS_SOCKET" ] && [ ! -e /etc/guard-linux ] && [ ! -e /opt/guard ]
judge $? "guard-dns's account, unit and socket, the record and Guard's folder are gone"
finish
