#!/bin/sh
# Probes P1 and P2: the
# chain of processes from systemd to a remote login's programs on Ubuntu
# 24.04's OpenSSH 9.6p1, recorded, and the process events connector's
# change of user IDs as guardd-linux's subscription receives it. Runs as
# root inside the Ubuntu VM linux-spike, never on a physical machine, with
# no Guard daemon running and no tracer on anything: it reads ps, /proc and
# ss at each stage, and connector-probe.py reads the connector. Benign by
# construction: three disposable accounts it makes and deletes, logging in
# over loopback with a key made for the probe alone, each running sleep;
# forwards to the discard port on loopback; an SSH agent of its own holding
# no key. It adds a file to /etc/ssh/sshd_config.d for ForceCommand and
# internal-sftp, checked with sshd -t, and removes it, reloading sshd each
# time. Everything it finds goes to standard output; it judges nothing.
#
# Usage, in the guest as root: sh remote-chain.sh SRC
set -u
SRC=${1:-/home/admin/guard-src}
W=/tmp/guard-chain-work
CONF=/etc/ssh/sshd_config.d/zz-guard-chain-probe.conf
ACCOUNTS="gchain gchainfc gchainsf"

clean() {
	[ -n "${probe:-}" ] && kill "$probe" 2> /dev/null
	[ -n "${agent:-}" ] && kill "$agent" 2> /dev/null
	for u in $ACCOUNTS; do
		id "$u" > /dev/null 2>&1 || continue
		loginctl terminate-user "$u" 2> /dev/null
		pkill -u "$u" 2> /dev/null
		sleep 1
		pkill -9 -u "$u" 2> /dev/null
		userdel -r "$u" > /dev/null 2>&1
	done
	if [ -f "$CONF" ]; then
		rm -f "$CONF"
		sshd -t && systemctl reload ssh.service
	fi
	rm -rf "$W"
}
trap clean EXIT
# dash runs no EXIT trap on a signal it does not trap.
trap 'exit 130' INT TERM HUP

# The sshd processes below the listener, each with its parent, account,
# arguments and the user IDs its status gives.
tree() {
	echo "-- $1"
	listener=$(ss -ltnpH "sport = :22" | grep -o '"sshd",pid=[0-9]*' | head -n 1 | sed 's/.*pid=//')
	ps -eo pid=,ppid=,user=,args= --forest | awk -v l="$listener" '
		{ pid[NR]=$1; ppid[NR]=$2; line[NR]=$0 }
		END {
			keep[l]=1
			for (pass = 0; pass < 8; pass++) for (i = 1; i <= NR; i++) if (keep[ppid[i]]) keep[pid[i]]=1
			for (i = 1; i <= NR; i++) if (keep[pid[i]]) print line[i]
		}'
	# Only the processes kept: an awk array names every key it is asked
	# for, so the test is of the value.
	for p in $(ps -eo pid=,ppid= | awk -v l="$listener" '{ pp[$1]=$2 } END { keep[l]=1; for (k = 0; k < 8; k++) for (q in pp) if (keep[pp[q]]) keep[q]=1; for (q in keep) if (keep[q]) print q }' | sort -n); do
		echo "   $p: $(grep -E '^(Uid|Gid):' "/proc/$p/status" 2> /dev/null | tr -s '\t' ' ' | tr '\n' ' ')cgroup $(sed -n 's/^0:://p' "/proc/$p/cgroup" 2> /dev/null)"
	done
	echo "   listening: $(ss -ltnpH 2> /dev/null | grep -e sshd -e '"ssh"' | tr -s ' ' | tr '\n' ';')"
	echo "   unix: $(ss -lxpH 2> /dev/null | grep -e sshd | tr -s ' ' | tr '\n' ';')"
	echo "   logind: $(loginctl list-sessions --no-legend 2> /dev/null | tr -s ' ' | tr '\n' ';')"
}

echo "== OpenSSH and systemd"
dpkg-query -W -f='${Package} ${Version}\n' openssh-server systemd 2>&1
echo "ssh.socket $(systemctl is-active ssh.socket), ssh.service $(systemctl is-active ssh.service)"
systemctl cat ssh.socket 2>&1 | grep -E '^(ListenStream|Accept|BindIPv6Only)=' | tr '\n' ' '
echo
ss -ltnpH "sport = :22"
echo "pid 1: $(readlink /proc/1/exe)"

clean
install -d -m 0700 -o root -g root "$W"
for u in $ACCOUNTS; do
	useradd -m -s /bin/bash "$u" || exit 1
done
ssh-keygen -q -t ed25519 -N '' -C guard-chain-probe -f "$W/key" < /dev/null
for u in $ACCOUNTS; do
	install -d -m 0700 -o "$u" -g "$u" "/home/$u/.ssh"
	install -m 0600 -o "$u" -g "$u" "$W/key.pub" "/home/$u/.ssh/authorized_keys"
done
cat > "$CONF" << 'EOF'
# The chain probe's, removed at its end.
Match User gchainfc
	ForceCommand /bin/sleep 4
Match User gchainsf
	ForceCommand internal-sftp
EOF
if sshd -t; then
	systemctl reload ssh.service
	echo "sshd -t passed with the probe's file; ssh.service reloaded"
else
	echo "sshd -t refused the probe's file, so ForceCommand and internal-sftp are not probed"
	rm -f "$CONF"
fi
sleep 1
listener=$(ss -ltnpH "sport = :22" | grep -o '"sshd",pid=[0-9]*' | head -n 1 | sed 's/.*pid=//')
echo "listener: $listener, $(tr '\0' ' ' < "/proc/$listener/cmdline")"
python3 -I "$SRC/scripts/linux/connector-probe.py" "$listener" "$W/connector.txt" > "$W/probe.out" 2>&1 &
probe=$!
i=0
while [ $i -lt 50 ] && ! grep -q subscribed "$W/probe.out" 2> /dev/null; do
	sleep 0.1
	i=$((i + 1))
done
tree "before any login"
O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes -i $W/key"

echo "== a login shell, with a terminal"
# shellcheck disable=SC2086
printf 'sleep 4\nexit\n' | ssh -tt $O gchain@127.0.0.1 > "$W/shell.out" 2>&1 &
s=$!
sleep 2
tree "a login shell, held"
wait "$s"

echo "== a command"
# shellcheck disable=SC2086
ssh $O gchain@127.0.0.1 'sleep 4' < /dev/null > /dev/null 2>&1 &
s=$!
sleep 2
tree "a command, held"
wait "$s"

if [ -f "$CONF" ]; then
	echo "== ForceCommand"
	# shellcheck disable=SC2086
	ssh $O gchainfc@127.0.0.1 'echo asked for' < /dev/null > "$W/fc.out" 2>&1 &
	s=$!
	sleep 2
	tree "ForceCommand /bin/sleep 4, held"
	wait "$s"
	echo "what the login printed: $(cat "$W/fc.out")"

	echo "== internal-sftp"
	printf 'pwd\n!sleep 4\nbye\n' > "$W/batch"
	# shellcheck disable=SC2086
	sftp $O -b "$W/batch" gchainsf@127.0.0.1 < /dev/null > /dev/null 2>&1 &
	s=$!
	sleep 2
	tree "internal-sftp, held"
	wait "$s"
fi

echo "== sftp-server"
printf 'pwd\n!sleep 4\nbye\n' > "$W/batch"
# shellcheck disable=SC2086
sftp $O -b "$W/batch" gchain@127.0.0.1 < /dev/null > /dev/null 2>&1 &
s=$!
sleep 2
tree "sftp-server, held"
wait "$s"

echo "== forwards: -L, -R and -A"
ssh-agent -a "$W/agent.sock" > "$W/agent.env" 2>&1
agent=$(sed -n 's/^SSH_AGENT_PID=\([0-9]*\);.*/\1/p' "$W/agent.env")
# shellcheck disable=SC2086
SSH_AUTH_SOCK=$W/agent.sock ssh -A -L 18601:127.0.0.1:9 -R 18602:127.0.0.1:9 $O gchain@127.0.0.1 'sleep 4' < /dev/null > /dev/null 2>&1 &
s=$!
sleep 2
tree "-L 18601, -R 18602 and -A, held"
echo "   port 18601: $(ss -ltnpH 'sport = :18601' | tr -s ' ')"
echo "   port 18602: $(ss -ltnpH 'sport = :18602' | tr -s ' ')"
echo "   agents forwarded in: $(ls -d /tmp/ssh-*/agent.* 2> /dev/null | tr '\n' ' ')"
wait "$s"

sleep 1
kill "$probe"
wait "$probe" 2> /dev/null
probe=""
echo "== P2: the connector, as guardd-linux subscribes, for the processes below the listener"
cat "$W/probe.out"
echo "events: $(grep -c -v '^==' "$W/connector.txt" 2> /dev/null)"
grep -E ' (uid|exec) ' "$W/connector.txt"
sed -n '/^== intervals/,$p' "$W/connector.txt"
echo "== done"
