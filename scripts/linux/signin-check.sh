#!/bin/sh
# The SSH new-host tell on Linux (R-039), in the Ubuntu VM linux-spike, as
# root, never on a physical machine. A stand-in agent session (a copy of dash
# that guardd-linux takes for Claude Code's root) signs in through Guard's
# proxy to stand-in SSH servers, each a private sshd on 127.0.0.1 with a host
# key of its own outside /etc/ssh, and what guardd-linux told of it is read
# from its decision log. The fingerprint each server's key has is the one
# ssh-keygen -lf prints for it, never one Guard made.
#
# Layout, as an install has it: the decision log, guardd-linux's own log and
# the record of signed-in hosts are in /var/lib/guard-linux, which
# guardd-linux makes root's alone; everything an account other than root must
# enter, run or read (the programs, the stand-in session's shell, the servers'
# files) is in $W, which is not. Each case fails against a build with no tell
# in it: no sign-in is told at all, so every case that counts a record fails,
# and the cases that count none (never refused, never charged, nothing outside
# every session) pass for want of a record, which is why each of those also
# needs the told counts of its own run to be as it says.
#
#   first       the first sign-in to server A is told once under R-039, in
#               the session, naming A's fingerprint, the pid and file of the
#               ssh that signed in (the pidfd the proxy kept), and what ssh
#               was given to reach
#   again       two sign-ins to A in a second session: neither is told as
#               new, and the session is told of its first
#   second      a sign-in to server B, another key, is told
#   developer   the developer's own sign-in to a server never seen is not
#               told, and nothing is recorded outside every session
#   flood       nine new hosts in one session in an hour: eight told, one
#               line for the rest, the ninth host not told one by one
#   file        the record is root's, mode 600, one line for each host told,
#               naming A's fingerprint
#   unreadable  a session reads, appends to and makes a file beside the
#               record by none, and nor does the proxy's account: each exits
#               nonzero, says Permission denied or Operation not permitted
#               and shows none of the record
#   never       no record of R-039 is a refusal, none charged the tripwire,
#               none outside a session
#   strangers   the answer socket gives an account that is no proxy's no
#               answer, and a sign-in it sends is neither told nor recorded
#   hold        with every question to guardd-linux held 3 s, a session's
#               first signature is held up by no more than 2.5 s beyond that
#   restart     after guardd-linux restarts, A is not told as new again; after the
#               record is removed and guardd-linux restarts, it is, once
#   stalled     the keys' agent, a stand-in that writes down what reaches it
#               (keys-agent-standin.py), is stopped by SIGSTOP while a
#               session's ssh asks it, another session's after it, and the
#               developer's ssh-add: each session's ssh is told it failed in
#               about 30 s, the second's request never reaches the agent, nor
#               does that of a third whose ssh is ended while it waits, the
#               developer's is passed on at once, and all work again once the
#               agent goes on
#   full        a session holds all 64 connections it may, the agent keeping
#               the first of their requests and having no other, and the developer's ssh-add is
#               answered meanwhile; a session signs in again after it
#
# The last two judge the proxy and tell nothing of R-039. The agent is always
# let go on again, by the clean-up if nothing sooner.
#
# Each case prints "pass:" or "FAIL:"; the last line counts them against the
# floor, the number of cases below. Usage, as root: signin-check.sh; SRC names
# the repository, default /home/admin/guard-src, with guardd-linux and
# guard-ssh-agent built in release.
set -u
SRC=${SRC:-/home/admin/guard-src}
W=/opt/guard-signin-check
LOGD=/var/lib/guard-linux
ACCOUNT=gsign
ASK=/run/guard-linux-agent/ask.sock
LOG=$LOGD/decisions.jsonl
GUARDD_LOG=$LOGD/guardd.log
RECORD=$LOGD/signed-hosts
UNIT=guard-signin-proxy
QUERY=$SRC/scripts/signin-query.py
PINS=/sys/fs/bpf/guard-linux
BASE_PORT=2301
# The servers: A and B, one the developer signs in to alone, nine for the
# flood.
HOSTS="a b dev c1 c2 c3 c4 c5 c6 c7 c8 c9"
FLOOR=39
STANDIN=$SRC/scripts/linux/keys-agent-standin.py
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
		bad "$2: $(printf '%s' "${out:-}" | tail -n 3 | tr '\n' ' ') $(tail -n 2 "$W/err.txt" 2> /dev/null | tr '\n' ' ')"
	fi
}
# finish: the count against the floor, and the exit.
finish() {
	echo "signin-check: $pass passed, $fail failed, at least $FLOOR wanted"
	[ "$fail" = 0 ] && [ "$pass" -ge "$FLOOR" ]
	exit $?
}

# The refusals to run: not as root, not in a virtual machine, a Guard already
# here, the programs not built, a tool missing. Nothing is made before them.
refuse() {
	echo "signin-check: $1"
	exit 2
}
[ "$(id -u)" = 0 ] || refuse "run as root"
command -v systemd-detect-virt > /dev/null && systemd-detect-virt --quiet --vm || refuse "this is not a virtual machine, or it cannot be told; run it in the VM linux-spike, never on a physical machine"
systemd-detect-virt --quiet --container && refuse "this is a container, not the virtual machine linux-spike"
if pgrep -x guardd-linux > /dev/null || [ -e /opt/guard ] || [ -e /etc/guard-linux ] || [ -e "$LOG" ] || [ -e "$RECORD" ] || [ -e "$W" ] || [ -e "$PINS" ]; then
	refuse "a guardd-linux, /opt/guard, /etc/guard-linux, a decision log, a record of signed-in hosts, $PINS or $W is already here; remove it first"
fi
for f in guardd-linux guard-ssh-agent; do
	[ -x "$SRC/target/release/$f" ] || refuse "build $f first (cargo build --release -p linux-client)"
done
[ -f "$QUERY" ] || refuse "$QUERY is not here"
[ -f "$STANDIN" ] || refuse "$STANDIN is not here"
[ -f "$SRC/scripts/linux/daemon-check.sh" ] || refuse "$SRC/scripts/linux/daemon-check.sh is not here"
for t in useradd userdel runuser ssh ssh-keygen ssh-add ssh-agent python3 setpriv ss systemd-run systemctl sha256sum date ps pgrep timeout; do
	command -v "$t" > /dev/null || refuse "$t is not here"
done
[ -x /usr/sbin/sshd ] || refuse "sshd is not installed in this VM, and nothing is downloaded"

gpid=""
stopped=""
made_dir=no
made_sshd=no
alive() {
	case $(ps -o stat= -p "$1" 2> /dev/null) in
	"" | Z*) return 1 ;;
	esac
	return 0
}
# Stops guardd-linux and waits for it to end, ten seconds at most.
stop_guardd() {
	[ -n "$gpid" ] || return 0
	kill -TERM "$gpid" 2> /dev/null
	s_i=0
	while alive "$gpid" && [ $s_i -lt 100 ]; do
		sleep 0.1
		s_i=$((s_i + 1))
	done
	kill -KILL "$gpid" 2> /dev/null
	wait "$gpid" 2> /dev/null
	gpid=""
	rm -f "$ASK"
}
cleanup() {
	trap '' INT TERM HUP
	[ -n "$stopped" ] && kill -CONT "$stopped" 2> /dev/null
	stop_guardd
	systemctl stop "$UNIT.service" 2> /dev/null
	systemctl reset-failed "$UNIT.service" 2> /dev/null
	for h in $HOSTS; do
		[ -f "$W/sshd-$h.pid" ] && kill "$(cat "$W/sshd-$h.pid")" 2> /dev/null
	done
	if id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
		pkill -KILL -u "$ACCOUNT" 2> /dev/null
		sleep 1
		userdel -r "$ACCOUNT" > /dev/null 2>&1 || echo "signin-check: $ACCOUNT could not be removed"
	fi
	if [ -n "${proxy_account:-}" ] && id "$proxy_account" > /dev/null 2>&1; then
		userdel "$proxy_account" > /dev/null 2>&1
		getent group "$proxy_account" > /dev/null && groupdel "$proxy_account" > /dev/null 2>&1
	fi
	# What guardd-linux leaves with no daemon: the pins of its BPF programs,
	# which go on refusing, and its cgroup hierarchy.
	for pin in "$PINS"/link-* "$PINS"/map-*; do
		[ -e "$pin" ] || [ -L "$pin" ] || continue
		rm -f -- "$pin"
	done
	rmdir "$PINS" 2> /dev/null
	env SRC="$SRC" sh "$SRC/scripts/linux/daemon-check.sh" release > /dev/null 2>&1
	rm -f "$LOG" "$LOG.1" "$LOG.2" "$LOG.3" "$LOG.4" "$LOG.5" "$GUARDD_LOG" "$RECORD" "$RECORD.new"
	[ "$made_dir" = yes ] && rmdir "$LOGD" 2> /dev/null
	rmdir /run/guard-linux-agent 2> /dev/null
	[ "$made_sshd" = yes ] && rmdir /run/sshd 2> /dev/null
	rm -rf "${W:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# The log's folder is the installer's; made here only where it is not, as
# root's alone, and removed again if it was made here.
[ -d "$LOGD" ] || {
	install -d -m 0700 -o root -g root "$LOGD"
	made_dir=yes
}
install -d -m 0755 -o root -g root "$W" "$W/bin"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$SRC/target/release/guard-ssh-agent" "$W/bin/"
cp /bin/dash "$W/agent"
chmod 0755 "$W/agent"
useradd -m -s /bin/sh "$ACCOUNT" || refuse "cannot make $ACCOUNT"
# A locked password keeps sshd from signing the account in at all; a star is
# no password, but not locked.
usermod -p '*' "$ACCOUNT"
uid=$(id -u "$ACCOUNT")
H=$(getent passwd "$ACCOUNT" | cut -d: -f6)
proxy_account=guard-ssh-$uid
useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "Guard's SSH agent for uid $uid" "$proxy_account" || refuse "cannot make $proxy_account"
asock=/run/guard-ssh-$uid/agent.sock
SSH_OPTS="-n -T -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR"

# A stand-in server for each host: a private sshd, a host key of its own,
# running a fixed command.
[ -d /run/sshd ] || {
	mkdir -p /run/sshd
	made_sshd=yes
}
ssh-keygen -q -t ed25519 -N '' -C guard-signin -f "$W/id" < /dev/null > /dev/null 2>&1
cp "$W/id.pub" "$W/authorized_keys"
chmod 0644 "$W/authorized_keys"
printf '#!/bin/sh\necho signed-in\n' > "$W/forced.sh"
chmod 0755 "$W/forced.sh"
printf 'import socket, sys\npath, line = sys.argv[1], sys.argv[2]\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\ns.settimeout(5)\ntry:\n    s.connect(path)\n    s.sendall((line + "\\n").encode())\n    d = s.recv(100)\n    print("answer:" + d.decode("ascii", "replace").strip())\nexcept OSError as e:\n    print("error:" + (e.strerror or str(e)))\n' > "$W/stranger.py"
chmod 0644 "$W/stranger.py"
port=$BASE_PORT
for h in $HOSTS; do
	ssh-keygen -q -t ed25519 -N '' -C "guard-signin-$h" -f "$W/host-$h" < /dev/null > /dev/null 2>&1
	printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/host-%s\nPidFile %s/sshd-%s.pid\nAuthorizedKeysFile %s/authorized_keys\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM yes\nAllowUsers %s\nForceCommand %s/forced.sh\n' \
		"$port" "$W" "$h" "$W" "$h" "$W" "$ACCOUNT" "$W" > "$W/sshd-$h.conf"
	/usr/sbin/sshd -t -f "$W/sshd-$h.conf" && /usr/sbin/sshd -f "$W/sshd-$h.conf" || refuse "the stand-in server $h did not start"
	port=$((port + 1))
done
port_of() {
	n=$BASE_PORT
	for h in $HOSTS; do
		[ "$h" = "$1" ] && {
			echo "$n"
			return
		}
		n=$((n + 1))
	done
}
# The fingerprint of a server's host key, as ssh-keygen prints it, without
# the SHA256: before it.
fp_of() { ssh-keygen -lf "$W/host-$1.pub" | cut -d' ' -f2 | sed 's/^SHA256://'; }
# How many of R-039 the log holds for a question: told FP, summaries, all,
# refused, charged, outside, hosts.
q() { python3 -I "$QUERY" "$@" "$LOG" 2> /dev/null; }
told() { python3 -I "$QUERY" told "$LOG" "$(fp_of "$1")" 2> /dev/null; }
known() { python3 -I "$QUERY" known "$LOG" "$(fp_of "$1")" 2> /dev/null; }
# wait_told HOST N: HOST's fingerprint is told N times within 5 s.
wait_told() {
	w_i=0
	while [ "$(told "$1")" != "$2" ] && [ $w_i -lt 50 ]; do
		sleep 0.1
		w_i=$((w_i + 1))
	done
	[ "$(told "$1")" = "$2" ]
}

# guardd-linux with the stand-in agent's root, the proxy's account named and
# ssh recorded by its file, the decision log in its own folder; any argument
# is given to it too.
start_guardd() {
	ssh_file=$(readlink -e /usr/bin/ssh)
	spec="ssh:file:$ssh_file:sha256:$(sha256sum "$ssh_file" | cut -d' ' -f1)"
	nohup "$W/bin/guardd-linux" --enforce --marks filesystem --default-roots --root "claude_code:path:$W/agent" --no-control --outside off --run signin-check \
		--decision-log "$LOG" --agent-socket "$ASK" --agent-proxy "$proxy_account:$uid" --agent-client "$spec" "$@" < /dev/null >> "$GUARDD_LOG" 2>&1 &
	gpid=$!
	s_i=0
	while [ ! -S "$ASK" ] && [ $s_i -lt 100 ]; do
		sleep 0.1
		s_i=$((s_i + 1))
	done
}

start_guardd
[ -n "$gpid" ] && alive "$gpid"
out=$(tail -n 3 "$GUARDD_LOG" 2> /dev/null)
judge $? "guardd-linux runs with the proxy's account named"
[ "$fail" = 0 ] || finish
# The proxy, as the account it was named for, in a transient unit; any argument
# is given to it too.
start_proxy() {
	systemd-run --quiet --collect --unit="$UNIT" -p User="$proxy_account" -p Group="$proxy_account" -p RuntimeDirectory="guard-ssh-$uid" -p RuntimeDirectoryMode=0755 -p UMask=0077 -p NoNewPrivileges=yes \
		"$W/bin/guard-ssh-agent" --for "$uid" --dir "/run/guard-ssh-$uid" --ask "$ASK" "$@"
	s_i=0
	while [ ! -S "$asock" ] && [ $s_i -lt 250 ]; do
		sleep 0.02
		s_i=$((s_i + 1))
	done
}
start_proxy
[ -S "$asock" ]
out=$(journalctl -q --no-pager -o cat -u "$UNIT" | tail -n 3)
judge $? "the proxy listens at $asock"
[ "$fail" = 0 ] || finish
# What a session and the developer run, stdout alone judged, stderr kept in a
# file; the same with both together, for the refusals.
OWN() { runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$asock" HOME="$H" PATH=/usr/bin:/bin "$@" < /dev/null 2> "$W/err.txt"; }
SESS() { runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$asock" HOME="$H" PATH=/usr/bin:/bin "$W/agent" -c "$1" < /dev/null 2> "$W/err.txt"; }
SESS_BOTH() { runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$asock" HOME="$H" PATH=/usr/bin:/bin "$W/agent" -c "$1" < /dev/null 2>&1; }
# refusal COMMAND...: it exits nonzero, says Permission denied or Operation
# not permitted, and shows none of the record.
refusal() {
	out=$("$@" 2>&1)
	r_rc=$?
	[ "$r_rc" -ne 0 ] && printf '%s' "$out" | grep -q -E 'Permission denied|Operation not permitted' && ! printf '%s' "$out" | grep -q -F -e "$(fp_of a)" -e "$(fp_of b)"
}
load_key() {
	install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$W/id" "$H/id_standin"
	OWN ssh-add "$H/id_standin" > /dev/null
	rm -f "$H/id_standin"
}
load_key

echo "== first"
out=$(SESS "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1 & echo \$! > $H/ssh.pid; wait")
[ "$out" = signed-in ]
judge $? "a session's ssh signs in to server A through the proxy"
wait_told a 1
judge $? "and is told once under R-039, naming A's fingerprint $(fp_of a)"
out=$(python3 -I "$QUERY" actor "$LOG" "$(fp_of a)")
[ "$out" = "$(cat "$H/ssh.pid") $(readlink -e /usr/bin/ssh)" ]
judge $? "the record names the ssh that signed in, its pid and its file, as the pidfd the proxy kept gave them"
out=$(python3 -I "$QUERY" hint "$LOG" "$(fp_of a)")
[ "$out" = "$ACCOUNT@127.0.0.1" ]
judge $? "with what ssh was given to reach, $ACCOUNT@127.0.0.1, as the record's second argument"
out="$(q hosts) $(q all)"
[ "$out" = "1 1" ]
judge $? "and that is the one record of R-039 there is"

echo "== again"
out=$(SESS "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1; ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1")
[ "$out" = "signed-in
signed-in" ]
judge $? "two sign-ins to A in a second session work"
sleep 1.5
out="$(told a) $(known a)"
[ "$out" = "1 1" ]
judge $? "A is told as new once for the account, and as known once for this session, not for each sign-in ($out)"

echo "== second"
out=$(SESS "ssh $SSH_OPTS -p $(port_of b) $ACCOUNT@127.0.0.1")
[ "$out" = signed-in ] && wait_told b 1
judge $? "a sign-in to server B, another key, is told once, naming B's fingerprint $(fp_of b)"

echo "== developer"
before=$(q all)
out=$(OWN ssh $SSH_OPTS -p "$(port_of dev)" "$ACCOUNT@127.0.0.1")
[ "$out" = signed-in ]
judge $? "the developer's own ssh signs in to server DEV through the proxy, as it always did"
sleep 1.5
out="$(told dev) $(q all) $(q outside)"
[ "$out" = "0 $before 0" ]
judge $? "and is not told, and nothing outside every session is recorded"

echo "== flood"
flood=""
for h in c1 c2 c3 c4 c5 c6 c7 c8 c9; do
	flood="$flood ssh $SSH_OPTS -p $(port_of "$h") $ACCOUNT@127.0.0.1 > /dev/null;"
done
SESS "$flood" > /dev/null
sleep 2
n=0
for h in c1 c2 c3 c4 c5 c6 c7 c8 c9; do n=$((n + $(told "$h"))); done
out="$n $(q summaries)"
[ "$out" = "8 1" ]
judge $? "nine new hosts from one session in an hour: eight told and one line for the rest ($out)"
out=$(q hosts)
[ "$out" = 10 ]
judge $? "ten host keys told in all: A, B and eight of the nine, the ninth neither told nor recorded"

echo "== file"
out=$(stat -c '%U %a' "$RECORD" 2> /dev/null)
[ "$out" = "root 600" ]
judge $? "the record of signed-in hosts is root's, mode 600"
out=$(wc -l < "$RECORD" 2> /dev/null | tr -d ' ')
[ "$out" = 10 ] && grep -q -F -- "$(fp_of a)" "$RECORD" && grep -q -F -- "$(fp_of b)" "$RECORD"
judge $? "it holds one line for each of the ten hosts told, A's and B's among them, and none for the ninth"
! grep -q -F -- "$(fp_of dev)" "$RECORD"
judge $? "nor one of the developer's own sign-in"

echo "== unreadable"
refusal SESS_BOTH "cat $RECORD"
judge $? "a session cannot read the record"
refusal SESS_BOTH "echo x >> $RECORD"
judge $? "nor append to it"
refusal SESS_BOTH "echo x > $RECORD.new"
judge $? "nor make the file it is written by"
refusal runuser -u "$proxy_account" -- cat "$RECORD"
judge $? "nor can the proxy's own account read it"

echo "== never"
out="$(q refused) $(q charged) $(q outside) $(q all)"
set -- $out
[ "$1" = 0 ] && [ "$2" = 0 ] && [ "$3" = 0 ] && [ "$4" -ge 10 ]
judge $? "R-039 refused nothing, charged no tripwire and named no process outside a session, over $4 records"

echo "== strangers"
before=$(q all)
out=$(OWN python3 "$W/stranger.py" "$ASK" "signin 1 $(fp_of c9)")
case $out in *recorded*) false ;; *) true ;; esac
judge $? "an account that is no proxy's is given no answer by the answer socket ($out)"
sleep 1
out="$(q all) $(told c9)"
[ "$out" = "$before 0" ]
judge $? "and the sign-in it sent is neither told nor recorded"

echo "== hold"
stop_guardd
start_guardd --test-agent-hold 3000
t0=$(date +%s%N)
out=$(SESS "ssh $SSH_OPTS -p $(port_of dev) $ACCOUNT@127.0.0.1")
t1=$(date +%s%N)
ms=$(((t1 - t0) / 1000000))
[ "$out" = signed-in ] && [ "$ms" -ge 3000 ] && [ "$ms" -le 7000 ]
judge $? "with every question to guardd-linux held 3 s, a session's sign-in took $ms ms: its first signature waited no more than 2.5 s beyond the first question's hold (3000 to 7000)"
stop_guardd

echo "== restart"
start_guardd
out=$(SESS "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1")
sleep 1.5
[ "$out" = signed-in ] && [ "$(told a)" = 1 ]
judge $? "after guardd-linux restarts, A is not told as new again, the record being read at its start"
stop_guardd
rm -f "$RECORD"
start_guardd
out=$(SESS "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1")
[ "$out" = signed-in ] && wait_told a 2
judge $? "with the record removed and guardd-linux restarted, A is told again, once"

# What runs beside the script: begin NAME COMMAND... runs it as the
# developer's account, 90 s at most, and leaves what it printed, its exit and
# its milliseconds in $W/NAME.out, .err, .rc and .ms, the last written last.
begin() {
	b_name=$1
	shift
	rm -f "$W/$b_name.ms"
	(
		b_t0=$(date +%s%N)
		timeout -k 5 90 runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$asock" HOME="$H" PATH=/usr/bin:/bin "$@" < /dev/null > "$W/$b_name.out" 2> "$W/$b_name.err"
		echo $? > "$W/$b_name.rc"
		b_t1=$(date +%s%N)
		echo $(((b_t1 - b_t0) / 1000000)) > "$W/$b_name.ms.new"
		mv "$W/$b_name.ms.new" "$W/$b_name.ms"
	) &
}
# ended NAME SECONDS: it ends within SECONDS; out is then its exit, its
# milliseconds and the last it said.
ended() {
	e_i=0
	while [ ! -e "$W/$1.ms" ] && [ $e_i -lt $(($2 * 10)) ]; do
		sleep 0.1
		e_i=$((e_i + 1))
	done
	out="$1 has not ended after $2 s"
	[ -e "$W/$1.ms" ] || return 1
	rc=$(cat "$W/$1.rc")
	ms=$(cat "$W/$1.ms")
	out="$1: exit $rc after $ms ms, $(cat "$W/$1.out" "$W/$1.err" | tail -n 2 | tr '\n' ' ')"
}
# failed_in_time: the ssh that ended was told no, by the proxy's 30 s and not
# by the 90 s it was given.
failed_in_time() {
	[ "$rc" = 255 ] && [ "$ms" -ge 29000 ] && [ "$ms" -le 40000 ] && printf '%s' "$out" | grep -q -F "Permission denied"
}
# journal_says TEXT SECONDS: the proxy that runs now says TEXT in the journal,
# seen within SECONDS by the clock, since each look may itself be slow. Only its
# own lines are read: an earlier run's stay in the VM.
journal_says() {
	j_end=$(($(date +%s) + $2))
	j_run=$(systemctl show -p InvocationID --value "$UNIT.service")
	[ -n "$j_run" ] || return 1
	until journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$j_run" | grep -q -F -- "$1"; do
		[ "$(date +%s)" -lt "$j_end" ] || return 1
		sleep 0.2
	done
	[ "$(date +%s)" -le "$j_end" ]
}
# threads NAME: how many of the proxy's threads have the name.
threads() { cat "/proc/$proxy_pid/task/"*/comm 2> /dev/null | grep -c -x -F "$1"; }

echo "== stalled"
KEYS=/run/guard-ssh-$uid/keys
SEEN=$KEYS/seen.log
install -m 0755 -o root -g root "$STANDIN" "$W/bin/keys-agent"
systemctl stop "$UNIT.service"
s_i=0
while [ "$(systemctl show -p LoadState --value "$UNIT.service")" != not-found ] && [ $s_i -lt 50 ]; do
	sleep 0.1
	s_i=$((s_i + 1))
done
start_proxy --agent "$W/bin/keys-agent"
load_key
proxy_pid=$(systemctl show -p MainPID --value "$UNIT.service")
keys_pid=$(pgrep -P "$proxy_pid")
out="$(OWN ssh-add -l) $keys_pid"
case $keys_pid in "" | *[!0-9]*) false ;; *) printf '%s' "$out" | grep -q -F guard-signin && [ -s "$SEEN" ] ;; esac
judge $? "the proxy runs with the stand-in keys' agent, the key loaded through it"
[ "$fail" = 0 ] || finish
before=$(wc -l < "$SEEN")
stopped=$keys_pid
kill -STOP "$stopped"
begin one "$W/agent" -c "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1"
sleep 2
begin two "$W/agent" -c "ssh $SSH_OPTS -p $(port_of b) $ACCOUNT@127.0.0.1"
begin own ssh-add -l
sleep 3
out="$(threads relay-up) passed on whole"
[ "$(threads relay-up)" = 1 ] && [ ! -e "$W/one.ms" ] && [ ! -e "$W/two.ms" ]
judge $? "with the agent stopped and two sessions' ssh waiting on it, the developer's own ssh-add is passed on to it within 3 s"
ended one 45 && failed_in_time
judge $? "the first session's ssh is told it failed in about 30 s ($out)"
ended two 45 && failed_in_time
judge $? "the second's too, its turn never having come ($out)"
# Ended while its request waits, the agent still stopped, so that its turn
# comes after it has gone.
begin three "$W/agent" -c "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1 & echo \$! > $H/three.pid; wait"
sleep 2
# Well inside the 30 s after which its request is given up in any case.
[ ! -e "$W/three.ms" ] && kill "$(cat "$H/three.pid")" && journal_says "had gone before its request's turn" 10
said=$?
ended three 5
[ "$said" = 0 ]
judge $? "a third session's ssh, ended while its request waits, has the request given up within 10 s ($out)"
kill -CONT "$stopped"
stopped=""
ended own 10 && [ "$rc" = 0 ] && printf '%s' "$out" | grep -q -F guard-signin
judge $? "the developer's ssh-add is answered once the agent goes on ($out)"
# since AWK-CONDITION: how many of the stand-in's lines from the stop on fit.
since() { tail -n "+$((before + 1))" "$SEEN" | awk "$1 { n++ } END { print n + 0 }"; }
s_i=0
while [ "$(since '$2 == "end"')" -lt 4 ] && [ $s_i -lt 100 ]; do
	sleep 0.1
	s_i=$((s_i + 1))
done
out="$(since '$2 == "end"') connections, $(since '$2 == "end" && $3 == 0') with nothing sent, $(since '$2 != "end" && $2 != 11') requests of sessions"
[ "$out" = "4 connections, 2 with nothing sent, 1 requests of sessions" ]
judge $? "the agent had the first session's one request, the developer's, and nothing on the second's and the third's connections ($out)"
begin one "$W/agent" -c "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1"
begin own ssh-add -l
ended own 10 && [ "$rc" = 0 ] && ended one 20 && [ "$rc" = 0 ] && printf '%s' "$out" | grep -q -F signed-in
judge $? "a session's ssh signs in again and the developer's ssh-add is answered ($out)"

echo "== full"
# Six to each server: sshd turns away more than ten that have yet to sign in.
many=""
for h in $HOSTS; do
	many="$many for n in 1 2 3 4 5 6; do ssh $SSH_OPTS -p $(port_of "$h") $ACCOUNT@127.0.0.1 > /dev/null 2>&1 & done;"
done
before=$(wc -l < "$SEEN")
: > "$KEYS/hold"
begin many "$W/agent" -c "$many wait"
journal_says "has 64 connections of sessions' ssh served already" 20
judge $? "a session that opens 72 connections has 64, and the next is refused and said"
begin own ssh-add -l
ended own 10
held=$(threads connection)
out="$out; $held connections held"
[ "$rc" = 0 ] && [ "$ms" -le 5000 ] && [ "$held" -ge 64 ] && [ -s "$W/own.out" ]
judge $? "the developer's ssh-add is answered within 5 s while they are held ($out)"
out="$(since '$2 != "end" && $2 != 11') requests of sessions"
[ "$out" = "1 requests of sessions" ]
judge $? "and the agent has one of their requests, the rest waiting their turn ($out)"
rm -f "$KEYS/hold"
ended many 95
begin one "$W/agent" -c "ssh $SSH_OPTS -p $(port_of a) $ACCOUNT@127.0.0.1"
ended one 40 && [ "$rc" = 0 ] && printf '%s' "$out" | grep -q -F signed-in
judge $? "once they are gone a session's ssh signs in ($out)"

finish
