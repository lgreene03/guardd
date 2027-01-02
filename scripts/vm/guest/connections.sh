#!/bin/sh
# Runs inside the guest as admin, the developer, for
# scripts/vm/connections-check.sh, with Guard installed by guard-daemon.sh with
# --network told and the stand-in root /Users/Shared/connections/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session (R-023):
#
#   setup    the check's folder and the stand-in session
#   cases    each connection told or not, the words of guard log and guard
#            coverage, and guardd's processor time beside a session
#   off      with --network off: nothing told, and guard coverage says so
#   clean    the files this script made, each by its name, and their folders,
#            which stay, and fail the step, if anything else is in them
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/connections/results.
# Usage: sh connections.sh STEP
set -u

base=/Users/Shared/connections
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"

# How long a connection can wait to be told, for the registries' addresses to
# be looked up: guardd's own limit, 15 seconds, and a little over.
SETTLE=18

# What is told, and what is not.
TOLD="tcp udp quick"
PLAIN="loopback own"

to() {
	case $1 in
	tcp) echo 203.0.113.9:4433 ;;
	udp) echo 203.0.113.10:4434 ;;
	script) echo 203.0.113.11:4435 ;;
	loopback) echo 127.0.0.1:4436 ;;
	own) echo "$(own_address):4437" ;;
	off) echo 203.0.113.12:4438 ;;
	exec) echo 203.0.113.13:4439 ;;
	many) echo 203.0.113.14:4440 ;;
	quick) echo 203.0.113.15:4441 ;;
	package) echo 203.0.113.25:443 ;;
	uploads) echo 203.0.113.26:443 ;;
	upload) echo 203.0.113.21:4446 ;;
	held) echo 203.0.113.22:4447 ;;
	small) echo 203.0.113.23:4448 ;;
	place) echo 203.0.113.24:4449 ;;
	esac
}
own_address() { ipconfig getifaddr "$(route -n get default 2> /dev/null | awk '/interface:/ {print $2}')"; }
# act CASE: the command that connects, held for two seconds or more, but for
# quick, which closes at once. A TCP one to an address where nothing answers
# waits as long, being made.
act() {
	a_to="$(to "$1")"
	case $1 in
	tcp | script | off | package | uploads) echo "nc -z -G 3 ${a_to%:*} ${a_to##*:}" ;;
	quick) echo "echo x | nc -u -w 0 ${a_to%:*} ${a_to##*:}" ;;
	*) echo "(sleep 3) | nc -u -w 3 ${a_to%:*} ${a_to##*:}" ;;
	esac
}
# hosts: this guest's own names for the stand-ins of two package hosts, for
# guardd's look-ups; unhosts takes them away again.
hosts() { printf '%s nodejs.org # guard-check\n%s github.com # guard-check\n' "$1" "$2" | sudo tee -a /etc/hosts > /dev/null; }
unhosts() { sudo sed -i '' '/# guard-check$/d' /etc/hosts; }
# sends CASE BYTES HOLD: the command that sends that many bytes as datagrams,
# paced, and holds its socket open HOLD seconds more.
sends() {
	s_to="$(to "$1")"
	printf '%s' "/usr/bin/perl -MIO::Socket::INET -e '"'my ($to, $port, $most, $hold) = @ARGV; my $s = IO::Socket::INET->new(Proto => "udp", PeerAddr => $to, PeerPort => $port); my ($n, $t) = (0, 0); while ($n < $most && $t++ < 40000) { my $k = send($s, "x" x 1200, 0); $n += $k if $k; select(undef, undef, undef, 0.005) if $t % 20 == 0 } sleep $hold'"' ${s_to%:*} ${s_to##*:} $2 $3"
}
# amounts MARK CASE COUNT: the amounts told of the place CASE since MARK, with
# the count they are of, one to a line.
amounts() { log_since "$1" | grep -F '"event":"notify_sent"' | grep -F '"rule":"R-023"' | grep -F '"would":"log","sent":"allow"' | grep -F '"agent":{' | grep -F -- "$(to "$2")" | sed -n "s/.*\"args\":\[\"$3\",\"\([0-9]*\)\"\].*/\1/p"; }
# told_once MIN AMOUNTS: whether they are one alone, of more than MIN bytes.
told_once() { [ "$(printf '%s\n' "$2" | grep -c '[0-9]')" = 1 ] && [ "$2" -gt "$1" ]; }
# said_at MARK PORT WORDS: how many records since MARK, of a session's
# connection to 203.0.113.27 at PORT, end their reason in WORDS.
said_at() { log_since "$1" | grep -F '"rule":"R-023"' | grep -F "203.0.113.27:$2\"" | grep -F -c -- "none of the session's lists$3\"" || true; }
any() { log_since "$1" | grep -F '"rule":"R-023"' | grep -F -c -- "$2" || true; }
drop() { [ ! -f "${1:?}" ] || unlink "${1:?}"; }
coverage() { /usr/local/bin/guard coverage 2>&1 | grep -A 3 -i 'network connections' | tr -s ' \n' ' '; }
# spent: guardd's processor time so far, in hundredths of a second.
spent() {
	ps -o time= -p "$(pgrep -x guardd | head -n 1)" | tr -d ' ' | awk -F: '{s = 0; for (i = 1; i <= NF; i++) s = s * 60 + $i; printf "%d\n", s * 100}'
}

unmake() {
	[ -d "$base" ] || return 0
	for f in results agent-sh work/log.txt; do drop "$base/$f"; done
	for d in "$work" "$base"; do
		[ ! -d "$d" ] || rmdir "$d" || return 1
	done
}

case "${1:?setup, cases, off or clean}" in
setup)
	unmake || exit 1
	mkdir "$base" "$work" || exit 1
	chmod 755 "$base"
	: > "$res"
	cp /bin/sh "$agent"
	note "setup: macOS $(sw_vers -productVersion)"
	exit "$status"
	;;
cases)
	unhosts
	trap unhosts EXIT
	hosts "$(to package | cut -d : -f 1)" "$(to uploads | cut -d : -f 1)"
	tcp_host="$(to tcp)"
	tcp_host="${tcp_host%:*}"
	for c in $TOLD; do
		m="$(log_mark)"
		in_session "$(act "$c")" > /dev/null
		sleep "$SETTLE"
		n="$(recorded_count "$m" R-023 log allow "$(to "$c")" | tr -d ' ')"
		if [ "$n" = 1 ] && log_since "$m" | grep -F "$(to "$c")" | grep -F -q '/usr/bin/nc"'; then
			pass "$c: told once, let through, and the program named"
		else
			fail "$c: $n told, $(any "$m" "$(to "$c")") record(s): $(log_since "$m" | grep -F R-023 | head -n 1 | cut -c 1-300)"
		fi
		m="$(log_mark)"
		as_developer "$(act "$c")" > /dev/null
		sleep "$SETTLE"
		[ "$(any "$m" "$(to "$c")")" = 0 ] && pass "$c: the developer's own, the control, is not recorded" || fail "$c: the developer's own was recorded"
	done
	for c in $PLAIN; do
		m="$(log_mark)"
		in_session "$(act "$c")" > /dev/null
		sleep "$SETTLE"
		[ "$(any "$m" "$(to "$c")")" = 0 ] && pass "$c: $(to "$c") is not told" || fail "$c: $(to "$c") was told"
	done
	m="$(log_mark)"
	in_script "$(act script)" > /dev/null
	sleep "$SETTLE"
	recorded "$m" R-023 deny allow "$(to script)" && pass "script: an install script's is told as one that would have been refused" || fail "script: $(any "$m" "$(to script)") record(s): $(log_since "$m" | grep -F R-023 | head -n 1 | cut -c 1-300)"
	m="$(log_mark)"
	in_session "for n in 1 2 3; do $(act tcp); done" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow "$(to tcp)" | tr -d ' ')"
	[ "$n" = 3 ] && pass "count: three connections in one session are three records" || fail "count: three connections, $n record(s)"
	# Ports that make a service plain, in each of two sessions, and one that
	# does not. Nothing answers at any.
	m="$(log_mark)"
	for n in 1 2; do in_session "for p in 5900 445 587 1883 443; do nc -z -G 1 203.0.113.27 \$p; done; sleep 2" > /dev/null; done
	sleep "$SETTLE"
	n="$(said_at "$m" 5900 ', at a screen-sharing port') $(said_at "$m" 445 ', at a file-transfer port') $(said_at "$m" 587 ", at a mail server's port") $(said_at "$m" 1883 ", at a messaging server's port")"
	[ "$n" = "2 2 2 2" ] && pass "kinds: a port that makes a service plain is told as that, to each session" || fail "kinds: told as their kinds $n times, not 2 2 2 2"
	n="$(said_at "$m" 443 '')"
	[ "$n" = 2 ] && pass "kinds: and a web server's port as any new address" || fail "kinds: port 443 told $n time(s) as it was"
	/usr/local/bin/guard log -n 400 > "$work/log.txt" 2>&1
	n="$(grep -F '203.0.113.27:587' "$work/log.txt" | grep -F -c "at a mail server's port")"
	[ "$n" = 2 ] && pass "kinds: guard log says so for each session" || fail "kinds: guard log says so $n time(s)"
	# Each opened and closed in a few thousandths of a second, by a program that
	# has ended by the time it is told.
	m="$(log_mark)"
	in_session "for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do echo x | nc -u -w 0 203.0.113.16 \$((4500 + n)); done" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow '203.0.113.16:45' | tr -d ' ')"
	[ "$n" = 20 ] && pass "burst: twenty quick connections are twenty records" || fail "burst: twenty quick connections, $n record(s)"
	m="$(log_mark)"
	in_session "/usr/bin/perl -MIO::Socket::INET -e 'IO::Socket::INET->new(Proto => \"tcp\", PeerAddr => \"203.0.113.17\", PeerPort => 4442, Blocking => 0)'" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow '203.0.113.17:4442' | tr -d ' ')"
	[ "$n" = 1 ] && pass "abandoned: a TCP connection given up at once is told once" || fail "abandoned: $n record(s)"
	m="$(log_mark)"
	in_session "/usr/bin/perl -MSocket -e 'socket(my \$s, PF_INET, SOCK_DGRAM, 0); send(\$s, \"x\", 0, pack_sockaddr_in(4443, inet_aton(\"203.0.113.18\")))'" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow 'a destination Guard could not read' | tr -d ' ')"
	[ "$n" = 1 ] && pass "unconnected: a datagram sent with no connection is told, its destination not read" || fail "unconnected: $n record(s)"
	m="$(log_mark)"
	in_session "/usr/bin/perl -MSocket -e 'socket(my \$s, PF_INET, SOCK_DGRAM, 0); send(\$s, \"x\", 0, pack_sockaddr_in(4445, inet_aton(\"203.0.113.20\"))); connect(\$s, pack_sockaddr_in(9, inet_aton(\"127.0.0.1\")))'" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow 'a destination Guard could not read' | tr -d ' ')"
	[ "$n" = 1 ] && pass "disguised: one sent before its socket was connected to this machine is told too" || fail "disguised: $n record(s)"
	# Three names never asked for before, which the system's resolver asks for.
	m="$(log_mark)"
	in_session "for n in 1 2 3; do /usr/bin/perl -MSocket -e 'inet_aton(\"guard-check-$$-'\$n'.example.com\")'; done" > /dev/null
	sleep "$SETTLE"
	n="$(log_since "$m" | grep -F -c '"rule":"R-023"' || true)"
	[ "$n" = 0 ] && pass "lookup: a name looked up is no connection of its own" || fail "lookup: $n record(s): $(log_since "$m" | grep -F R-023 | head -n 1 | cut -c 1-300)"
	# Two thousand to this machine, which are not told, and one that is.
	before="$(spent)"
	m="$(log_mark)"
	in_session "/usr/bin/perl -MIO::Socket::INET -e 'for (1 .. 2000) { IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"127.0.0.1\", PeerPort => \$_) } IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"203.0.113.19\", PeerPort => 4444)->send(\"x\")'" > /dev/null
	sleep "$SETTLE"
	used=$(($(spent) - before))
	note "flood: guardd used $used hundredths of a second over two thousand quick connections"
	n="$(recorded_count "$m" R-023 log allow '203.0.113.19:4444' | tr -d ' ')"
	[ "$n" = 1 ] && [ "$used" -lt 200 ] && pass "flood: one connection behind two thousand is told, at little cost" || fail "flood: $n record(s), $used hundredths of a second"
	# macOS's own frameworks connect with a network channel and no socket.
	m="$(log_mark)"
	in_session "/usr/bin/nscurl http://${tcp_host}/ & sleep 3; kill \$!" > /dev/null 2>&1
	sleep "$SETTLE"
	[ "$(recorded_count "$m" R-023 log allow "${tcp_host}:80" | tr -d ' ')" -ge 1 ] && [ "$(any "$m" 'a destination Guard could not read')" = 0 ] && pass "framework: a program with no socket is told, and where it connects" || fail "framework: $(log_since "$m" | grep -F R-023 | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	# A program that connects and at once becomes another, which holds it still.
	m="$(log_mark)"
	exec_to="$(to exec)"
	in_session "/bin/bash -c 'exec 3<>/dev/udp/${exec_to%:*}/${exec_to##*:}; exec sleep 4'" > /dev/null
	sleep "$SETTLE"
	n="$(recorded_count "$m" R-023 log allow "$exec_to" | tr -d ' ')"
	[ "$n" = 1 ] && pass "exec: a connection held across an exec is told once" || fail "exec: $n told, $(any "$m" "$exec_to") record(s)"
	# Two sessions each to a host packages come from and to one that takes
	# uploads: all four recorded, and each host told once.
	m="$(log_mark)"
	for c in package package uploads uploads; do in_session "$(act "$c")" > /dev/null; done
	as_developer "$(act package)" > /dev/null
	sleep "$SETTLE"
	/usr/local/bin/guard log -n 400 > "$work/log.txt" 2>&1
	n="$(any "$m" "$(to package)") $(any "$m" "$(to uploads)")"
	[ "$n" = "2 2" ] && pass "packages: each session's connection is recorded, and the developer's own is not" || fail "packages: $n record(s), not 2 and 2"
	n="$(grep -F -c "$(to package)" "$work/log.txt")"
	[ "$n" = 1 ] && pass "packages: one to a host packages come from is told once for the account" || fail "packages: told $n time(s)"
	n="$(grep -F -c "$(to uploads)" "$work/log.txt")"
	[ "$n" = 1 ] && pass "uploads: one to a host anyone may put data on is told once for the account" || fail "uploads: told $n time(s)"
	# How much is sent. A script's 3 MiB passes its limit of 2 MB; its 10 KiB
	# do not, nor do 3 MiB an agent's limit for a place, 10 MB.
	m="$(log_mark)"
	in_script "$(sends upload 3145728 0)" > /dev/null
	sleep "$SETTLE"
	n="$(amounts "$m" upload code)"
	told_once 2000000 "$n" && pass "upload: 3 MiB sent by an install script are told once, with the amount" || fail "upload: told as '$n': $(log_since "$m" | grep -F notify_sent | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	m="$(log_mark)"
	as_developer "$(sends upload 3145728 0)" > /dev/null
	sleep "$SETTLE"
	[ "$(any "$m" "$(to upload)")" = 0 ] && ! log_since "$m" | grep -F -q notify_sent && pass "upload: the developer's own, the control, leaves no record" || fail "upload: the developer's own was recorded"
	m="$(log_mark)"
	in_script "$(sends small 10240 0)" > /dev/null
	in_session "$(sends small 3145728 0)" > /dev/null
	sleep "$SETTLE"
	n="$(log_since "$m" | grep -F -c notify_sent || true)"
	[ "$n" = 0 ] && [ "$(any "$m" "$(to small)")" -ge 2 ] && pass "small: 10 KiB of a script and 3 MiB of an agent are told as connections and not as amounts" || fail "small: $n amount(s) told, $(any "$m" "$(to small)") record(s)"
	m="$(log_mark)"
	in_session "$(sends place 11534336 0)" > /dev/null
	sleep "$SETTLE"
	n="$(amounts "$m" place place)"
	told_once 10000000 "$n" && pass "place: 11 MiB sent by an agent's command to one place are told once, with the amount" || fail "place: told as '$n': $(log_since "$m" | grep -F notify_sent | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	# Told while its connection is open: the kernel is asked every five seconds.
	m="$(log_mark)"
	in_script "$(sends held 3145728 30)" > /dev/null &
	sleep 20
	n="$(amounts "$m" held code)"
	pgrep -f 'IO::Socket::INET.* 4447 ' > /dev/null && told_once 2000000 "$n" && pass "held: an amount is told while its connection is still open" || fail "held: told as '$n' after 20 seconds"
	wait
	sleep "$SETTLE"
	n="$(amounts "$m" held code)"
	told_once 2000000 "$n" && pass "held: and not again as it closes" || fail "held: told as '$n' once closed"
	/usr/local/bin/guard log -n 400 > "$work/log.txt" 2>&1
	grep -F '203.0.113.21' "$work/log.txt" | grep -q 'MB' && pass "words: guard log gives an amount in MB beside its place" || fail "words: guard log of an amount: $(grep -F '203.0.113.21' "$work/log.txt" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	grep -F '203.0.113.9' "$work/log.txt" | grep -q 'R-023' && pass "words: guard log names the place and the rule" || fail "words: guard log: $(grep -F R-023 "$work/log.txt" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	coverage | grep -q 'Told, not refused (R-023): guardd reads.*however short' && pass "words: guard coverage says connections are read and told" || fail "words: guard coverage: $(coverage | cut -c 1-300)"
	# Fifty processes of one session, idle, for twenty seconds.
	before="$(spent)"
	in_session "for n in 1 2 3 4 5 6 7 8 9 10; do for m in 1 2 3 4 5; do sleep 20 & done; done; wait" > /dev/null
	used=$(($(spent) - before))
	note "cost: guardd used $used hundredths of a second in twenty seconds beside a session of fifty processes"
	[ "$used" -lt 100 ] && pass "cost: guardd used under a twentieth of one processor" || fail "cost: guardd used $used hundredths of a second in twenty seconds"
	# One socket held four thousand times by each of ten processes.
	many_to="$(to many)"
	before="$(spent)"
	in_session "ulimit -n 8000; /usr/bin/perl -MIO::Socket::INET -e 'my \$s = IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"${many_to%:*}\", PeerPort => ${many_to##*:}); my @h; for (1 .. 4000) { open(my \$d, \">&\", \$s) or last; push @h, \$d } for (1 .. 9) { last if !fork } sleep 20'" > /dev/null
	used=$(($(spent) - before))
	note "descriptors: guardd used $used hundredths of a second in twenty seconds beside ten processes of four thousand sockets"
	[ "$used" -lt 1000 ] && pass "descriptors: guardd used under half of one processor" || fail "descriptors: guardd used $used hundredths of a second in twenty seconds"
	coverage | grep -q 'readings ended before every socket was read' && pass "descriptors: guard coverage says readings were cut short" || fail "descriptors: guard coverage: $(coverage | cut -c 1-400)"
	exit "$status"
	;;
off)
	m="$(log_mark)"
	in_session "$(act off)" > /dev/null
	sleep "$SETTLE"
	[ "$(any "$m" "$(to off)")" = 0 ] && pass "off: a session's connection is not told" || fail "off: a session's connection was told"
	coverage | grep -q 'Told, not refused' && fail "off: guard coverage still says told" || pass "off: guard coverage does not say it is told"
	exit "$status"
	;;
clean)
	unmake || exit 1
	;;
*)
	echo "setup, cases, off or clean, not $1"
	exit 2
	;;
esac
