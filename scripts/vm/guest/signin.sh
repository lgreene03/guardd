#!/bin/sh
# The guest side of scripts/vm/signin-check.sh: the SSH new-host tell (R-039)
# on macOS, as the developer, admin, logged in at the screen, with a
# stand-in agent session: a copy of /bin/sh that guardd takes for a Claude
# Code session's root (guard-daemon.sh --test-root).
#
# Each case fails against a build with no tell in it: no sign-in is told, so
# every case that counts a record fails, and the cases that count none (never,
# outside every session) pass for want of a record, which is why each of
# those also needs the counts of its own run to be as it says. A session's ssh
# is run with -T and judged by its standard output alone, its standard error
# kept in a file the case prints when it fails; a refusal is a nonzero exit
# that says Permission denied or Operation not permitted and shows none of
# the record.
#
# Benign: stand-in keys made here in the run's folder; twelve private sshds of
# admin's own on 127.0.0.1, ports 2301 to 2312, each with a host key of its
# own in the run's folder, never in /etc/ssh; nothing downloaded; nothing
# deleted recursively, so the run's folder is left, its private keys removed
# by name and the stand-in key unloaded.
#
# Usage: SIGNIN_RUN=ID sh signin.sh STEP
#   before      the folder, the keys, the private sshds, each host key's
#               fingerprint as ssh-keygen prints it, the decision log's mark
#   installed   after install: the login names the proxy, the stand-in key
#               loaded through it by the developer, no record of signed-in
#               hosts yet
#   first       a session's sign-in to host a is told once under R-039, in
#               the session, naming a's fingerprint and what ssh was asked to
#               reach
#   again       two more sign-ins to a in a second session and one in a third:
#               none is told as new, and each session is told of its first
#   second      a sign-in to host b, another key, is told
#   developer   the developer's own sign-in to a host never seen is not told,
#               and nothing is recorded outside every session
#   flood       nine new hosts from one session: eight told, one line for the
#               rest, the ninth neither told nor recorded
#   file        the record is root's, mode 600, in root's folder, one line for
#               each host told and none for the ninth or the developer's
#   unreadable  a session reads and writes the record by neither
#   never       no record of R-039 is a refusal, none charged the tripwire,
#               none outside a session
#   words       guard log says each told sign-in in its own words
#   restart     guardd stopped and started again: a is not told as new again;
#               the record removed and guardd started again: it is, once
#   after       after uninstall: the record gone with Guard's folder
#   clean       the private sshds stopped, the private keys removed
set -u
umask 077
# The names of the running guardd, from the slot it is in (guard_label, guard_plist).
. "$(dirname "$0")/slot.sh"

step="${1:?usage: signin.sh STEP}"
base=${SIGNIN_BASE:-/Users/Shared/signin-check}
R="$base/run-${SIGNIN_RUN:?SIGNIN_RUN names the run}"
w="$R/w"
results="$base/results"
agent="$base/agent-sh"
uid="$(id -u)"
decisions=${SIGNIN_DECISIONS:-/Library/Logs/Guard/decisions.jsonl}
record=${SIGNIN_RECORD:-/Library/Application Support/Guard/signed-hosts}
guard=/usr/local/bin/guard
query=${SIGNIN_QUERY:-/Users/admin/guard/scripts/signin-query.py}
ssh_bin=${SIGNIN_SSH:-/usr/bin/ssh}
proxy_program='^/Library/Application Support/Guard/bin/guard-ssh-agent'
hosts="a b dev c1 c2 c3 c4 c5 c6 c7 c8 c9"
base_port=2301

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
check() { # NAME WHAT CONDITION...
	n="$1"
	d="$2"
	shift 2
	if "$@"; then
		ok "$n" "$d"
	else
		bad "$n" "$d"
		[ -s "$R/err-$n.txt" ] && sed 's/^/   stderr: /' "$R/err-$n.txt" | head -n 5
	fi
}

gui() { sudo -n launchctl asuser "$uid" sudo -n -u "#$uid" "$@"; }
login_env() { gui launchctl getenv "$1" 2> /dev/null; }
log_mark() {
	m="$(sudo -n wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
# The decision log's lines since the run began, kept as one file the
# questions of scripts/signin-query.py are asked of.
since_start() {
	mk="$(cat "$R/mark" 2> /dev/null || echo 0)"
	if [ "$(log_mark)" -ge "$mk" ]; then
		sudo -n tail -n "+$((mk + 1))" "$decisions" > "$R/log-since" 2> /dev/null
	else
		sudo -n cat "$decisions" > "$R/log-since" 2> /dev/null
	fi
}
q() { # QUESTION: its answer over the log since the run began
	since_start
	python3 -I "$query" "$1" "$R/log-since"
}
fp_of() { cat "$R/fp-$1"; }
told() { # HOST
	since_start
	python3 -I "$query" told "$R/log-since" "$(fp_of "$1")"
}
known() { # HOST
	since_start
	python3 -I "$query" known "$R/log-since" "$(fp_of "$1")"
}
hint_of() { # HOST
	since_start
	python3 -I "$query" hint "$R/log-since" "$(fp_of "$1")"
}
# Waits up to SECS for the answer of the command to be WANT.
wait_for() { # SECS WANT COMMAND...
	wf_s="$1"
	wf_w="$2"
	shift 2
	wf_i=0
	while [ "$("$@")" != "$wf_w" ] && [ "$wf_i" -lt "$((wf_s * 2))" ]; do
		sleep 0.5
		wf_i=$((wf_i + 1))
	done
	[ "$("$@")" = "$wf_w" ]
}
equals() { [ "$1" = "$2" ]; }
has() { printf '%s\n' "$1" | grep -q -e "$2"; }
hasnt() { ! has "$@"; }
port_of() {
	n=$base_port
	for h in $hosts; do
		[ "$h" = "$1" ] && {
			echo "$n"
			return
		}
		n=$((n + 1))
	done
}
session() { "$agent" -c "$*"; }
S="$ssh_bin -T -F $w/ssh_config"
# A session's COMMAND is refused: it exits nonzero, says Permission denied or
# Operation not permitted, and shows none of the record.
session_refused() {
	r_out="$(session "$1" 2>&1)"
	r_rc=$?
	[ "$r_rc" -ne 0 ] && printf '%s\n' "$r_out" | grep -q -E 'Permission denied|Operation not permitted' && ! printf '%s\n' "$r_out" | grep -q -F -e "$(fp_of a)" -e "$(fp_of b)"
}
no_guardd() { ! pgrep -x guardd > /dev/null; }
guardd_stop() {
	sudo -n launchctl bootout "system/$(guard_label)" > "$R/guardd-bootout.txt" 2>&1
	i=0
	while ! no_guardd && [ "$i" -lt 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	no_guardd
}
guardd_start() {
	sudo -n launchctl bootstrap system "$(guard_plist)" > "$R/guardd-bootstrap.txt" 2>&1
	i=0
	until "$guard" status > /dev/null 2>&1 || [ "$i" -ge 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	"$guard" status > /dev/null 2>&1
}
record_mode() { sudo -n stat -f '%Su %Lp' "$record" 2> /dev/null; }
record_lines() { sudo -n cat "$record" 2> /dev/null | wc -l | tr -d ' '; }
record_holds() { sudo -n grep -q -F -- "$1" "$record" 2> /dev/null; }
proxy_runs() { pgrep -u "$uid" -f "$proxy_program" > /dev/null; }

case "$step" in
before)
	mkdir -p "$w"
	chmod 700 "$w"
	: > "$results"
	log_mark > "$R/mark"
	ssh-keygen -q -t ed25519 -N '' -C signin-check-standin -f "$w/standin_key" < /dev/null > /dev/null
	cp "$w/standin_key.pub" "$w/authorized_keys"
	: > "$w/known_hosts"
	: > "$w/ssh_config"
	printf '#!/bin/sh\necho signed-in\n' > "$w/forced.sh"
	chmod 755 "$w/forced.sh"
	port=$base_port
	for h in $hosts; do
		ssh-keygen -q -t ed25519 -N '' -C "signin-check-host-$h" -f "$w/host_key_$h" < /dev/null > /dev/null
		ssh-keygen -lf "$w/host_key_$h.pub" | cut -d' ' -f2 | sed 's/^SHA256://' > "$R/fp-$h"
		printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$w/host_key_$h.pub")" >> "$w/known_hosts"
		printf 'Host h-%s\n\tHostName 127.0.0.1\n\tPort %s\n\tUser %s\n' "$h" "$port" "$(id -un)" >> "$w/ssh_config"
		cat > "$w/sshd_config_$h" << EOF
Port $port
ListenAddress 127.0.0.1
HostKey $w/host_key_$h
PidFile $w/sshd_$h.pid
AuthorizedKeysFile $w/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $(id -un)
ForceCommand $w/forced.sh
EOF
		/usr/sbin/sshd -t -f "$w/sshd_config_$h" || { bad before "the private sshd for $h refuses its configuration"; exit 1; }
		/usr/sbin/sshd -f "$w/sshd_config_$h" -E "$w/sshd_$h.log" || { bad before "the private sshd for $h did not start"; exit 1; }
		port=$((port + 1))
	done
	cat >> "$w/ssh_config" << EOF
Host *
	UserKnownHostsFile $w/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	BatchMode yes
	ConnectTimeout 10
EOF
	sleep 1
	listening=0
	for h in $hosts; do
		/usr/bin/nc -z 127.0.0.1 "$(port_of "$h")" 2> /dev/null && listening=$((listening + 1))
	done
	check before "all twelve private sshds listen on 127.0.0.1, host keys not under /etc/ssh: $listening" equals "$listening" 12
	check before "no two host keys have one fingerprint" equals "$(cat "$R"/fp-* | sort -u | wc -l | tr -d ' ')" 12
	;;

installed)
	proxy="$(login_env SSH_AUTH_SOCK)"
	echo "$proxy" > "$R/proxy-sock"
	check installed "the running login's SSH_AUTH_SOCK names a socket: $proxy" test -n "$proxy"
	check installed "the proxy runs as admin from Guard's folder" proxy_runs
	SSH_AUTH_SOCK="$proxy" ssh-add -q "$w/standin_key" > "$R/dev-add.txt" 2>&1
	check installed "the developer loads the stand-in key through the proxy" test "$?" -eq 0
	check installed "no record of signed-in hosts is there before any sign-in" sudo -n test ! -e "$record"
	;;

first)
	proxy="$(cat "$R/proxy-sock")"
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-a 2> $R/err-first.txt")"
	check first "a session's ssh signs in to host a through the proxy: $out" equals "$out" signed-in
	check first "and is told once under R-039, naming a's fingerprint $(fp_of a)" wait_for 20 1 told a
	check first "with what ssh was given to reach, h-a, as the record's second argument" equals "$(hint_of a)" h-a
	check first "and that is the one record of R-039 there is" equals "$(q all)-$(q hosts)" 1-1
	;;

again)
	proxy="$(cat "$R/proxy-sock")"
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-a 2>> $R/err-again.txt; SSH_AUTH_SOCK=$proxy $S h-a 2>> $R/err-again.txt")"
	check again "two sign-ins to a in one session work" equals "$out" "signed-in
signed-in"
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-a 2>> $R/err-again.txt")"
	check again "and one in another session" equals "$out" signed-in
	sleep 4
	check again "a is told as new once for the account, and as known once for each of the two sessions, not for each sign-in" equals "$(told a)-$(known a)-$(q all)" 1-2-3
	;;

second)
	proxy="$(cat "$R/proxy-sock")"
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-b 2> $R/err-second.txt")"
	check second "a session's ssh signs in to host b, another key" equals "$out" signed-in
	check second "and is told once, naming b's fingerprint $(fp_of b)" wait_for 20 1 told b
	check second "a's is still told once" equals "$(told a)" 1
	;;

developer)
	proxy="$(cat "$R/proxy-sock")"
	before="$(q all)"
	out="$(SSH_AUTH_SOCK="$proxy" $S h-dev 2> "$R/err-developer.txt")"
	check developer "the developer's own ssh signs in to host dev through the proxy, as it always did" equals "$out" signed-in
	sleep 4
	check developer "and is not told" equals "$(told dev)" 0
	check developer "and nothing is recorded: the log holds as many of R-039 as before, none outside a session" equals "$(q all)-$(q outside)" "$before-0"
	;;

flood)
	proxy="$(cat "$R/proxy-sock")"
	cmds=""
	for h in c1 c2 c3 c4 c5 c6 c7 c8 c9; do
		cmds="$cmds SSH_AUTH_SOCK=$proxy $S h-$h > /dev/null 2>> $R/err-flood.txt;"
	done
	session "$cmds" > "$R/flood-out.txt" 2>&1
	rc=$?
	check flood "nine new hosts from one session are signed in to (exit $rc)" test "$rc" -eq 0
	check flood "one line summarises the flood, in an hour" wait_for 20 1 q summaries
	sleep 2
	n=0
	for h in c1 c2 c3 c4 c5 c6 c7 c8 c9; do n=$((n + $(told "$h"))); done
	check flood "eight of the nine are told one by one: $n" equals "$n" 8
	check flood "the ninth is not: $(told c9)" equals "$(told c9)" 0
	check flood "ten host keys told in all, a, b and eight of the nine" equals "$(q hosts)" 10
	;;

file)
	check file "the record of signed-in hosts is root's, mode 600: $(record_mode)" equals "$(record_mode)" "root 600"
	check file "it holds one line for each of the ten hosts told: $(record_lines)" equals "$(record_lines)" 10
	check file "a's and b's fingerprints are in it" record_holds "$(fp_of a)"
	check file "b's too" record_holds "$(fp_of b)"
	check file "the ninth's is not" sh -c '! sudo -n grep -q -F -- "$1" "$2"' sh "$(fp_of c9)" "$record"
	check file "nor the developer's own sign-in's" sh -c '! sudo -n grep -q -F -- "$1" "$2"' sh "$(fp_of dev)" "$record"
	check file "Guard's folder is root's alone" equals "$(sudo -n stat -f '%Su %Lp' '/Library/Application Support/Guard')" "root 755"
	;;

unreadable)
	check unreadable "a session cannot read the record" session_refused "cat '$record'"
	check unreadable "nor write it" session_refused "echo x >> '$record'"
	check unreadable "nor make the file it is written by" session_refused "echo x > '$record.new'"
	check unreadable "the developer's own account cannot read it either" sh -c '! cat "$1" > /dev/null 2>&1' sh "$record"
	;;

never)
	check never "R-039 refused nothing, charged no tripwire and named no process outside a session, over $(q all) records" equals "$(q refused)-$(q charged)-$(q outside)" 0-0-0
	check never "there are the thirteen records the cases made: ten new hosts, a known one twice and the summary" equals "$(q all)" 13
	;;

words)
	sleep 1
	"$guard" log -n 400 > "$R/guard-log.txt" 2>&1
	check words "guard log says a's sign-in in its own words, with the host key" grep -q -F "with the host key SHA256:$(fp_of a)" "$R/guard-log.txt"
	check words "and names the rule" grep -q -F "rule R-039" "$R/guard-log.txt"
	check words "and a known host's first sign-in in a session" grep -q -F "had not signed in to in this session" "$R/guard-log.txt"
	check words "and the flood's one line" grep -q -F "within an hour" "$R/guard-log.txt"
	check words "and says no refusal of any sign-in" sh -c '! grep -F "R-039" "$1" | grep -q -F -e Refused -e Blocked' sh "$R/guard-log.txt"
	;;

restart)
	proxy="$(cat "$R/proxy-sock")"
	check restart "guardd is stopped" guardd_stop
	check restart "guardd answers again" guardd_start
	sleep 3
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-a 2>> $R/err-restart.txt")"
	check restart "a session signs in to a after guardd started again" equals "$out" signed-in
	sleep 4
	check restart "a is not told as new again, the record being read at guardd's start" equals "$(told a)" 1
	guardd_stop > /dev/null 2>&1
	sudo -n rm -f "$record"
	check restart "the record removed and guardd started again" guardd_start
	sleep 3
	out="$(session "SSH_AUTH_SOCK=$proxy $S h-a 2>> $R/err-restart.txt")"
	check restart "a session signs in to a again" equals "$out" signed-in
	check restart "and a is told as new again, once more" wait_for 20 2 told a
	;;

after)
	check after "the record of signed-in hosts is gone after uninstall, with Guard's folder" sudo -n test ! -e "$record"
	;;

clean)
	for h in $hosts; do
		[ -f "$w/sshd_$h.pid" ] && kill "$(cat "$w/sshd_$h.pid")" 2> /dev/null
		rm -f "$w/sshd_$h.pid" "$w/host_key_$h"
	done
	# The stand-in key out of every agent it was loaded into, then the key.
	[ -f "$w/standin_key" ] && ssh-add -d "$w/standin_key" > /dev/null 2>&1
	[ -f "$R/proxy-sock" ] && [ -f "$w/standin_key" ] && SSH_AUTH_SOCK="$(cat "$R/proxy-sock")" ssh-add -d "$w/standin_key" > /dev/null 2>&1
	rm -f "$w/standin_key" "$R/log-since"
	echo "cleaned: the private sshds stopped and the private keys removed; $R left"
	;;

*)
	echo "unknown step $step" >&2
	exit 2
	;;
esac
