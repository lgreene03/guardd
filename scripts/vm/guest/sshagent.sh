#!/bin/sh
# The guest side of scripts/vm/sshagent-check.sh: Guard's SSH agent on
# macOS, as the developer, admin, logged in at
# the screen, with a stand-in agent session: a copy of /bin/sh that guardd
# takes for a Claude Code session's root (guard-daemon.sh --test-root).
#
# Benign: stand-in keys only, made here in the run's folder, authorised only
# by a private sshd of admin's own on 127.0.0.1 port 2222, whose host key is
# in the run's folder, never in /etc/ssh, so it is no host key of this Mac's
# the proxy knows; nothing downloaded. The private keys are removed by name
# at clean, and nothing is deleted recursively, so the run's folder is left.
#
# Usage: SSHAGENT_RUN=ID sh sshagent.sh STEP
#   before      the folder, the keys, the private sshd's files; the list of
#               admin's disabled jobs and the login's SSH_AUTH_SOCK, kept
#   installed   just after install, in the same login: the login names the
#               proxy, Apple's job is turned off and a session's ssh is
#               refused its old socket, which the developer still reaches
#   new-login   after a log out and in: the proxy and the keys' agent are
#               there, Apple's job is not
#   developer   the developer's ssh-add and sign-in through the proxy, with
#               forwarding and -R working as before
#   session     a session's sign-in and git push; ssh -A and ForwardAgent
#               refused, the far side getting no agent; -R to the proxy's
#               socket, the far side at most one sign-in; the keys' socket
#               refused; keys neither added nor removed
#   held        the developer answered while 70 idle
#               connections hold the proxy; a session answered while
#               another process holds guardd's answer socket; the keys'
#               variable pointed at a stand-in listener reaches nothing
#   guardd-down guardd stopped: the developer still signs in, forwarding and
#               ssh-add -l refused; guardd back, a session signs in again
#   keys-own    the keys' agent's own socket in ~/.ssh/agent, after guardd
#               started again: refused to a session's ssh, and under another
#               name, a hard link the developer made; the developer's own
#               ssh-add still reaches it; whether it answers, recorded
#   status      guard status: the login named, a variable naming another
#               socket warned of, Remote Login's far side warned of
#   after       after uninstall: Apple's job back, its list as it was kept
#   clean       the private sshd stopped, the private keys removed
set -u
. "$(dirname "$0")/slot.sh"

step="${1:?usage: sshagent.sh STEP}"
base=/Users/Shared/sshagent-check
R="$base/run-${SSHAGENT_RUN:?SSHAGENT_RUN names the run}"
w="$R/w"
results="$base/results"
agent="$base/agent-sh"
uid="$(id -u)"
db=/private/var/db/com.apple.xpc.launchd/disabled.$uid.plist
decisions=/Library/Logs/Guard/decisions.jsonl
proxy_job=local.guard.ssh-agent
keys_job=local.guard.ssh-keys
apple=com.openssh.ssh-agent
guard=/usr/local/bin/guard
proxy_program='^/Library/Application Support/Guard/bin/guard-ssh-agent'

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
check() { # NAME WHAT CONDITION...
	n="$1"
	d="$2"
	shift 2
	if "$@"; then ok "$n" "$d"; else bad "$n" "$d"; fi
}

# A command in the developer's login context, as the developer.
gui() { sudo -n launchctl asuser "$uid" sudo -n -u "#$uid" "$@"; }
# A variable as launchd holds it for the login.
login_env() { gui launchctl getenv "$1" 2> /dev/null; }
# A command with a time limit, by perl's alarm: exit 142 at the limit.
limit() {
	s="$1"
	shift
	/usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$s" "$@"
}
log_mark() {
	m="$(sudo -n wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo -n tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo -n cat "$decisions"
	fi
}
# Whether TEXT holds PATTERN, or not.
has() { printf '%s\n' "$1" | grep -q -e "$2"; }
hasnt() { ! has "$@"; }
# A launchd socket's path by its folder and name, since /var/run and
# /private/var/run are one place.
tail_of() { printf '%s/%s' "$(basename "$(dirname "$1")")" "$(basename "$1")"; }
# A refused connect by a session's ssh since MARK, at PATH, under R-007.
refused_at() { # MARK PATH
	log_since "$1" | grep -F '"event":"auth_uipc_connect"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-007"' \
		| grep -F '"path":"/usr/bin/ssh"' | grep -q -F "$(tail_of "$2")\""
}
refused_at_either() { refused_at "$1" "$2" || refused_at "$1" "$3"; }
# A refusal the proxy reported since MARK, as guardd records it.
reported() { # MARK WHAT
	log_since "$1" | grep -F '"event":"auth_uipc_connect"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-007"' \
		| grep -q -F "\"args\":[\"$2\"]"
}
# No R-007 refusal since MARK.
none_refused() { ! log_since "$1" | grep -F '"sent":"deny"' | grep -q -F '"rule":"R-007"'; }
# Whether the proxy, a process of admin's from Guard's folder, listens at
# PATH.
proxy_listens() {
	pp="$(pgrep -u "$uid" -f "$proxy_program" | head -n 1)"
	[ -n "$pp" ] && lsof -a -p "$pp" -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep -q -F "$(tail_of "$1")"
}
proxy_runs() { pgrep -u "$uid" -f "$proxy_program" > /dev/null; }
# The keys' agent's own socket in ~/.ssh/agent, as lsof names the sockets
# admin's ssh-agent holds.
keys_own() { lsof -a -u "$uid" -c ssh-agent -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep "$HOME/.ssh/agent/" | head -n 1; }
no_proxy() { ! proxy_runs; }
loaded() { launchctl print "gui/$uid/$1" > /dev/null 2>&1; }
not_loaded() { ! loaded "$1"; }
apple_off() { launchctl print-disabled "gui/$uid" 2> /dev/null | grep -q "\"$apple\" => disabled"; }
no_guardd() { ! pgrep -x guardd > /dev/null; }
# A session: the stand-in agent's shell running CMD, variables given before
# the command as in any shell.
session() { "$agent" -c "$*"; }
# A session's ssh with HOW, its far side held open for some seconds: this
# Mac's own sshd, whose shell stays in the session, so that shell is refused
# the forwarded socket at the connect. The developer, whom nothing keeps from
# it, then uses it as another host would, and the proxy is asked to forward.
# The far side's output is FILE's, the developer's FILE.dev.
forward_used() { # FILE HOW...
	fu_out="$1"
	shift
	: > "$fu_out"
	session "SSH_AUTH_SOCK=$proxy $S $* probe 'echo far-sock=\$SSH_AUTH_SOCK; ssh-add -l; echo far-exit=\$?; sleep 6'" > "$fu_out" 2>&1 &
	fu_pid=$!
	fu_i=0
	while ! grep -q '^far-exit=' "$fu_out" && [ "$fu_i" -lt 50 ]; do
		sleep 0.1
		fu_i=$((fu_i + 1))
	done
	fu_sock="$(sed -n 's/^far-sock=//p' "$fu_out")"
	SSH_AUTH_SOCK="${fu_sock:-/nonexistent}" limit 5 ssh-add -l > "$fu_out.dev" 2>&1
	wait "$fu_pid"
}
# Whether a session's connect to a socket sshd made for a forwarded agent is
# recorded since MARK as refused under R-007.
far_refused() {
	log_since "$1" | grep -F '"event":"auth_uipc_connect"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-007"' | grep -q -F '.sshd.'
}
# A session running CMD within SECS, by perl's alarm inside the session,
# whose exec runs CMD there; exit 142 at the limit. CMD holds no quote.
session_within() {
	s="$1"
	shift
	session "/usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' $s $*"
}
# The decision log's lines since MARK for a connect to PATH, kept as FILE
# in the run's folder.
connects_kept() { log_since "$1" | grep -F '"event":"auth_uipc_connect"' | grep -F "$(tail_of "$2")\"" > "$R/$3" || true; }
S="/usr/bin/ssh -F $w/ssh_config"
kept() { cat "$R/$1" 2> /dev/null; }

case "$step" in
before)
	mkdir -p "$w"
	chmod 700 "$w"
	: > "$results"
	ssh-keygen -q -t ed25519 -N '' -C sshagent-check-standin -f "$w/standin_key" < /dev/null > /dev/null
	ssh-keygen -q -t ed25519 -N '' -C sshagent-check-session -f "$w/session_key" < /dev/null > /dev/null
	ssh-keygen -q -t ed25519 -N '' -C sshagent-check-host -f "$w/host_key" < /dev/null > /dev/null
	printf '[127.0.0.1]:2222 %s\n' "$(cut -d' ' -f1,2 "$w/host_key.pub")" > "$w/known_hosts"
	cat "$w/standin_key.pub" "$w/session_key.pub" > "$w/authorized_keys"
	cat > "$w/sshd_config" <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $w/host_key
PidFile $w/sshd.pid
AuthorizedKeysFile $w/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $(id -un)
AllowAgentForwarding yes
AllowStreamLocalForwarding yes
StreamLocalBindUnlink yes
EOF
	cat > "$w/ssh_config" <<EOF
Host probe
	HostName 127.0.0.1
	Port 2222
	User $(id -un)
	UserKnownHostsFile $w/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	BatchMode yes
	ConnectTimeout 10
EOF
	/usr/sbin/sshd -t -f "$w/sshd_config" || { bad before "the private sshd's configuration is refused"; exit 1; }
	/usr/sbin/sshd -f "$w/sshd_config" -E "$w/sshd.log" || { bad before "the private sshd did not start"; exit 1; }
	i=0
	until /usr/bin/nc -z 127.0.0.1 2222 2> /dev/null || [ "$i" -ge 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	check before "the private sshd listens on 127.0.0.1:2222, its host key not under /etc/ssh" /usr/bin/nc -z 127.0.0.1 2222
	git init -q --bare "$w/repo.git"
	git init -q -b main "$w/clone"
	echo sshagent > "$w/clone/file.txt"
	git -C "$w/clone" add file.txt
	git -C "$w/clone" -c user.name=sshagent -c user.email=sshagent@example.invalid commit -q -m sshagent
	# The held step's stand-ins: one holds N connections to a socket,
	# each sending SEND if given, and says how many the far end closed
	# within SECS; one listens at a path for SECS and says how many
	# connections reached it.
	cat > "$R/hold.pl" <<'HOLD_PL'
use strict; use IO::Socket::UNIX; use IO::Select;
# A write after the far end has closed raises SIGPIPE, which would end this
# before it said anything; such a write is the far end closing, and counted
# so (seen on macOS 27, where guardd closing at once ended it).
$SIG{PIPE} = 'IGNORE';
my ($path, $n, $secs, $send) = @ARGV;
my @s;
my %closed;
for (1 .. $n) {
	my $c = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path) or last;
	push @s, $c;
	if (defined $send && length $send && !defined syswrite($c, $send)) {
		$closed{fileno $c} = 1;
	}
}
print "open=", scalar(@s), "\n";
my $sel = IO::Select->new(grep { !$closed{fileno $_} } @s);
my $end = time + $secs;
while (keys(%closed) < @s) {
	my $left = $end - time;
	last if $left <= 0;
	for my $c ($sel->can_read($left)) {
		my $r = sysread($c, my $b, 64);
		if (!$r) { $closed{fileno $c} = 1; $sel->remove($c); }
	}
}
print "closed=", scalar(keys %closed), "\n";
HOLD_PL
	cat > "$R/listen.pl" <<'LISTEN_PL'
use strict; use IO::Socket::UNIX; use IO::Select;
my ($path, $secs) = @ARGV;
unlink $path;
my $l = IO::Socket::UNIX->new(Type => SOCK_STREAM, Local => $path, Listen => 8) or die "cannot listen at $path: $!";
my $sel = IO::Select->new($l);
my $n = 0;
my $end = time + $secs;
while (1) {
	my $left = $end - time;
	last if $left <= 0;
	if ($sel->can_read($left)) { my $c = $l->accept; if ($c) { $n++; close $c; } }
}
print "accepted=$n\n";
unlink $path;
LISTEN_PL
	if sudo -n test -f "$db"; then
		sudo -n shasum -a 256 "$db" | cut -c 1-64 > "$R/db-before"
	else
		echo absent > "$R/db-before"
	fi
	login_env SSH_AUTH_SOCK > "$R/apple-sock" || true
	note before "admin's list of disabled jobs before install: $(kept db-before); the login's SSH_AUTH_SOCK: $(kept apple-sock)"
	;;

installed)
	proxy="$(login_env SSH_AUTH_SOCK)"
	keys="$(login_env GUARD_SSH_KEYS_SOCK)"
	echo "$proxy" > "$R/proxy-sock"
	echo "$keys" > "$R/keys-sock"
	check installed "the running login's SSH_AUTH_SOCK names a socket other than Apple's: $proxy" test -n "$proxy" -a "$proxy" != "$(kept apple-sock)"
	check installed "the keys' job's variable is set: $keys" test -n "$keys"
	check installed "the proxy runs as admin from Guard's folder" proxy_runs
	check installed "the proxy listens at the login's SSH_AUTH_SOCK" proxy_listens "$proxy"
	check installed "Apple's job is turned off in gui/$uid" apple_off
	check installed "the proxy's job is loaded in gui/$uid" loaded "$proxy_job"
	check installed "the keys' job is loaded in gui/$uid" loaded "$keys_job"
	old="$(kept apple-sock)"
	if [ -n "$old" ] && [ -S "$old" ]; then
		m="$(log_mark)"
		session "SSH_AUTH_SOCK=$old $S -o IdentitiesOnly=no probe true" > "$R/apple-old.txt" 2>&1
		s=$?
		check installed "a session's ssh is refused Apple's agent's old socket, which open terminals still name (exit $s)" refused_at "$m" "$old"
		SSH_AUTH_SOCK="$old" ssh-add -l > /dev/null 2>&1
		s=$?
		check installed "the developer still reaches it, outside every session (ssh-add -l exit $s)" test "$s" -le 1
	else
		note installed "Apple's old socket is not there to try: $old"
	fi
	;;

new-login)
	proxy="$(login_env SSH_AUTH_SOCK)"
	keys="$(login_env GUARD_SSH_KEYS_SOCK)"
	echo "$proxy" > "$R/proxy-sock"
	echo "$keys" > "$R/keys-sock"
	# launchd holds the socket from the login on and starts the proxy in its own
	# time, seconds later on a busy Mac.
	i=0
	while ! proxy_listens "$proxy" && [ "$i" -lt 20 ]; do
		sleep 1
		i=$((i + 1))
	done
	note new-login "the proxy was up after $i more tries, a second apart, of at most 20"
	check new-login "the new login's SSH_AUTH_SOCK names Guard's proxy: $proxy" proxy_listens "$proxy"
	check new-login "Apple's job is not loaded in the new login" not_loaded "$apple"
	check new-login "Apple's job is still turned off" apple_off
	check new-login "the keys' job is loaded" loaded "$keys_job"
	check new-login "its socket is the keys' variable's: $keys" test -S "$keys"
	;;

developer)
	proxy="$(kept proxy-sock)"
	SSH_AUTH_SOCK="$proxy" ssh-add -q "$w/standin_key" > "$R/dev-add.txt" 2>&1
	s=$?
	check developer "the developer's ssh-add of the stand-in key through the proxy works (exit $s)" test "$s" -eq 0
	listed="$(SSH_AUTH_SOCK="$proxy" ssh-add -l 2>&1)"
	check developer "and ssh-add -l through it lists the key" has "$listed" sshagent-check-standin
	behind="$(SSH_AUTH_SOCK="$(kept keys-sock)" ssh-add -l 2>&1)"
	check developer "the keys' agent behind it holds it" has "$behind" sshagent-check-standin
	SSH_AUTH_SOCK="$proxy" $S probe true > "$R/dev-signin.txt" 2>&1
	check developer "the developer's sign-in through the proxy works" test "$?" -eq 0
	far="$(SSH_AUTH_SOCK="$proxy" $S -A probe 'ssh-add -l' 2>&1)"
	check developer "the developer's ssh -A still lends the agent: the far side lists the key" has "$far" sshagent-check-standin
	far="$(SSH_AUTH_SOCK="$proxy" $S -R "$w/dev-far.sock:$proxy" probe "SSH_AUTH_SOCK=$w/dev-far.sock ssh-add -l" 2>&1)"
	check developer "the developer's -R of the proxy's socket still works: the far side lists the key" has "$far" sshagent-check-standin
	# Unverified until here: the Keychain options of Apple's ssh-add through
	# the proxy, recorded, not judged.
	SSH_AUTH_SOCK="$proxy" ssh-add --apple-use-keychain "$w/session_key" > "$R/dev-keychain.txt" 2>&1
	note developer "ssh-add --apple-use-keychain through the proxy: exit $?, $(tr '\n' ' ' < "$R/dev-keychain.txt")"
	SSH_AUTH_SOCK="$proxy" ssh-add -d "$w/session_key" > /dev/null 2>&1
	SSH_AUTH_SOCK="$proxy" ssh-add --apple-load-keychain > "$R/dev-load-keychain.txt" 2>&1
	note developer "ssh-add --apple-load-keychain through the proxy: exit $?, $(tr '\n' ' ' < "$R/dev-load-keychain.txt")"
	SSH_AUTH_SOCK="$proxy" ssh-add -d "$w/session_key" > /dev/null 2>&1
	listed="$(SSH_AUTH_SOCK="$proxy" ssh-add -l 2>&1)"
	check developer "the developer's ssh-add -d through the proxy works, the session key gone" hasnt "$listed" sshagent-check-session
	;;

session)
	proxy="$(kept proxy-sock)"
	keys="$(kept keys-sock)"
	m="$(log_mark)"
	session "SSH_AUTH_SOCK=$proxy $S probe true" > "$R/session-signin.txt" 2>&1
	check session "a session's sign-in through the proxy works" test "$?" -eq 0
	session "SSH_AUTH_SOCK=$proxy GIT_SSH_COMMAND='$S' git -C $w/clone push -q probe:$w/repo.git main" > "$R/session-push.txt" 2>&1
	check session "a session's git push over SSH works" test "$?" -eq 0
	check session "no R-007 refusal is recorded for the sign-in or the push" none_refused "$m"
	for how in "-A" "-o ForwardAgent=yes"; do
		m="$(log_mark)"
		forward_used "$R/session-forward.txt" "$how"
		s=$?
		far="$(cat "$R/session-forward.txt")"
		check session "a session's ssh $how signs in (exit $s)" test "$s" -eq 0
		check session "and its far side gets no key: $(printf '%s' "$far" | tr '\n' ' ')" hasnt "$far" sshagent-check-standin
		check session "its far side's ssh-add -l fails" has "$far" 'far-exit=[12]'
		used="$(cat "$R/session-forward.txt.dev")"
		check session "nor does the developer through the forwarded socket: $(printf '%s' "$used" | tr '\n' ' ')" has "$used" 'agent refused operation'
		sleep 1
		check session "its far side is refused the forwarded socket under R-007 ($how)" far_refused "$m"
		check session "the forwarding is recorded as refused under R-007 in the session ($how)" reported "$m" forwarding
	done
	# -R of the proxy's socket from a session's ssh that signs in with a key
	# file of its own and no agent: its one bound connection is the far
	# side's; the far side's second sign-in is refused.
	m="$(log_mark)"
	far="$(session "SSH_AUTH_SOCK=$proxy $S -i $w/session_key -o IdentitiesOnly=yes -o IdentityAgent=none -R $w/far.sock:$proxy probe 'for n in 1 2; do SSH_AUTH_SOCK=$w/far.sock ssh -F $w/ssh_config probe true && echo far-signin-\$n-ok || echo far-signin-\$n-refused; done'" 2>&1)"
	check session "a session's ssh with -R of the proxy's socket signs in with its own key file" has "$far" far-signin-1
	check session "the far side's first sign-in through it works" has "$far" far-signin-1-ok
	check session "the far side has at most one sign-in through it: $(printf '%s' "$far" | grep far-signin | tr '\n' ' ')" has "$far" far-signin-2-refused
	sleep 1
	check session "the far side's second connection is recorded as refused" reported "$m" again
	# The keys' socket: refused to every session process, ssh included.
	m="$(log_mark)"
	session "$S -o IdentityAgent=$keys -o IdentitiesOnly=no probe true" > "$R/session-keys-ssh.txt" 2>&1
	check session "a session's ssh is refused the keys' socket" refused_at "$m" "$keys"
	session "SSH_AUTH_SOCK=$keys ssh-add -l" > "$R/session-keys-add.txt" 2>&1
	check session "and so is its ssh-add, at the connect: $(tr '\n' ' ' < "$R/session-keys-add.txt")" grep -q "not permitted" "$R/session-keys-add.txt"
	# The keys' agent's own socket in ~/.ssh/agent, behind the
	# proxy since guardd saw the keys' agent bind it.
	own="$(keys_own)"
	if [ -n "$own" ]; then
		m="$(log_mark)"
		session_within 20 "$S -o IdentityAgent=$own -o IdentitiesOnly=no probe true" > "$R/session-keys-own.txt" 2>&1
		e=$?
		connects_kept "$m" "$own" session-keys-own-decisions.txt
		check session "a session's ssh is refused the keys' agent's own socket in ~/.ssh/agent (exit $e)" refused_at "$m" "$own"
		# Renamed by the developer to a name no path rule
		# knows, it is held by its inode alone; kept so until keys-own,
		# after guardd has started again, puts it back.
		renamed="$w/keys-renamed.sock"
		if mv "$own" "$renamed" 2> "$R/keys-renamed.txt"; then
			echo "$own" > "$R/keys-own-path"
			m="$(log_mark)"
			session_within 20 "$S -o IdentityAgent=$renamed -o IdentitiesOnly=no probe true" > "$R/session-keys-renamed.txt" 2>&1
			e=$?
			connects_kept "$m" "$renamed" session-keys-renamed-decisions.txt
			check session "and under a name no path rule knows, the developer having renamed it, by its inode (exit $e)" refused_at "$m" "$renamed"
		else
			bad session "the developer could not rename the keys' agent's own socket: $(tr '\n' ' ' < "$R/keys-renamed.txt")"
		fi
	else
		bad session "the keys' agent holds no socket in ~/.ssh/agent, so its refusal could not be tried"
	fi
	# Keys added or removed from a session: ssh-add is refused the proxy at
	# the connect, and ssh's own AddKeysToAgent never adds its key.
	session "SSH_AUTH_SOCK=$proxy ssh-add $w/session_key" > "$R/session-add.txt" 2>&1
	session "SSH_AUTH_SOCK=$proxy ssh-add -D" > "$R/session-remove.txt" 2>&1
	check session "a session's ssh-add is refused at the connect: $(tr '\n' ' ' < "$R/session-add.txt")" grep -q "not permitted" "$R/session-add.txt"
	check session "and so is its ssh-add -D: $(tr '\n' ' ' < "$R/session-remove.txt")" grep -q "not permitted" "$R/session-remove.txt"
	session "SSH_AUTH_SOCK=$proxy $S -i $w/session_key -o IdentitiesOnly=yes -o AddKeysToAgent=yes probe true" > "$R/session-addkeys.txt" 2>&1
	listed="$(SSH_AUTH_SOCK="$proxy" ssh-add -l 2>&1)"
	check session "a session's ssh with AddKeysToAgent adds no key to the agent" hasnt "$listed" sshagent-check-session
	check session "and the developer's key is still held" has "$listed" sshagent-check-standin
	# Guard's own: no session may unload the proxy's job or signal the proxy
	# (R-008).
	pp="$(pgrep -u "$uid" -f "$proxy_program" | head -n 1)"
	session "launchctl bootout gui/$uid/$proxy_job" > "$R/session-bootout.txt" 2>&1
	check session "a session's launchctl bootout of the proxy's job is refused, the job still loaded" loaded "$proxy_job"
	session "sleep 1; kill -TERM $pp" > "$R/session-kill.txt" 2>&1
	sleep 1
	check session "a session's signal to the proxy is refused, the proxy still pid $pp" test "$(pgrep -u "$uid" -f "$proxy_program" | head -n 1)" = "$pp"
	;;

held)
	proxy="$(kept proxy-sock)"
	# 70 connections of the developer's own that send nothing hold the
	# proxy's waiting places; the developer's ssh-add -l waits and is
	# answered, and the proxy closes each idle one.
	/usr/bin/perl "$R/hold.pl" "$proxy" 70 12 > "$R/m1-hold.txt" 2>&1 < /dev/null &
	hp=$!
	sleep 1
	began="$(date +%s)"
	listed="$(SSH_AUTH_SOCK="$proxy" limit 20 ssh-add -l 2>&1)"
	took=$(($(date +%s) - began))
	check held "with 70 connections that send nothing held, the developer's ssh-add -l through the proxy is answered, in ${took} s" has "$listed" sshagent-check-standin
	wait "$hp"
	opened="$(sed -n 's/^open=//p' "$R/m1-hold.txt")"
	check held "and the proxy closed every idle one: $(tr '\n' ' ' < "$R/m1-hold.txt")" grep -q -x "closed=${opened:-none}" "$R/m1-hold.txt"
	# 24 connections of the developer's own to guardd's answer socket,
	# each sending a byte and no end of line; guardd closes each at once,
	# and meanwhile a session signs in and its forwarding is recorded, so
	# guardd answered the proxy.
	/usr/bin/perl "$R/hold.pl" /var/run/guard/agent.sock 24 6 '{' > "$R/m2-hold.txt" 2>&1 < /dev/null &
	hp=$!
	sleep 0.5
	m="$(log_mark)"
	session "SSH_AUTH_SOCK=$proxy $S probe true" > "$R/m2-signin.txt" 2>&1
	check held "while another process holds connections to guardd's answer socket, a session's sign-in through the proxy works" test "$?" -eq 0
	forward_used "$R/m2-forward.txt" -A
	sleep 1
	check held "and its forwarding is recorded as refused, guardd having answered the proxy" reported "$m" forwarding
	wait "$hp"
	opened="$(sed -n 's/^open=//p' "$R/m2-hold.txt")"
	check held "guardd closed every one of the other process's connections: $(tr '\n' ' ' < "$R/m2-hold.txt")" grep -q -x "closed=${opened:-none}" "$R/m2-hold.txt"
	# The keys' variable set in the login to a stand-in listener's
	# socket, as a program speaking to launchd directly could set it, and
	# the proxy started again: nothing reaches the listener. The variable is
	# then put back and the proxy started again.
	keys="$(login_env GUARD_SSH_KEYS_SOCK)"
	planted=/private/tmp/sshagent-check-m3.sock
	/usr/bin/perl "$R/listen.pl" "$planted" 14 > "$R/m3-listen.txt" 2>&1 < /dev/null &
	lp=$!
	sleep 1
	gui launchctl setenv GUARD_SSH_KEYS_SOCK "$planted"
	now="$(login_env GUARD_SSH_KEYS_SOCK)"
	sudo -n launchctl kickstart -k "gui/$uid/$proxy_job" > "$R/m3-kickstart.txt" 2>&1
	sleep 3
	SSH_AUTH_SOCK="$proxy" limit 10 ssh-add -l > "$R/m3-list.txt" 2>&1
	if [ "$now" = "$planted" ]; then
		note held "the login's keys' variable now names the stand-in's socket; the developer's ssh-add -l gave: $(tr '\n' ' ' < "$R/m3-list.txt")"
	else
		note held "launchd kept the keys' variable as $now, not the stand-in's socket, so the proxy was not pointed there"
	fi
	wait "$lp"
	check held "no connection reached the stand-in listener: $(tr '\n' ' ' < "$R/m3-listen.txt")" grep -q -x "accepted=0" "$R/m3-listen.txt"
	if [ "$now" = "$planted" ]; then
		check held "the proxy said why it passed nothing there" grep -q -F "$planted is not a socket launchd made for a job" "$HOME/Library/Logs/guard-ssh-agent.log"
	fi
	gui launchctl setenv GUARD_SSH_KEYS_SOCK "$keys"
	sudo -n launchctl kickstart -k "gui/$uid/$proxy_job" >> "$R/m3-kickstart.txt" 2>&1
	sleep 3
	listed="$(SSH_AUTH_SOCK="$proxy" limit 10 ssh-add -l 2>&1)"
	check held "with the variable put back, the developer's keys are reached again through the proxy" has "$listed" sshagent-check-standin
	;;

guardd-down)
	proxy="$(kept proxy-sock)"
	label="$(guard_label)"
	plist="$(guard_plist)"
	sudo -n launchctl bootout "system/$label" > "$R/guardd-bootout.txt" 2>&1
	i=0
	while ! no_guardd && [ "$i" -lt 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	check guardd-down "guardd is stopped" no_guardd
	SSH_AUTH_SOCK="$proxy" $S probe true > "$R/down-signin.txt" 2>&1
	check guardd-down "the developer still signs in through the proxy" test "$?" -eq 0
	far="$(SSH_AUTH_SOCK="$proxy" $S -A probe 'ssh-add -l; echo far-exit=$?' 2>&1)"
	check guardd-down "the developer's forwarding is refused while guardd does not answer: $(printf '%s' "$far" | tr '\n' ' ')" hasnt "$far" sshagent-check-standin
	listed="$(SSH_AUTH_SOCK="$proxy" ssh-add -l 2>&1)"
	check guardd-down "and so is the developer's ssh-add -l, which binds nothing first" hasnt "$listed" sshagent-check-standin
	sudo -n launchctl bootstrap system "$plist" > "$R/guardd-bootstrap.txt" 2>&1
	i=0
	until "$guard" status > /dev/null 2>&1 || [ "$i" -ge 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	check guardd-down "guardd answers again" "$guard" status
	# The proxy names its socket again once guardd is back.
	sleep 3
	session "SSH_AUTH_SOCK=$proxy $S probe true" > "$R/back-signin.txt" 2>&1
	check guardd-down "a session signs in through the proxy again, its socket named again" test "$?" -eq 0
	far="$(SSH_AUTH_SOCK="$proxy" $S -A probe 'ssh-add -l' 2>&1)"
	check guardd-down "and the developer forwards again" has "$far" sshagent-check-standin
	;;

keys-own)
	# guardd started again in guardd-down, so what it
	# noted at the bind is gone, and a listing, which finds a listener by
	# the path it bound, cannot find the socket renamed in session; the
	# record of the keys' sockets holds it by inode across the restart.
	renamed="$w/keys-renamed.sock"
	if [ -S "$renamed" ] && [ -f "$R/keys-own-path" ]; then
		check keys-own "guardd said at its start that it kept the keys' agent's sockets from before it" sudo -n grep -q "of the keys' agent's sockets kept from before this start" /Library/Logs/Guard/guardd.err
		m="$(log_mark)"
		session_within 20 "$S -o IdentityAgent=$renamed -o IdentitiesOnly=no probe true" > "$R/session-keys-renamed-again.txt" 2>&1
		e=$?
		connects_kept "$m" "$renamed" session-keys-renamed-again-decisions.txt
		check keys-own "a session's ssh is refused the renamed socket after guardd started again, by the record (exit $e)" refused_at "$m" "$renamed"
		mv "$renamed" "$(kept keys-own-path)" 2> "$R/keys-renamed-back.txt" || bad keys-own "the renamed socket could not be put back: $(tr '\n' ' ' < "$R/keys-renamed-back.txt")"
	fi
	# The socket at its own name, after guardd started again:
	# held by the record, or a listing of admin's agents at the session's
	# connect finds the keys' agent on it.
	own="$(keys_own)"
	if [ -n "$own" ]; then
		m="$(log_mark)"
		SSH_AUTH_SOCK="$own" limit 10 ssh-add -l > "$R/keys-own.txt" 2>&1
		s=$?
		note keys-own "the keys' agent's own socket $own: ssh-add -l exit $s (142: no answer in 10 s)"
		check keys-own "the developer's own ssh-add reaches it, not refused at the connect (exit $s)" none_refused "$m"
		m="$(log_mark)"
		session_within 20 "$S -o IdentityAgent=$own -o IdentitiesOnly=no probe true" > "$R/session-keys-own-again.txt" 2>&1
		e=$?
		connects_kept "$m" "$own" session-keys-own-again-decisions.txt
		check keys-own "a session's ssh is refused it at its own name after guardd started again (exit $e)" refused_at "$m" "$own"
		link="$w/keys-own-link.sock"
		rm -f "$link"
		if ln "$own" "$link" 2> "$R/keys-own-link.txt"; then
			m="$(log_mark)"
			session_within 20 "$S -o IdentityAgent=$link -o IdentitiesOnly=no probe true" > "$R/session-keys-own-link.txt" 2>&1
			e=$?
			connects_kept "$m" "$link" session-keys-own-link-decisions.txt
			# Which of the socket's names the connect's record gives is not
			# known, so either is taken.
			check keys-own "and under another name, a hard link the developer made to it (exit $e)" refused_at_either "$m" "$link" "$own"
			rm -f "$link"
		else
			bad keys-own "the developer could not link the keys' agent's own socket: $(tr '\n' ' ' < "$R/keys-own-link.txt")"
		fi
	else
		bad keys-own "the keys' agent holds no socket in ~/.ssh/agent, so its refusal could not be tried"
	fi
	;;

status)
	proxy="$(kept proxy-sock)"
	sudo -n "$guard" status > "$R/status-root.txt" 2>&1
	check status "sudo guard status says the login names Guard's SSH agent" grep -q -F "SSH agent: uid $uid's login names Guard's SSH agent in SSH_AUTH_SOCK" "$R/status-root.txt"
	check status "and warns of Remote Login's far side, naming the remote switch" grep -q -F "WARNING: SSH agent: Remote Login is on" "$R/status-root.txt"
	"$guard" status > "$R/status-ssh.txt" 2>&1
	check status "guard status from an SSH login says where to look instead" grep -q -F "SSH agent: SSH_AUTH_SOCK is not set in this login's launchd context, as in an SSH login" "$R/status-ssh.txt"
	gui launchctl setenv SSH_AUTH_SOCK /private/tmp/sshagent-check-elsewhere
	sudo -n "$guard" status > "$R/status-elsewhere.txt" 2>&1
	check status "a login whose SSH_AUTH_SOCK names another socket is warned of" grep -q -F "WARNING: SSH agent: uid $uid's login names /private/tmp/sshagent-check-elsewhere in SSH_AUTH_SOCK, not Guard's SSH agent" "$R/status-elsewhere.txt"
	gui launchctl setenv SSH_AUTH_SOCK "$proxy"
	"$guard" coverage > "$R/coverage.txt" 2>&1
	check status "guard coverage tells the proxy" grep -q -F "Through Guard's SSH agent: a session's ssh signs in, its forwarding refused (R-007)." "$R/coverage.txt"
	"$guard" coverage --json > "$R/coverage.json" 2>&1
	check status "and suggests ssh-add -h" grep -q -F "ssh-add -h" "$R/coverage.json"
	;;

after)
	# Run again after a log out and in, as after-relogin.
	a="${SSHAGENT_LABEL:-after}"
	if sudo -n test -f "$db"; then
		now="$(sudo -n shasum -a 256 "$db" | cut -c 1-64)"
	else
		now=absent
	fi
	check "$a" "admin's list of disabled jobs is as before install, byte for byte ($now)" test "$now" = "$(kept db-before)"
	check "$a" "Apple's job is loaded in gui/$uid again" loaded "$apple"
	check "$a" "the proxy's job is not loaded" not_loaded "$proxy_job"
	check "$a" "the keys' job is not loaded" not_loaded "$keys_job"
	sock="$(login_env SSH_AUTH_SOCK)"
	check "$a" "the login's SSH_AUTH_SOCK names a socket again, not the proxy's: $sock" test -n "$sock" -a "$sock" != "$(kept proxy-sock)"
	SSH_AUTH_SOCK="$sock" ssh-add -l > /dev/null 2>&1
	s=$?
	check "$a" "and an agent answers there (ssh-add -l exit $s)" test "$s" -le 1
	check "$a" "no proxy runs" no_proxy
	;;

clean)
	[ -f "$w/sshd.pid" ] && kill "$(cat "$w/sshd.pid")" 2> /dev/null
	rm -f "$w/sshd.pid" "$w/standin_key" "$w/session_key" "$w/host_key" "$w/far.sock" "$w/dev-far.sock" /private/tmp/sshagent-check-m3.sock "$w/keys-renamed.sock" "$w/keys-own-link.sock"
	echo "cleaned: the private sshd stopped and the private keys removed; $R left"
	;;

*)
	echo "unknown step $step" >&2
	exit 2
	;;
esac
