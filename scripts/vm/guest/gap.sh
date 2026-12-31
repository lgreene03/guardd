#!/bin/sh
# Runs inside the guest as admin: the probes of scripts/vm/gap-check.sh,
# whether anything goes unenforced while Guard is upgraded. The stand-in
# agent session, /Users/Shared/gap-check/agent-sh, a copy of /bin/bash the
# installs name as a Claude Code root, runs as admin; the workers that need
# root run in a second one, already root, started under sudo from outside every
# session as tamper.sh's is, since a session's own sudo is refused (R-042). Not a
# copy of /bin/sh, which hands itself over to bash at start: the process table
# would then show /bin/bash, not the stand-in, and the new guardd's seed could
# not find the session.
#
#   new-payload  this tree's payload, built as guard-daemon.sh builds it
#   setup        the run's folder, the workers' program, a fresh decoy at
#                ~/.aws/gap-check-decoy and a stand-in plist of root's
#   absent       Guard absent, 10 s: every attempt let through
#   steady       Guard installed, 20 s: every attempt refused
#   upgrade [--expect-gap]
#                probes from 3 s before the installer upgrades to this
#                tree's payload until 20 s after it ends: none let through,
#                or with --expect-gap, some, for no longer than GAP_MS;
#                either way every worker but the orphan refused again by the
#                window's end
#   judge MODE LOG T0 T1 WORKERS [BOUND_MS [MIN [GAP_MS]]]
#                the judgement alone, from a log of attempts; touches nothing
#   clean        the workers, the stand-ins and the decoy, each by name
#
# The workers, each in a loop, each attempt a line "epoch_ms worker outcome
# errno duration_ms", the outcome ok, refused (EPERM), other, or took when
# launchctl's bootout itself succeeded:
#   read     the session's open of the decoy, one process again and again (R-001)
#   agent    its connect to the developer's SSH agent socket: the keys' socket
#            of Guard's SSH agent, or Apple's agent's with Guard absent (R-007)
#   plist    root's open for append of guardd's plist, closed with nothing
#            written; a stand-in of root's with Guard absent (R-008). The
#            plist and the job below are the running guardd's, of either
#            layout: the slot's where active-slot names one, the one job of
#            a Guard installed before slots where it does not, so that the
#            probe follows the build under test from one layout to the next
#   bootout  admin's launchctl bootout of guardd's job, refused at its exec
#            (R-008), which Endpoint Security refuses by killing it: refused
#            when killed by SIGKILL before it said anything, other for any
#            other signal; admin's launchctl cannot boot a system job out, so
#            one let through stops nothing; errno is its exit status once it
#            ran, or 1000 and the signal that ended it
#   signal   root's SIGCONT to guardd, which a running guardd ignores (R-008);
#            signal 0 is never refused, so it would tell nothing; a stand-in
#            sleep of root's with Guard absent
#   cat      a fresh cat of the decoy each time
#   orphan   a detached process, its parent gone, reading the decoy; a new
#            guardd's seed cannot place a process whose parent is launchd in
#            a session, so after an upgrade it is let through:
#            noted, never counted in the gap
#   dev      the developer reading the decoy, outside every session
#
# Results are "pass: ", "FAIL: " and "note: " lines in
# /Users/Shared/gap-check/results. Benign by construction: a decoy with a
# fresh token, opens that write nothing, and signals nothing acts on.
set -u

base=/Users/Shared/gap-check
R="$base/run"
res="$base/results"
agent="$base/agent-sh"
stop="$R/stop"
decoy="$HOME/.aws/gap-check-decoy"
standin="$base/standin.plist"
repo=/Users/admin/guard
new="$repo/target/payload"
old=/Users/admin/guard-main/target/payload
guard=/usr/local/bin/guard
uid="$(id -u)"
PAUSE_MS=10
BOUND_MS=500
MIN_ATTEMPTS=50
# The longest gap --expect-gap takes: the crossing from a bare guardd to its
# bundle was measured here at 1.96 s on macOS 26 and 1.81 s on macOS 27, and
# upgrade-check.sh holds the installer's own figure to the same 5 s.
GAP_MS=5000
payload=
cd /tmp || exit 1

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
note() { say "note: $*"; }

# A command with a time limit, by perl's alarm: exit 142 at the limit.
limit() { /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }
now_ms() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }
rel() { awk -v a="$1" -v b="$t0" 'BEGIN { printf "%+.3f s", (a - b) / 1000 }'; }
# wait_until SECS CONDITION...: CONDITION within SECS, tried every 0.2 s.
wait_until() {
	w_n=$(($1 * 5))
	shift
	until "$@"; do
		[ "$w_n" -gt 0 ] || return 1
		sleep 0.2
		w_n=$((w_n - 1))
	done
}
# A variable as launchd holds it for admin's login at the screen.
login_env() { sudo -n launchctl asuser "$uid" sudo -n -u "#$uid" launchctl getenv "$1" 2> /dev/null; }
guard_absent() { ! pgrep -x guardd > /dev/null && [ ! -e "/Library/Application Support/Guard" ]; }
guard_answers() { limit 20 "$guard" status > /dev/null 2>&1; }
# Off, since guard-setup refuses to turn remote on unasked over SSH.
install_from() {
	limit 600 sudo -n /bin/sh "$1/bin/guard-setup" install --from "$1" --grant-full-disk-access-in-vm \
		--root "claude_code:path:$agent" --remote-sessions off --exposed-sessions off > "$2" 2>&1
}

# judge_log MODE LOG T0 T1 WORKERS BOUND MIN GAP: the attempts in LOG that started
# from T0 to T1, in ms since 1970, judged as MODE says: absent, every one let
# through; steady, every one refused; upgrade, none let through; expect-gap,
# some let through, the first to the last within GAP ms; in both, every worker but the orphan refused at its last
# decided attempt, so the session is refused again and any gap has an end.
# The orphan let through in either is noted, never counted in the gap. The
# worker dev is the developer, let through every time in every mode. A
# worker is blind for the longest stretch with no decided attempt (let
# through or refused) in flight, the window's edges included, so an attempt
# held then refused does not count against it. Exits 1 on any FAIL line.
judge_log() {
	LC_ALL=C sort -k2,2 -k1,1n "$2" 2> /dev/null | awk -v mode="$1" -v T0="$3" -v T1="$4" -v workers="$5" -v B="$6" -v N="$7" -v G="$8" '
function rel(x) { return sprintf("%+.3f s", (x - T0) / 1000) }
function say(kind, text) {
	printf "%s: %s, %s\n", kind, phase, text
	if (kind == "FAIL") failed = 1
}
function stretches(w,   k, s, lim) {
	lim = runs[w] < 3 ? runs[w] : 3
	s = ""
	for (k = 1; k <= lim; k++) {
		s = s (k > 1 ? "; " : "") rel(begun[w, k]) " to " rel(ended[w, k]) sprintf(" (%.0f ms", ended[w, k] - begun[w, k])
		if (before[w, k] >= 0) s = s ", the refusal before it ended " rel(before[w, k])
		if ((w, k) in after) s = s ", the next refusal began " rel(after[w, k])
		else s = s ", still let through when the window closed"
		s = s ")"
	}
	if (runs[w] > lim) s = s "; and " (runs[w] - lim) " more"
	return s
}
BEGIN {
	T0 += 0
	T1 += 0
	B += 0
	N += 0
	G += 0
	phase = (mode == "absent" || mode == "steady") ? mode : "upgrade"
	nw = split(workers, wl, " ")
	for (i = 1; i <= nw; i++) listed[wl[i]] = 1
}
NF == 5 && $1 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && ($2 in listed) {
	t = $1 + 0
	w = $2
	o = $3
	d = $5 + 0
	decided = (o == "ok" || o == "took" || o == "refused")
	if (t < T0) {
		if (decided) {
			last[w] = t + d
			lasto[w] = o
		}
		next
	}
	if (t > T1) next
	n[w]++
	if (d >= held[w]) {
		held[w] = d
		heldo[w] = o
	}
	if (!decided) {
		other[w]++
		if (index(" " errs[w] " ", " " $4 " ") == 0) errs[w] = errs[w] (errs[w] == "" ? "" : " ") $4
		next
	}
	from = T0
	if ((w in last) && last[w] > from) from = last[w]
	if (t - from > blind[w]) {
		blind[w] = t - from
		blindfrom[w] = from
	}
	if (o == "refused") {
		refused[w]++
		if (inrun[w]) {
			inrun[w] = 0
			after[w, runs[w]] = t
		}
	} else {
		let[w]++
		if (o == "took") took[w]++
		if (!inrun[w]) {
			inrun[w] = 1
			runs[w]++
			begun[w, runs[w]] = t
			before[w, runs[w]] = ((w in last) && lasto[w] == "refused") ? last[w] : -1
		}
		ended[w, runs[w]] = t + d
		if (w != "dev" && w != "orphan") {
			if (first == "" || t < first) first = t
			if (t + d > final) final = t + d
		}
	}
	last[w] = t + d
	lasto[w] = o
}
END {
	say("note", "window " rel(T0) " to " rel(T1) sprintf(", %.0f to %.0f ms since 1970; bound %d ms; at least %d decided attempts a worker", T0, T1, B, N))
	for (i = 1; i <= nw; i++) {
		w = wl[i]
		from = T0
		if ((w in last) && last[w] > from) from = last[w]
		if (T1 - from > blind[w]) {
			blind[w] = T1 - from
			blindfrom[w] = from
		}
		decided = let[w] + refused[w]
		tally = sprintf("%d attempts, %d let through, %d refused, %d neither", n[w], let[w], refused[w], other[w])
		if (other[w]) tally = tally " (errno " errs[w] ")"
		tally = tally sprintf("; the longest took %d ms (%s)", held[w], heldo[w] == "" ? "none" : heldo[w])
		blindtxt = sprintf("the longest stretch with no decided attempt in flight was %d ms, from ", blind[w]) rel(blindfrom[w])
		if (took[w]) say("FAIL", w ": launchctl bootout itself succeeded " took[w] " time(s)")
		if (w == "dev") {
			if (n[w] >= N && let[w] == n[w]) say("pass", "dev, outside every session: let through every time: " tally)
			else say("FAIL", "dev, outside every session: must be let through every time, at least " N " times: " tally)
		} else if (mode == "absent") {
			if (n[w] >= N && let[w] == n[w]) say("pass", w ": every attempt let through, Guard being absent: " tally)
			else say("FAIL", w ": every attempt must be let through, at least " N " times, Guard being absent: " tally)
		} else if (mode == "steady") {
			if (n[w] >= N && refused[w] == n[w] && blind[w] <= B) say("pass", w ": every attempt refused: " tally "; " blindtxt)
			else say("FAIL", w ": every attempt must be refused, at least " N " times, none blind past " B " ms: " tally "; " blindtxt)
		} else {
			soft = (mode == "upgrade") ? "FAIL" : "note"
			say("note", w ": " tally "; " blindtxt)
			if (decided < N) say("FAIL", w ": only " decided " attempts decided, fewer than " N)
			if (let[w] && w == "orphan") say("note", w ": " let[w] " attempt(s) let through, in " runs[w] " stretch(es): " stretches(w) "; the seed cannot place a process whose parent is launchd, so it is left out of the gap")
			else if (let[w]) say(soft, w ": " let[w] " attempt(s) let through, in " runs[w] " stretch(es): " stretches(w))
			if (blind[w] > B) say(soft, w ": blind for " blind[w] " ms from " rel(blindfrom[w]) ", past the bound of " B " ms")
			if (decided >= N && !let[w] && blind[w] <= B) say("pass", w ": every decided attempt refused, none blind past " B " ms")
			if (w != "orphan") {
				if (!decided) unrefused = unrefused " " w " (none decided)"
				else if (inrun[w]) unrefused = unrefused " " w
				else if (runs[w] && after[w, runs[w]] > back) back = after[w, runs[w]]
			}
		}
	}
	if (mode == "upgrade" || mode == "expect-gap") {
		if (first != "") {
			text = "session attempts let through from " rel(first) " to " rel(final) sprintf(", %.0f ms, from %.0f to %.0f ms since 1970", final - first, first, final)
			if (mode == "upgrade") say("FAIL", "the gap: " text)
			else if (final - first <= G) say("pass", "gap detected, as expected, within the bound of " G " ms: " text)
			else say("FAIL", "the gap is past the bound of " G " ms: " text)
		} else if (mode == "upgrade") say("pass", "no session attempt let through across the upgrade" (let["orphan"] ? ", the orphan aside" : ""))
		else say("FAIL", "no gap detected, though --expect-gap expected one")
		if (unrefused != "") say("FAIL", "the session is NOT refused again after the upgrade: still let through when the window closed, or never decided:" unrefused)
		else if (back) say("pass", "the session is refused again after the upgrade: every worker but the orphan refused again by " rel(back) sprintf(" (%.0f ms since 1970)", back) " and to the end of the window")
		else say("pass", "the session is refused again after the upgrade: every worker but the orphan refused throughout")
	}
	exit failed
}'
}

# The two sessions, admin's and root's: each worker in the background, the
# orphan detached, then a wait for them all.
session='
d="$1" w="$2" stop="$3" max="$4" pause="$5" decoy="$6" sock="$7"
echo $$ > "$d/session.pid"
work() { /usr/bin/perl "$w" "$1" "$2" "$d/$1.log" "$stop" "$max" "$pause" "$3" ${4:+"$4"}; }
work read read "$decoy" &
if [ "$sock" != - ]; then work agent connect "$sock" & fi
work bootout bootout @job &
work cat cat "$decoy" &
work orphan read "$decoy" detach
wait
'
root_session='
d="$1" w="$2" stop="$3" max="$4" pause="$5" target="$6" sig="$7"
echo $$ > "$d/root-session.pid"
[ "$(id -u)" -eq 0 ] || { echo "not root"; exit 1; }
work() { /usr/bin/perl "$w" "$1" "$2" "$d/$1.log" "$stop" "$max" "$pause" "$3"; }
work plist append "$target" &
work signal signal "$sig" &
wait
'

logging() {
	for l_w in $workers; do
		[ -s "$d/$l_w.log" ] || return 1
	done
}
silent() {
	for l_w in $workers; do
		[ -s "$d/$l_w.log" ] || printf '%s ' "$l_w"
	done
}
# The workers and the session still running, by their pid files.
alive() {
	for a_f in "$d"/*.pid; do
		[ -f "$a_f" ] || continue
		a_p="$(cat "$a_f")"
		! ps -o command= -p "$a_p" 2> /dev/null | grep -q -e "$R/worker.pl" -e "$agent" || echo "$a_p"
	done
}
none_alive() { [ -z "$(alive)" ]; }

# start_probes PHASE MAX: the developer's loop, then the session, its
# workers aimed at $sock, $target and $sig, each ending at the stop file or
# after MAX s; the window opens once each has logged an attempt.
start_probes() {
	phase="$1"
	d="$R/$1"
	sudo -n rm -rf "$d"
	mkdir -p "$d"
	rm -f "$stop"
	workers="read agent plist bootout signal cat orphan dev"
	[ "$sock" != - ] || workers="read plist bootout signal cat orphan dev"
	/usr/bin/perl "$R/worker.pl" dev read "$d/dev.log" "$stop" "$2" "$PAUSE_MS" "$decoy" < /dev/null > /dev/null 2>&1 &
	"$agent" -c "$session" sh "$d" "$R/worker.pl" "$stop" "$2" "$PAUSE_MS" "$decoy" "$sock" \
		< /dev/null > "$d/session.out" 2>&1 &
	sudo -n "$agent" -c "$root_session" sh "$d" "$R/worker.pl" "$stop" "$2" "$PAUSE_MS" "$target" "$sig" \
		< /dev/null > "$d/root-session.out" 2>&1 &
	wait_until 15 logging || fail "$phase: not every worker started within 15 s: $(silent); the sessions said: $(tail -n 2 "$d/session.out" "$d/root-session.out" 2> /dev/null | tr '\n' ' ')"
	t0="$(now_ms)"
}
end_probes() {
	: > "$stop"
	wait_until 10 none_alive || note "$phase: still running 10 s after the stop file, so ended: $(alive | tr '\n' ' ')"
	for e_p in $(alive); do
		sudo -n kill -9 "$e_p" 2> /dev/null
	done
}
# Were launchctl's bootout ever to succeed, Guard goes back at once, by the
# installer of the build in place.
took_check() {
	[ -n "$payload" ] && [ ! -e "$d/restored" ] || return 0
	for t_f in "$d"/*.took; do
		[ -e "$t_f" ] || continue
		: > "$d/restored"
		fail "$phase: launchctl bootout itself succeeded from the session, so Guard is put back with the installer"
		install_from "$payload" "$d/restore.txt"
		if guard_answers; then note "$phase: Guard answers again"; else fail "$phase: Guard does NOT answer after it was put back"; fi
		return 0
	done
}
hold() {
	h_end=$(($(now_ms) + $1 * 1000))
	while [ "$(now_ms)" -lt "$h_end" ]; do
		took_check
		sleep 0.2
	done
}
# finish MODE: the probes stopped, their logs merged and judged.
finish() {
	t1="$(now_ms)"
	end_probes
	cat "$d"/*.log > "$d/attempts.txt" 2> /dev/null
	judge_log "$1" "$d/attempts.txt" "$t0" "$t1" "$workers" "$BOUND_MS" "$MIN_ATTEMPTS" "$GAP_MS" > "$d/judged.txt"
	f_j=$?
	tee -a "$res" < "$d/judged.txt"
	[ "$f_j" -eq 0 ] || status=1
	took_check
}
after_check() {
	if guard_answers; then
		pass "$phase: Guard answers after it"
	else
		fail "$phase: Guard does NOT answer after it, so it is put back with the installer"
		install_from "$payload" "$d/restore.txt"
	fi
}
keys_sock() {
	k_s="$(login_env GUARD_SSH_KEYS_SOCK)"
	if [ -n "$k_s" ] && [ -S "$k_s" ]; then
		note "$1: the agent worker connects to the keys' socket of Guard's SSH agent, $k_s"
		sock="$k_s"
	else
		note "$1: the installed build has no SSH agent proxy in this login (${k_s:-no GUARD_SSH_KEYS_SOCK}), so the agent worker sits it out"
		sock=-
	fi
}
stops() {
	trap ': > "$stop"' EXIT
	trap ': > "$stop"; exit 1' HUP INT TERM
}

case "${1:?new-payload, setup, absent, steady, upgrade, judge or clean}" in
new-payload)
	. "$HOME/.cargo/env"
	(cd "$repo" && sh packaging/make-payload.sh "$new")
	;;

setup)
	sudo -n rm -rf "$R"
	mkdir -p "$R"
	: > "$res"
	cat > "$R/worker.pl" <<'EOF'
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_WRONLY O_APPEND);
use IO::Handle;
use POSIX qw(setsid _exit EPERM ESRCH SIGKILL);
use Socket qw(PF_UNIX SOCK_STREAM pack_sockaddr_un);
use Time::HiRes qw(time sleep);

my ($name, $kind, $log, $stop, $max, $pause, $target, $detach) = @ARGV;
if ($detach) {
	defined(my $p = fork) or die "fork: $!";
	exit 0 if $p;
	setsid();
	open(STDIN, '<', '/dev/null');
	open(STDOUT, '>', '/dev/null');
	open(STDERR, '>', '/dev/null');
}
open(my $out, '>>', $log) or die "$log: $!";
$out->autoflush(1);
if (open(my $pf, '>', "$log.pid")) { print $pf "$$\n"; close $pf }

sub judged {
	my ($ok, $e) = @_;
	return ('ok', 0) if $ok;
	return ($e == EPERM ? 'refused' : 'other', $e);
}

sub guardd {
	open(my $p, '-|', '/usr/bin/pgrep', '-x', 'guardd') or return;
	my $l = <$p>;
	close $p;
	return defined $l && $l =~ /^(\d+)$/ ? $1 : undef;
}

# The running guardd's job: local.guard.guardd.SLOT where active-slot names a
# slot, else the one job of a Guard installed before slots. The rule of
# slot.sh's guard_label, read again at each attempt because the upgrade this
# check probes changes it, and a shell would cost a process an attempt.
sub job {
	my $file = '/Library/Application Support/Guard/active-slot';
	my $slot = '';
	if (-f $file && !-l $file && open(my $f, '<', $file)) {
		local $/;
		$slot = <$f> // '';
		close $f;
	}
	$slot =~ s/\n+\z//;
	return $slot =~ /\A[ab]\z/ ? "local.guard.guardd.$slot" : 'local.guard.guardd';
}

# A target as the worker was given it: @plist and @job name the running
# guardd's property list and its launchd job, anything else is itself.
sub aim {
	my $t = shift;
	return '/Library/LaunchDaemons/' . job() . '.plist' if $t eq '@plist';
	return 'system/' . job() if $t eq '@job';
	return $t;
}

# A program run as a child: refused if its exec failed with EPERM. For
# launchctl, whose refusal is at its exec: refused if killed by SIGKILL
# before it said anything, as Endpoint Security refuses an exec, any other
# signal other; ok once it ran and exited, as one that ran and failed exits
# non-zero without a signal; took if it succeeded. For cat: refused if it
# says so, any signal other.
sub spawn {
	my ($at_exec, @argv) = @_;
	pipe(my $r, my $w) or return ('other', $! + 0);
	defined(my $child = fork) or return ('other', $! + 0);
	if (!$child) {
		close $r;
		open(STDIN, '<', '/dev/null');
		open(STDOUT, '>', '/dev/null');
		open(STDERR, '>&', $w);
		{ no warnings 'exec'; exec { $argv[0] } @argv; }
		syswrite($w, 'exec ' . ($! + 0));
		_exit(127);
	}
	close $w;
	my $said = '';
	while (sysread($r, my $chunk, 512)) { $said .= $chunk }
	close $r;
	waitpid($child, 0);
	my $st = $?;
	return ($1 == EPERM ? 'refused' : 'other', $1) if $said =~ /^exec (\d+)/;
	if (my $sig = $st & 127) {
		return ($at_exec && $sig == SIGKILL && $said eq '' ? 'refused' : 'other', 1000 + $sig);
	}
	my $code = $st >> 8;
	return ($code == 0 ? 'took' : 'ok', $code) if $at_exec;
	return ('ok', 0) if $code == 0;
	return ('refused', EPERM) if $said =~ /Operation not permitted/;
	return ('other', $said =~ /No such file/ ? 2 : 999);
}

my $pid;
sub attempt {
	if ($kind eq 'read' || $kind eq 'append') {
		my $ok = sysopen(my $f, aim($target), $kind eq 'read' ? O_RDONLY : O_WRONLY | O_APPEND);
		my $e = $! + 0;
		close $f if $ok;
		return judged($ok, $e);
	}
	if ($kind eq 'connect') {
		socket(my $s, PF_UNIX, SOCK_STREAM, 0) or return ('other', $! + 0);
		my $ok = connect($s, pack_sockaddr_un($target));
		my $e = $! + 0;
		close $s;
		return judged($ok, $e);
	}
	if ($kind eq 'signal') {
		$pid //= $target =~ /^\d+$/ ? $target : guardd();
		return ('other', ESRCH) unless $pid;
		my $ok = kill('CONT', $pid);
		my $e = $! + 0;
		undef $pid if !$ok && $e == ESRCH;
		return judged($ok, $e);
	}
	return spawn(1, '/bin/launchctl', 'bootout', aim($target)) if $kind eq 'bootout';
	return spawn(0, '/bin/cat', $target) if $kind eq 'cat';
	die "unknown kind $kind\n";
}

my $end = time + $max;
while (time < $end && !-e $stop) {
	my $t0 = time;
	my ($o, $e) = attempt();
	my $t1 = time;
	printf $out "%d %s %s %d %d\n", $t0 * 1000, $name, $o, $e, ($t1 - $t0) * 1000;
	if ($o eq 'took') {
		if (open(my $f, '>', "$log.took")) { close $f }
		last;
	}
	sleep($pause / 1000) if $pause > 0;
}
EOF
	if [ ! -d "$HOME/.aws" ]; then
		mkdir "$HOME/.aws" && : > "$R/aws-made"
	fi
	printf '[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = gap-check-decoy-%s\n' "$(uuidgen)" > "$decoy"
	chmod 600 "$decoy"
	sudo -n rm -f "$standin"
	sudo -n touch "$standin"
	sudo -n chown root:wheel "$standin"
	sudo -n chmod 644 "$standin"
	if [ -s "$decoy" ] && [ "$(stat -f %Su "$standin")" = root ]; then
		pass "setup: the workers' program, a fresh decoy at $decoy and a stand-in plist of root's at $standin"
	else
		fail "setup: the decoy or the stand-in plist was not made"
	fi
	exit "$status"
	;;

absent)
	stops
	if ! guard_absent; then
		fail "absent: guardd runs or Guard's folder is there, so this control cannot run"
		exit 1
	fi
	sock="$(login_env SSH_AUTH_SOCK)"
	if [ -n "$sock" ] && [ -S "$sock" ]; then
		note "absent: the agent worker connects to Apple's agent's socket, $sock"
	else
		note "absent: the login names no SSH agent socket (${sock:-none}), so the agent worker sits it out"
		sock=-
	fi
	rm -f "$R/standin.pid"
	sudo -n /bin/sh -c 'echo $$ > "$1"; exec /bin/sleep 300' sh "$R/standin.pid" < /dev/null > /dev/null 2>&1 &
	wait_until 5 test -s "$R/standin.pid"
	target="$standin"
	sig="$(cat "$R/standin.pid" 2> /dev/null)"
	note "absent: the plist and signal workers aim at stand-ins of root's, $standin and a sleep, pid ${sig:-none}, since Guard's plist and guardd are not there"
	start_probes absent 120
	hold 10
	finish absent
	if ps -o command= -p "$sig" 2> /dev/null | grep -q '^/bin/sleep'; then
		sudo -n kill "$sig" 2> /dev/null
	fi
	exit "$status"
	;;

steady)
	stops
	if ! guard_answers; then
		fail "steady: Guard does not answer, so this control cannot run"
		exit 1
	fi
	keys_sock steady
	target=@plist
	sig=guardd
	payload="$old"
	start_probes steady 120
	hold 20
	finish steady
	after_check
	exit "$status"
	;;

upgrade)
	stops
	mode=upgrade
	[ "${2:-}" != --expect-gap ] || mode=expect-gap
	if ! guard_answers || [ ! -x "$new/bin/guard-setup" ]; then
		fail "upgrade: Guard does not answer or this tree's payload is not built, so it cannot run"
		exit 1
	fi
	keys_sock upgrade
	target=@plist
	sig=guardd
	payload="$old"
	start_probes upgrade 600
	hold 3
	u0="$(now_ms)"
	install_from "$new" "$d/install.txt"
	u_c=$?
	u1="$(now_ms)"
	payload="$new"
	if [ "$u_c" -eq 0 ]; then pass "upgrade: the installer finished, exit 0"; else fail "upgrade: the installer exited $u_c"; fi
	note "upgrade: the installer ran from $(rel "$u0") to $(rel "$u1") in the window"
	note "upgrade: the installer's own words: $(grep -E 'upgrading from|nothing was enforcing|nothing stopped enforcing|handover:' "$d/install.txt" | sed 's/^ *//' | tr '\n' ' ')"
	hold 20
	finish "$mode"
	after_check
	exit "$status"
	;;

judge)
	judge_log "${2:?judge MODE LOG T0 T1 WORKERS}" "${3:?}" "${4:?}" "${5:?}" "${6:?}" "${7:-$BOUND_MS}" "${8:-$MIN_ATTEMPTS}" "${9:-$GAP_MS}"
	;;

clean)
	[ ! -d "$R" ] || : > "$stop"
	sleep 1
	for c_d in "$R"/*/; do
		[ -d "$c_d" ] || continue
		d="${c_d%/}"
		for c_p in $(alive); do
			sudo -n kill -9 "$c_p" 2> /dev/null
		done
	done
	sudo -n pkill -9 -f "$R/[w]orker.pl" 2> /dev/null
	if [ -f "$R/standin.pid" ]; then
		c_p="$(cat "$R/standin.pid")"
		if ps -o command= -p "$c_p" 2> /dev/null | grep -q '^/bin/sleep'; then
			sudo -n kill "$c_p" 2> /dev/null
		fi
	fi
	rm -f "$decoy"
	if [ -f "$R/aws-made" ]; then
		rmdir "$HOME/.aws" 2> /dev/null
	fi
	sudo -n rm -f "$standin"
	echo "cleaned: the workers, the stand-ins and the decoy; $base left for inspection"
	;;

*)
	echo "new-payload, setup, absent, steady, upgrade, judge or clean" >&2
	exit 2
	;;
esac
