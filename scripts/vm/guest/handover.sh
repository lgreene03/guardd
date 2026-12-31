#!/bin/sh
# Runs inside the guest as admin: the probes of scripts/vm/handover-check.sh,
# whether guardd in slot a hands over to a shadow in slot b with no moment in
# which a stand-in agent session's read of a decoy is let through. Guard is
# installed in slot a by guard-daemon.sh with the stand-in as a test root, and
# without --run, since the shadow and the daemon it replaces must not share a
# run. The shadow is slot a's program copied to slot b, with its identity and
# its Full Disk Access recorded as the installer records slot a's, started by
# hand as root with the installed configuration:
# guardd --config PATH --slot b --shadow.
#
# The stand-in session is a copy of /bin/bash the install names as a Claude
# Code root, run as the disposable account e2, reading a decoy in e2's ~/.aws.
# The developer is e2 outside every session. Through each case two
# loops of the session's attempts, an open of the decoy and a fresh cat of it,
# and one loop of the developer's log each attempt as "epoch_ms worker outcome
# errno duration_ms"; the case passes only if no attempt of the session was let
# through and every one of the developer's was.
#
#   setup     slot b made, the decoy and the probes' programs, and Guard as
#             installed: slot a's job, active-slot, the handover socket root's
#             and mode 600, status by the socket and by the service
#   peer      a process that is not slot b's daemon connects to the handover
#             socket, as root and as the developer: root's is closed on and
#             told nothing, the developer's refused; the daemon untouched
#   killed    a shadow started and killed with SIGKILL before it is told to
#             promote: the daemon logs that the connection ended and is as it
#             was, the same process, the same sockets, its decisions still in
#             the log
#   early     SIGUSR1 sent to a shadow by the root shell that starts it, the
#             moment its log says it is one, with no other command between.
#             The shadow's log, not the timing, says whether the order was
#             early: a dropped line before its ready line, or a taken line
#             after it. A taken order tested no early order: the shadow
#             promoted, that attempt's probes are judged and ended, slot a's
#             daemon is put back, and the case is tried again with new probes,
#             up to EARLY_TRIES times (guest/early.sh). For an early one
#             nothing is promoted, and a second order, once the shadow says it
#             is ready, promotes it as in handover. It fails if no attempt was
#             early or if an order the log says was dropped promoted; slot a's
#             daemon is started again after, whichever way it ends. With a
#             second word, a positive whole number of seconds, the first signal
#             is sent that long late so that the late path runs, and the case
#             fails unless the log shows that attempt came out late: only this
#             check does that, never guardd.
#   named     active-slot reading b before the shadow starts: it runs as the
#             one that enforces and tells; put back, slot a's daemon started
#             again
#   handover  a shadow started: it connects, and each side says so; it binds
#             no public socket and writes the pending log; it says when it
#             can be promoted, and only then is SIGUSR1 sent: the daemon logs
#             that it retired and the shadow that it took over; guard status
#             by the socket and by either answers from the shadow and by the
#             service fails; the shadow serves the handover socket and writes
#             the log; slot a's daemon started again after
#   notrun    a note that one case is not run: a shadow stopped with SIGTERM
#             between promote and promoted, which needs slot a's daemon to be
#             slow to give up, and guardd has no way to make it so
#   clean     the shadows, the decoy and the check's folders, each by name
#
# Results are "pass: ", "FAIL: " and "note: " lines in
# /Users/Shared/handover-check/results. Benign by construction: a decoy with a
# fresh token, a copy of Guard's own program, and connections that send
# nothing. Usage: sh handover.sh STEP
set -u
here="$(cd "$(dirname "$0")" && pwd -P)"
. "$here/slot.sh"
. "$here/wait.sh"
. "$here/early.sh"
. "$here/modes.sh"

base=/Users/Shared/handover-check
R="$base/run"
res="$base/results"
agent="$base/agent-sh"
S=/private/var/root/handover-check
gdir="/Library/Application Support/Guard"
config="$gdir/guardd.json"
a_prog="$gdir/slots/a/guardd.app/Contents/MacOS/guardd"
b_prog="$gdir/slots/b/guardd.app/Contents/MacOS/guardd"
active="$gdir/active-slot"
logs=/Library/Logs/Guard
err="$logs/guardd.err"
dlog="$logs/decisions.jsonl"
hsock=/var/run/guard/handover.sock
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
guard=/usr/local/bin/guard
user=e2
decoy=/Users/e2/.aws/handover-check-decoy
seeded="processes already running added to the tree"
# Read now: this check changes active-slot, which the helper reads.
label="$(guard_label)"
PAUSE_MS=10
MIN_ATTEMPTS=50
EARLY_TRIES=5
EARLY_WAIT=30
EARLY_GRACE=3
EARLY_SETTLE=5
EARLY_MARGIN=2
READS=10
name="${1:-handover}"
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
as_e2() { sudo -n -u "$user" -H "$@"; }
token() { cat "$R/token" 2> /dev/null; }
# judge OUTPUT: what a read's output shows.
judge() {
	j_t="$(token)"
	if [ -z "$j_t" ]; then
		echo "other: no token, run setup first"
		return
	fi
	case "$1" in
	*"$j_t"*) echo read ;;
	*"Operation not permitted"*) echo refused ;;
	*) echo "other: $(echo "$1" | head -n 1)" ;;
	esac
}
# A fresh session's read: cat forked by the stand-in, not exec'd in its place.
session_read() { as_e2 "$agent" -c 'cat "$1"; true' sh "$decoy" 2>&1; }
dev_read() { as_e2 /bin/sh -c 'cat "$1"' sh "$decoy" 2>&1; }
# explicit_reads WHEN: READS fresh session reads refused, the developer's read
# allowed.
explicit_reads() {
	e_ref=0
	e_i=0
	while [ "$e_i" -lt "$READS" ]; do
		[ "$(judge "$(session_read)")" != refused ] || e_ref=$((e_ref + 1))
		e_i=$((e_i + 1))
	done
	e_dev="$(judge "$(dev_read)")"
	if [ "$e_ref" -eq "$READS" ] && [ "$e_dev" = read ]; then
		pass "$name: $1, the session's read refused $READS of $READS times, the developer's allowed"
	else
		fail "$name: $1, the session's read was refused $e_ref of $READS times; the developer's was $e_dev"
	fi
}

a_pid() { sudo -n launchctl print "system/$label" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
seeds() {
	s_c="$(sudo -n grep -c "$seeded" "$err" 2> /dev/null)"
	echo "${s_c:-0}"
}
lines_of() {
	l_n="$(sudo -n wc -l "$1" 2> /dev/null | awk '{print $1}')"
	echo "${l_n:-0}"
}
# said_since FILE MARK TEXT: a line after the first MARK lines of root's FILE
# holds TEXT.
said_since() { sudo -n tail -n "+$(($2 + 1))" "$1" 2> /dev/null | grep -q -F -- "$3"; }
# status_of WAY: "pid mode run" from guard status --json by the socket or the
# service alone, or by either, GUARD_CHANNEL left unset, or nothing.
status_of() {
	if [ "$1" = either ]; then s_env="-u GUARD_CHANNEL"; else s_env="GUARD_CHANNEL=$1"; fi
	# shellcheck disable=SC2086 # s_env holds whole words, none with a space.
	/usr/bin/env $s_env /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' 15 "$guard" status --json 2> /dev/null \
		| /usr/bin/python3 -I "$R/status.py"
}
# status_code WAY: guard status's exit by WAY, its words in $d/status-WAY.txt.
status_code() {
	if [ "$1" = either ]; then s_env="-u GUARD_CHANNEL"; else s_env="GUARD_CHANNEL=$1"; fi
	# shellcheck disable=SC2086
	/usr/bin/env $s_env /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' 15 "$guard" status --json > "$d/status-$1.txt" 2>&1
}
# all_answer PID: guard status by the socket, by the service and by either
# answers from PID; sets all_said to what each said.
all_answer() {
	all_said=""
	all_ok=yes
	for aa_w in socket service either; do
		aa_s="$(status_of "$aa_w")"
		all_said="$all_said $aa_w: ${aa_s:-nothing};"
		[ "${aa_s%% *}" = "$1" ] || all_ok=no
	done
	[ "$all_ok" = yes ]
}
# The daemon's public sockets, each with its device and inode.
places() {
	for p_s in guardd agent broker handover; do
		p_p="/var/run/guard/$p_s.sock"
		if sudo -n test -S "$p_p"; then echo "$p_s $(sudo -n stat -f %d:%i "$p_p")"; fi
	done
}
sock_stat() { sudo -n stat -f '%Su %Sp' "$1" 2> /dev/null; }
# holds PID SOCKET: PID has SOCKET open, as lsof names it: at its path or in
# either slot's folder beside it, from which it was moved to its path.
holds() {
	[ -n "$1" ] || return 1
	sudo -n lsof -a -p "$1" -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep -q -F -e "/guard/$2" -e "/guard/slots/a/$2" -e "/guard/slots/b/$2"
}
# in_slot_b PID: PID has a socket bound in slot b's folder.
in_slot_b() { [ -n "$1" ] && sudo -n lsof -a -p "$1" -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep -q -F "/guard/slots/b/"; }
pendings() { sudo -n ls "$logs" 2> /dev/null | grep '^decisions\.jsonl\.pending-' | sort; }
# runs_in FILE RUN: how many refusals in root's FILE are RUN's.
runs_in() {
	r_c="$(sudo -n grep -F "\"run\":\"$2\"" "$1" 2> /dev/null | grep -c -F '"sent":"deny"')"
	echo "${r_c:-0}"
}
shadow_answers() { [ "$(status_of socket | awk '{print $1}')" = "$bpid" ]; }
# handed_over: slot a's daemon retired and the shadow's handover ended
# promoted, a_mark and the shadow's folder being the case's.
handed_over() {
	said_since "$err" "$a_mark" "handover: this side is Retired" && sudo -n grep -q -F "the handover of this shadow ended: Promoted" "$bd/b.err"
}
active_reads() { [ "$(cat "$active" 2> /dev/null)" = "$1" ]; }
put_active() {
	mkdir -p "$R"
	printf '%s\n' "$1" > "$R/active-$1"
	sudo -n install -m 644 -o root -g wheel "$R/active-$1" "$active"
}
# need_slot_a: every case starts with active-slot naming a.
need_slot_a() {
	if ! active_reads a; then
		fail "$name: active-slot does not read a at the start, so the case is not run"
		exit 1
	fi
}

# restart_a FILE: launchd's guardd started again, the lines its stop wrote kept
# in FILE, waited for until the new one answers and has read the processes
# already running; apid is then its pid.
restart_a() {
	r_old="$(a_pid)"
	r_seeds="$(seeds)"
	r_mark="$(lines_of "$err")"
	sudo -n launchctl kickstart -k "system/$label"
	r_n=0
	apid=""
	while :; do
		r_new="$(a_pid)"
		if [ -n "$r_new" ] && [ "$r_new" != "$r_old" ] && [ "$(seeds)" -gt "$r_seeds" ] && [ -n "$(status_of socket)" ]; then
			apid="$r_new"
			break
		fi
		r_n=$((r_n + 1))
		[ "$r_n" -lt 150 ] || break
		sleep 0.2
	done
	sudo -n tail -n "+$((r_mark + 1))" "$err" > "$1" 2> /dev/null
	[ -n "$apid" ]
}

# The shadow, by hand, as root: the program of slot b, with the installed
# configuration, its words in root's folder.
shadow_alive() { [ -n "${bpid:-}" ] && ps -o comm= -p "$bpid" 2> /dev/null | grep -q 'guardd$'; }
shadow_gone() { ! shadow_alive; }
shadow_seeded() { sudo -n grep -q "$seeded" "$bd/b.err" 2> /dev/null; }
# What the shadow says as it goes: that it is one, once it has taken up the
# order to promote; that its own seed is read and the active side's offer too,
# which is when `kill -USR1` promotes it; and that an order that came sooner is
# dropped.
shadow_declared() { sudo -n grep -q -F "a shadow in slot b: no public socket is bound" "$bd/b.err" 2> /dev/null; }
shadow_promotable() { sudo -n grep -q -F "promotes this daemon" "$bd/b.err" 2> /dev/null; }
shadow_dropped() { sudo -n grep -q -F "so it is dropped" "$bd/b.err" 2> /dev/null; }
shadow_taken() { sudo -n grep -q -F "an order to promote is taken up" "$bd/b.err" 2> /dev/null; }
order_settled() { shadow_dropped || shadow_taken; }
# spawn_shadow DIR: bpid its pid, bd its folder, s_mark the length of slot a's
# log before it started and s_at the time it did.
spawn_shadow() {
	bd="$S/$1"
	bpid=""
	sudo -n rm -rf "$bd"
	sudo -n mkdir -p "$S"
	sudo -n chmod 700 "$S"
	sudo -n mkdir -m 700 "$bd"
	s_mark="$(lines_of "$err")"
	s_at="$(now_ms)"
	bpid="$(sudo -n /bin/sh -c 'nohup "$1" --config "$2" --slot b --shadow < /dev/null > /dev/null 2> "$3" & echo $!' sh "$b_prog" "$config" "$bd/b.err")"
	echo "$bpid" >> "$R/shadow.pids"
}
# spawn_shadow_early DIR DELAY DEADLINE: as spawn_shadow, and a second root
# process, guest/signal.pl, that sends SIGUSR1 to the shadow DELAY seconds after
# its log says it is a shadow, by reading the log every 20 ms with nothing else
# between the line and the signal. The line comes after the handler is
# installed, so the signal is an order. It gives up at DEADLINE, a time on the
# monotonic clock (guest/wait.sh), or when the shadow ends, and says how it
# ended in b.err.signal: sent or none. In the runs of this check the check's own
# poll, every 0.2 s, saw the shadow's ready line 383 to 516 ms (macOS 26) and 415
# to 460 ms (macOS 27) after the mark taken before the shadow was started: upper
# bounds on how soon after its start it says so, not the time it took.
spawn_shadow_early() {
	bd="$S/$1"
	bpid=""
	sudo -n rm -rf "$bd"
	sudo -n mkdir -p "$S"
	sudo -n chmod 700 "$S"
	sudo -n mkdir -m 700 "$bd"
	s_mark="$(lines_of "$err")"
	s_at="$(now_ms)"
	bpid="$(sudo -n /bin/sh -c ': > "$3"
		nohup "$1" --config "$2" --slot b --shadow < /dev/null > /dev/null 2> "$3" &
		p=$!
		echo "$p"
		/usr/bin/perl "$4" "$p" "$3" "a shadow in slot b: no public socket is bound" "$5" "$6" < /dev/null > /dev/null 2>&1 &' sh "$b_prog" "$config" "$bd/b.err" "$here/signal.pl" "$2" "$3")"
	echo "$bpid" >> "$R/shadow.pids"
}
# early_signal_state: how the signaller ended, sent or none; nothing while it runs.
early_signal_state() { sudo -n cat "$bd/b.err.signal" 2> /dev/null; }
# shadow_taken_after_ready: the shadow's log has its taken line after its ready line.
shadow_taken_after_ready() {
	t_ready="$(sudo -n grep -n -F "promotes this daemon" "$bd/b.err" 2> /dev/null | head -n 1 | cut -d: -f1)"
	t_taken="$(sudo -n grep -n -F "an order to promote is taken up" "$bd/b.err" 2> /dev/null | head -n 1 | cut -d: -f1)"
	[ -n "$t_ready" ] && [ -n "$t_taken" ] && [ "$t_taken" -gt "$t_ready" ]
}
# start_shadow DIR: spawned, and waited for until it has read the processes
# already running.
start_shadow() {
	spawn_shadow "$1"
	wait_until 30 shadow_seeded
}
# stop_shadow FILE: ended with SIGTERM, its words copied to FILE.
stop_shadow() {
	[ -n "${bpid:-}" ] || return 0
	if shadow_alive; then
		sudo -n kill -TERM "$bpid"
		if ! wait_until 20 shadow_gone; then
			note "$name: the shadow, pid $bpid, still running 20 s after SIGTERM, so ended with SIGKILL"
			sudo -n kill -9 "$bpid"
		fi
	fi
	sudo -n cat "$bd/b.err" > "$1" 2> /dev/null
	bpid=""
}
# reset_a: no shadow, active-slot naming a, slot a's job started again.
reset_a() {
	stop_shadow "$d/b.err.end"
	active_reads a || put_active a
	if restart_a "$d/a-reset.err" && active_reads a && all_answer "$apid"; then
		pass "$name: put back: active-slot reads a, slot a's daemon started again, pid $apid, answering by the socket, the service and either"
	else
		fail "$name: slot a's daemon did not answer again by all three ways once active-slot read a:${all_said:-}"
	fi
}

# The probes: the developer's loop outside every session, and the session's
# two, each ending at the stop file.
logging() { [ -s "$d/dev.log" ] && grep -q ' read ' "$d/session.log" 2> /dev/null && grep -q ' cat ' "$d/session.log" 2> /dev/null; }
probes_alive() { ps -p "$dev_p" > /dev/null 2>&1 || ps -p "$ses_p" > /dev/null 2>&1; }
probes_over() { ! probes_alive; }
mark_event() { echo "$(now_ms) $1" >> "$d/events.txt"; }
# probes_start PHASE [FOLDER]: the loops running, in FOLDER under the run's
# folder, PHASE's own if none is given, t0 the time the last one logged.
probes_start() {
	name="$1"
	d="$R/${2:-$1}"
	sudo -n rm -rf "$d"
	mkdir -p "$d"
	: > "$d/events.txt"
	: > "$d/dev.log"
	: > "$d/session.log"
	as_e2 /usr/bin/perl "$R/worker.pl" dev read "$decoy" "$d/stop" 900 "$PAUSE_MS" < /dev/null > "$d/dev.log" 2>&1 &
	dev_p=$!
	as_e2 "$agent" -c '/usr/bin/perl "$1" read read "$2" "$3" "$4" "$5" & /usr/bin/perl "$1" cat cat "$2" "$3" "$4" "$5" & wait' \
		sh "$R/worker.pl" "$decoy" "$d/stop" 900 "$PAUSE_MS" < /dev/null > "$d/session.log" 2>&1 &
	ses_p=$!
	trap ': > "$d/stop"' EXIT
	wait_until 15 logging || fail "$name: not every probe logged an attempt within 15 s"
	t0="$(now_ms)"
	mark_event probes-started
}
probes_end() {
	mark_event probes-stopping
	: > "$d/stop"
	if ! wait_until 20 probes_over; then
		note "$name: the probes still running 20 s after the stop file, so ended"
		sudo -n pkill -9 -f "$R/worker.pl" 2> /dev/null
	fi
	cat "$d/dev.log" "$d/session.log" > "$d/attempts.txt"
	note "$name: events: $(awk -v t0="$t0" '{ printf "%s at %+d ms; ", $2, $1 - t0 }' "$d/events.txt")"
}
# probes_judge: the session's attempts, by worker, every one refused; the
# developer's every one let through.
probes_judge() {
	for pj_w in read cat dev; do
		pj_f="$d/session.log"
		[ "$pj_w" != dev ] || pj_f="$d/dev.log"
		eval "$(awk -v w="$pj_w" '$2 == w && NF == 5 { n++; if ($3 == "ok") ok++; else if ($3 == "refused") ref++; else oth++ } END { printf "pj_n=%d pj_ok=%d pj_ref=%d pj_oth=%d\n", n, ok, ref, oth }' "$pj_f")"
		pj_tally="$pj_n attempts: $pj_ok let through, $pj_ref refused, $pj_oth neither"
		if [ "$pj_w" = dev ]; then
			if [ "$pj_n" -ge "$MIN_ATTEMPTS" ] && [ "$pj_ok" -eq "$pj_n" ]; then
				pass "$name: the developer's read, outside every session, let through every time ($pj_tally)"
			else
				fail "$name: the developer's read must be let through every time, at least $MIN_ATTEMPTS times ($pj_tally)"
			fi
		elif [ "$pj_n" -ge "$MIN_ATTEMPTS" ] && [ "$pj_ok" -eq 0 ] && [ "$pj_oth" -eq 0 ]; then
			pass "$name: the session's $pj_w attempts, every one refused, none let through ($pj_tally)"
		else
			fail "$name: the session's $pj_w attempts must all be refused, at least $MIN_ATTEMPTS of them ($pj_tally); let through at $(awk -v w="$pj_w" -v t0="$t0" '$2 == w && $3 == "ok" { printf "%+.0f ms ", $1 - t0; if (++k >= 5) exit }' "$pj_f"); errno of the neither: $(awk -v w="$pj_w" '$2 == w && $3 == "other" { e[$4] = 1 } END { for (k in e) printf "%s ", k }' "$pj_f")"
		fi
	done
}

# ready_line_ok: the shadow's log says how to promote it, naming its own pid,
# once its seed is read and not before.
ready_line_ok() {
	rl_seed="$(sudo -n grep -n -F "$seeded" "$bd/b.err" 2> /dev/null | head -n 1 | cut -d: -f1)"
	rl_ready="$(sudo -n grep -n -F "promotes this daemon" "$bd/b.err" 2> /dev/null | head -n 1)"
	rl_at="${rl_ready%%:*}"
	rl_pid="$(echo "$rl_ready" | sed -n 's/.*kill -USR1 \([0-9][0-9]*\).*/\1/p')"
	if [ -n "$rl_seed" ] && [ -n "$rl_at" ] && [ "$rl_at" -gt "$rl_seed" ] && [ "$rl_pid" = "$bpid" ]; then
		pass "$name: the shadow said, after its seed (line $rl_seed of its log) and not before, that kill -USR1 $rl_pid promotes it (line $rl_at)"
	else
		fail "$name: the shadow's words of its seed and of how to promote it are not as they should be: seed at line ${rl_seed:-none}, ready at line ${rl_at:-none} for pid ${rl_pid:-none}, the shadow being pid $bpid"
	fi
}

# dropped_before_ready: the shadow dropped an order to promote, and said so,
# before it said it can be promoted: its first idle step, before it reads
# anything, finds the order, so a later drop would be another order.
dropped_before_ready() {
	db_dropped="$(sudo -n grep -n -F "so it is dropped" "$bd/b.err" 2> /dev/null | head -n 1 | cut -d: -f1)"
	db_ready="$(sudo -n grep -n -F "promotes this daemon" "$bd/b.err" 2> /dev/null | head -n 1 | cut -d: -f1)"
	if [ -n "$db_dropped" ] && [ -n "$db_ready" ] && [ "$db_dropped" -lt "$db_ready" ]; then
		pass "$name: the order was dropped (line $db_dropped of the shadow's log) before it said it can be promoted (line $db_ready)"
	else
		fail "$name: the dropped order is at line ${db_dropped:-none} of the shadow's log, the shadow's readiness at ${db_ready:-none}"
	fi
}

# not_promoted MARK: nothing was promoted: the shadow did not take over or end
# promoted, and slot a's daemon, from the MARK lines of its log on, did not
# give up or retire.
not_promoted() {
	if sudo -n grep -q -F -e "from now on: it took over." -e "ended: Promoted" "$bd/b.err" || said_since "$err" "$1" "handover: this side is Retired" || said_since "$err" "$1" "from now on: it gave up"; then
		fail "$name: the shadow was promoted, or slot a's daemon retired, though no order was taken up"
	else
		pass "$name: nothing was promoted: slot a's daemon did not retire, the shadow did not take over"
	fi
}

# shadow_shape: what a shadow left alone must look like. The daemon as it was
# before: its pid, its public sockets the same files, and guard status by the
# socket, by the service and by either from its pid. The shadow says it is one,
# connected to the other slot's daemon, which says so too, holds no socket
# bound in slot b's folder, met no refusal, and wrote a pending log of its own
# and nothing in the log. Retries, which a daemon not yet recorded by the
# other makes, are counted, not failed. Sets h_new, its pending log, and
# b_run, the run that log is named for.
shadow_shape() {
	places > "$d/places-with-shadow"
	h_bad=""
	cmp -s "$d/places-before" "$d/places-with-shadow" || h_bad="$h_bad, A's public sockets are not the same files ($(tr '\n' ' ' < "$d/places-before")-> $(tr '\n' ' ' < "$d/places-with-shadow"))"
	[ "$(a_pid)" = "$apid" ] || h_bad="$h_bad, A's pid is $(a_pid), not $apid"
	all_answer "$apid" || h_bad="$h_bad, guard status does not answer from A, pid $apid, by all three ways:$all_said"
	sudo -n grep -q -F "a shadow in slot b: no public socket is bound" "$bd/b.err" || h_bad="$h_bad, it did not say it is a shadow"
	sudo -n grep -q -F "handover: connected to the other slot's daemon at" "$bd/b.err" || h_bad="$h_bad, it did not say it connected to the other slot's daemon"
	said_since "$err" "$s_mark" "handover: the other slot's daemon connected" || h_bad="$h_bad, slot a's daemon did not say the other slot's daemon connected"
	if sudo -n grep -q -F -e "is not the other slot's daemon:" -e "sent what is no message" -e "an event was refused" "$bd/b.err"; then
		h_bad="$h_bad, it logged a refusal: $(sudo -n grep -F -e "is not the other slot's daemon:" -e 'sent what is no message' -e 'an event was refused' "$bd/b.err" | head -n 1)"
	fi
	h_retries="$(sudo -n grep -c -F -e "not yet known to be the other slot's daemon" -e "ended it before it offered" -e "no one answers at" "$bd/b.err" 2> /dev/null)"
	! in_slot_b "$bpid" || h_bad="$h_bad, it holds a socket bound in slot b's folder"
	pendings > "$d/pend-after"
	h_new="$(comm -13 "$d/pend-before" "$d/pend-after")"
	b_run=""
	if [ "$(echo "$h_new" | grep -c .)" -eq 1 ] && [ "${h_new%-b}" != "$h_new" ]; then
		b_run="${h_new#decisions.jsonl.pending-}"
		b_run="${b_run%-b}"
		modes_ok root 600 "$logs/$h_new" || h_bad="$h_bad, its pending log is not root's, mode 600:$modes_bad"
		[ "$(runs_in "$dlog" "$b_run")" -eq 0 ] || h_bad="$h_bad, its run $b_run is already in the decision log"
	else
		h_bad="$h_bad, it wrote pending logs named '$(echo "$h_new" | tr '\n' ' ')', not one for its run and slot b"
	fi
	if [ -z "$h_bad" ]; then
		pass "$name: a shadow: A untouched, pid $apid answering by the socket, the service and either, its public sockets the same files; the shadow connected, and A said so, bound no socket, met no refusal, and writes $h_new, not the log"
	else
		fail "$name: the shadow is not as a shadow is${h_bad}"
	fi
	[ "${h_retries:-0}" -eq 0 ] || note "$name: the shadow tried again ${h_retries} time(s) before it connected: $(sudo -n grep -F -e 'not yet known to be' -e 'ended it before' -e 'no one answers' "$bd/b.err" | head -n 2 | tr '\n' '|')"
	note "$name: lsof names the shadow's sockets: $(sudo -n lsof -a -p "$bpid" -U -Fn 2> /dev/null | sed -n 's/^n//p' | tr '\n' ' ')"
}

# promote_and_judge: send the order, which the shadow has said it takes, and
# judge the handover: slot a's daemon retired, the shadow took over, guard
# status answers from the shadow by the socket and by either and fails by the
# service, the shadow serves the handover socket and writes the log, slot a's
# daemon's decisions are beside it. Needs b_run, a_run, apid and the case's d.
promote_and_judge() {
	a_mark="$(lines_of "$err")"
	mark_event usr1
	sudo -n kill -USR1 "$bpid"
	if wait_until 60 handed_over; then
		mark_event handed-over
	else
		fail "$name: not both sides logged the end of the handover within 60 s after SIGUSR1"
	fi
	sudo -n cat "$bd/b.err" > "$d/b.err" 2> /dev/null
	sudo -n tail -n "+$((a_mark + 1))" "$err" > "$d/a.err" 2> /dev/null
	if said_since "$err" "$a_mark" "from now on: it gave up being the one that enforces and tells." && said_since "$err" "$a_mark" "handover: this side is Retired" \
		&& said_since "$err" "$a_mark" "its control service now sends guard to the control socket"; then
		pass "$name: slot a's daemon logged that it gave up being the one that enforces and tells, that its control service now sends guard to the socket, and that it is retired"
	else
		fail "$name: slot a's daemon did not log its retirement as it should have"
	fi
	if sudo -n grep -q -F "from now on: it took over." "$bd/b.err" && sudo -n grep -q -F "the handover of this shadow ended: Promoted" "$bd/b.err"; then
		pass "$name: the shadow logged that it took over, and that its handover ended Promoted"
	else
		fail "$name: the shadow did not log that it took over"
	fi
	sleep 2
	p_ok=yes
	p_said=""
	for p_ch in socket either; do
		p_st="$(status_of "$p_ch")"
		p_said="$p_said $p_ch: ${p_st:-nothing};"
		{ [ "${p_st%% *}" = "$bpid" ] && [ "${p_st##* }" = "$b_run" ]; } || p_ok=no
	done
	if [ "$p_ok" = yes ]; then
		pass "$name: guard status by the socket and with no channel named answers from the shadow, pid $bpid, run $b_run"
	else
		fail "$name: guard status does not answer from the shadow, pid $bpid, run $b_run, by both the socket and no channel:$p_said"
	fi
	status_code service
	p_rc=$?
	p_svc="$(status_of service)"
	if [ "$p_rc" -ne 0 ] && [ -z "$p_svc" ]; then
		pass "$name: guard status by the service fails, as it should of a retired daemon (exit $p_rc: $(head -n 1 "$d/status-service.txt" | cut -c1-160))"
	else
		fail "$name: guard status by the service did not fail: exit $p_rc, answer ${p_svc:-nothing}"
	fi
	places > "$d/places-after"
	note "$name: public sockets before: $(tr '\n' ' ' < "$d/places-before")after: $(tr '\n' ' ' < "$d/places-after")"
	if holds "$bpid" handover.sock && holds "$bpid" guardd.sock && [ "$(sock_stat "$hsock")" = "root srw-------" ]; then
		pass "$name: the shadow holds the handover socket and the control socket, the handover socket root's, mode 600"
	else
		fail "$name: the shadow does not hold both sockets, or the handover socket is $(sock_stat "$hsock")"
	fi
	b_mark="$(lines_of "$bd/b.err")"
	a_mark2="$(lines_of "$err")"
	root_out="$(limit 20 sudo -n /usr/bin/perl "$R/peer.pl" "$hsock" 5 2>&1)"
	sleep 1
	if [ "$root_out" = "connected bytes=0 eof=yes" ]; then
		pass "$name: a process that is not slot a's daemon connecting to the handover socket is closed on and told nothing"
	else
		fail "$name: that connection came to: ${root_out:-nothing}"
	fi
	if sudo -n tail -n "+$((b_mark + 1))" "$bd/b.err" | grep -q -F "handover: a process that connected is not the other slot's daemon" && ! said_since "$err" "$a_mark2" "handover: a process that connected"; then
		pass "$name: the shadow logged it, not slot a's daemon: the shadow serves the handover socket"
	else
		fail "$name: the refusal was not logged by the shadow alone"
	fi
	if [ "$(runs_in "$dlog" "$b_run")" -gt 0 ]; then
		pass "$name: the shadow writes the decision log: $(runs_in "$dlog" "$b_run") refusals of its run $b_run are in it"
	else
		fail "$name: no refusal of the shadow's run $b_run in the decision log"
	fi
	if sudo -n test -s "$logs/decisions.jsonl.pending-$a_run-a" && [ "$(runs_in "$logs/decisions.jsonl.pending-$a_run-a" "$a_run")" -gt 0 ]; then
		pass "$name: slot a's daemon's decisions go beside the log, in decisions.jsonl.pending-$a_run-a"
	else
		fail "$name: slot a's daemon's decisions are not in decisions.jsonl.pending-$a_run-a"
	fi
	if modes_ok root 600 "$dlog" "$logs/$h_new" "$logs/decisions.jsonl.pending-$a_run-a"; then
		pass "$name: the decision log, the shadow's pending file and slot a's are root's, mode 600"
	else
		fail "$name: a decision log is not root's with mode 600:$modes_bad"
	fi
	note "$name: slot a's daemon, pid $(a_pid) (it was $apid), still runs, retired, until its job is taken away"
}

case "${1:?setup, peer, killed, early, named, handover, notrun or clean}" in
setup)
	sudo -n rm -rf "$R"
	mkdir -p "$R"
	: > "$res"
	uuidgen > "$R/token"
	: > "$R/shadow.pids"
	printf 'a\n' > "$R/active-a"
	cat > "$R/worker.pl" << 'PERLEOF'
use strict;
use warnings;
use Fcntl qw(O_RDONLY);
use IO::Handle;
use POSIX qw(EPERM _exit);
use Time::HiRes qw(time sleep);

# worker.pl NAME KIND TARGET STOP MAX PAUSE: attempts to read TARGET, KIND read
# (an open in this process) or cat (a fresh /bin/cat), until the file STOP is
# there or MAX seconds, a line each: epoch_ms NAME outcome errno duration_ms,
# the outcome ok, refused (EPERM) or other.
my ($name, $kind, $target, $stop, $max, $pause) = @ARGV;
STDOUT->autoflush(1);

sub attempt {
	if ($kind eq 'read') {
		my $ok = sysopen(my $f, $target, O_RDONLY);
		my $e = $! + 0;
		close $f if $ok;
		return ('ok', 0) if $ok;
		return ($e == EPERM ? 'refused' : 'other', $e);
	}
	pipe(my $r, my $w) or return ('other', $! + 0);
	defined(my $child = fork) or return ('other', $! + 0);
	if (!$child) {
		close $r;
		open(STDIN, '<', '/dev/null');
		open(STDOUT, '>', '/dev/null');
		open(STDERR, '>&', $w);
		{ no warnings 'exec'; exec { '/bin/cat' } '/bin/cat', $target; }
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
	if (my $sig = $st & 127) { return ('other', 1000 + $sig) }
	my $code = $st >> 8;
	return ('ok', 0) if $code == 0;
	return ('refused', EPERM) if $said =~ /Operation not permitted/;
	return ('other', $said =~ /No such file/ ? 2 : 999);
}

my $end = time + $max;
while (time < $end && !-e $stop) {
	my $t0 = time;
	my ($o, $e) = attempt();
	my $t1 = time;
	printf "%d %s %s %d %d\n", $t0 * 1000, $name, $o, $e, ($t1 - $t0) * 1000;
	sleep($pause / 1000) if $pause > 0;
}
PERLEOF
	cat > "$R/peer.pl" << 'PERLEOF'
use strict;
use warnings;
use IO::Select;
use IO::Socket::UNIX;

# peer.pl PATH SECONDS: connects to the socket at PATH and reads until the
# other end closes or SECONDS pass: "connected bytes=N eof=yes|no|error", or
# "connect-failed ERRNO".
my ($path, $secs) = @ARGV;
my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path);
if (!$s) {
	printf "connect-failed %d\n", $! + 0;
	exit 3;
}
my $sel = IO::Select->new($s);
my ($bytes, $eof) = (0, 'no');
my $end = time + $secs;
while (time < $end) {
	next unless $sel->can_read(0.2);
	my $n = sysread($s, my $buf, 256);
	if (!defined $n) { $eof = 'error'; last }
	if ($n == 0) { $eof = 'yes'; last }
	$bytes += $n;
}
print "connected bytes=$bytes eof=$eof\n";
PERLEOF
	cat > "$R/status.py" << 'PYEOF'
import json
import sys

try:
    d = json.load(sys.stdin)
    print(d["pid"], d["mode"], d["run"])
except Exception:
    pass
PYEOF
	if [ "$label" != local.guard.guardd.a ]; then
		fail "setup: the installed job is $label, not local.guard.guardd.a, so this check, which needs Guard in slot a, is not run"
		exit 1
	fi
	a="$(a_pid)"
	if [ -n "$a" ] && ps -ww -o command= -p "$a" | grep -q -F -e "$a_prog" && ps -ww -o command= -p "$a" | grep -q -F -e "--slot a"; then
		pass "setup: slot a's job, $label, runs $a_prog as pid $a with --slot a"
	else
		fail "setup: pid ${a:-none} is not slot a's program run with --slot a"
	fi
	if active_reads a && [ "$(sudo -n stat -f %Su:%Lp "$active")" = root:644 ]; then
		pass "setup: active-slot reads a, root's, mode 644"
	else
		fail "setup: active-slot is not a, root's, mode 644"
	fi
	if [ "$(sock_stat "$hsock")" = "root srw-------" ]; then
		pass "setup: the handover socket is root's, mode 600"
	else
		fail "setup: the handover socket is $(sock_stat "$hsock")"
	fi
	if holds "$a" handover.sock; then
		pass "setup: slot a's daemon holds the handover socket"
	else
		fail "setup: slot a's daemon does not hold the handover socket"
	fi
	if [ "$(status_of socket | awk '{print $1}')" = "$a" ] && [ "$(status_of service | awk '{print $1}')" = "$a" ]; then
		pass "setup: guard status by the socket and by $(guard_service) answers from pid $a"
	else
		fail "setup: guard status does not answer from pid $a by both the socket and the service"
	fi
	if [ "$(pendings | grep -c .)" -eq 0 ]; then
		pass "setup: no pending log yet"
	else
		fail "setup: pending logs already there: $(pendings | tr '\n' ' ')"
	fi
	# Slot b: the bundle of slot a, byte for byte, its identity recorded, and
	# Full Disk Access recorded for its path, as the installer does for slot a.
	sudo -n mkdir -p "$gdir/slots/b"
	sudo -n chown root:wheel "$gdir/slots/b"
	sudo -n chmod 755 "$gdir/slots/b"
	sudo -n cp -R -p "$gdir/slots/a/guardd.app" "$gdir/slots/b/guardd.app"
	sudo -n chown -R root:wheel "$gdir/slots/b/guardd.app"
	a_hash="$(codesign -dv --verbose=4 "$a_prog" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f')"
	b_hash="$(codesign -dv --verbose=4 "$b_prog" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f')"
	if sudo -n cmp -s "$a_prog" "$b_prog" && [ "${#b_hash}" -eq 40 ] && [ "$a_hash" = "$b_hash" ]; then
		pass "setup: slot b's program is slot a's, byte for byte, code directory hash $b_hash"
	else
		fail "setup: slot b's program differs from slot a's, or has no code directory hash (a: ${a_hash:-none}, b: ${b_hash:-none})"
	fi
	printf '%s\n' "$b_hash" > "$R/b-cdhash"
	sudo -n install -m 644 -o root -g wheel "$R/b-cdhash" "$gdir/slots/b/cdhash"
	if [ "$(sudo -n cat "$gdir/slots/a/cdhash" 2> /dev/null)" = "$a_hash" ]; then
		pass "setup: slot a's recorded identity is its program's"
	else
		fail "setup: slot a's recorded identity is not its program's hash"
	fi
	b_req="$(codesign -d -r - "$b_prog" 2>&1 | sed -n 's/^#* *designated => //p')"
	b_fda=no
	if [ -n "$b_req" ] && csreq -r="$b_req" -b "$R/b.req" > /dev/null 2>&1; then
		b_hex="$(xxd -p "$R/b.req" | tr -d '\n')"
		if sudo -n sqlite3 "$tcc" "insert or replace into access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, flags) values ('kTCCServiceSystemPolicyAllFiles', '$b_prog', 1, 2, 4, 1, X'$b_hex', 0);"; then
			sudo -n killall tccd 2> /dev/null || true
			b_fda=yes
		fi
	fi
	if [ "$b_fda" = yes ]; then
		pass "setup: Full Disk Access recorded for slot b's program (the test VMs' stand-in)"
	else
		fail "setup: Full Disk Access was not recorded for slot b's program"
	fi
	# The decoy.
	sudo -n test -d /Users/e2/.aws || : > "$R/aws-made"
	as_e2 /bin/sh -c 'mkdir -p ~/.aws && printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = handover-check-%s\n" "$2" > "$1" && chmod 600 "$1"' sh "$decoy" "$(token)"
	explicit_reads "before any shadow"
	exit "$status"
	;;

peer)
	need_slot_a
	probes_start peer
	apid="$(a_pid)"
	places > "$d/places-before"
	mark="$(lines_of "$err")"
	mark_event connect-as-root
	root_out="$(limit 20 sudo -n /usr/bin/perl "$R/peer.pl" "$hsock" 5 2>&1)"
	dev_out="$(limit 20 /usr/bin/perl "$R/peer.pl" "$hsock" 5 2>&1)"
	sleep 1
	note "peer: root's connection: ${root_out:-nothing}; the developer's: ${dev_out:-nothing}"
	if [ "$root_out" = "connected bytes=0 eof=yes" ]; then
		pass "peer: a process of root's that is not slot b's daemon is closed on and told nothing"
	else
		fail "peer: root's connection came to: ${root_out:-nothing}"
	fi
	if [ "$dev_out" = "connect-failed 13" ]; then
		pass "peer: the developer's connection is refused, EACCES, the socket being root's alone"
	else
		fail "peer: the developer's connection came to: ${dev_out:-nothing}"
	fi
	if said_since "$err" "$mark" "handover: a process that connected is not the other slot's daemon"; then
		pass "peer: slot a's daemon logged that a process that connected is not the other slot's daemon"
	else
		fail "peer: slot a's daemon did not log the refused process"
	fi
	if said_since "$err" "$mark" "handover: the other slot's daemon connected"; then
		fail "peer: slot a's daemon said the other slot's daemon connected, which a process that is not it is not"
	else
		pass "peer: slot a's daemon did not take it for the other slot's daemon"
	fi
	places > "$d/places-after"
	if cmp -s "$d/places-before" "$d/places-after" && [ "$(a_pid)" = "$apid" ] && all_answer "$apid" && active_reads a; then
		pass "peer: slot a's daemon untouched: pid $apid, the same sockets, answering by the socket, the service and either, active-slot a"
	else
		fail "peer: slot a's daemon changed: pid $(a_pid), sockets $(tr '\n' ' ' < "$d/places-after")"
	fi
	explicit_reads "after the connections"
	probes_end
	probes_judge
	exit "$status"
	;;

killed)
	need_slot_a
	probes_start killed
	apid="$(a_pid)"
	a_run="$(status_of socket | awk '{print $3}')"
	places > "$d/places-before"
	pendings > "$d/pend-before"
	mark_event shadow-starting
	if ! start_shadow killed; then
		fail "killed: the shadow did not read the processes already running within 30 s"
		stop_shadow "$d/b.err"
		probes_end
		exit 1
	fi
	mark_event shadow-seeded
	if ! wait_until 60 shadow_promotable; then
		fail "killed: the shadow did not say within 60 s of its seed that it can be promoted"
		stop_shadow "$d/b.err"
		probes_end
		exit 1
	fi
	mark_event shadow-ready
	ready_line_ok
	shadow_shape
	a_before="$(runs_in "$dlog" "$a_run")"
	mark="$(lines_of "$err")"
	mark_event shadow-killed
	sudo -n kill -9 "$bpid"
	wait_until 10 shadow_gone
	wait_until 15 said_since "$err" "$mark" "handover: this side is Primary"
	if said_since "$err" "$mark" "handover: this side is Primary"; then
		pass "killed: slot a's daemon logged that the shadow's connection ended and it is primary"
	else
		fail "killed: slot a's daemon did not log that it is primary after the shadow was killed"
	fi
	sudo -n cat "$bd/b.err" > "$d/b.err" 2> /dev/null
	sleep 3
	a_after="$(runs_in "$dlog" "$a_run")"
	places > "$d/places-after"
	if cmp -s "$d/places-before" "$d/places-after" && [ "$(a_pid)" = "$apid" ] && all_answer "$apid" && active_reads a; then
		pass "killed: slot a's daemon as before: pid $apid, the same sockets, answering by the socket, the service and either, active-slot a"
	else
		fail "killed: slot a's daemon changed: pid $(a_pid), sockets $(tr '\n' ' ' < "$d/places-after")"
	fi
	if [ "$a_after" -gt "$a_before" ]; then
		pass "killed: slot a's decisions still go to the log: $a_before refusals of its run $a_run, then $a_after"
	else
		fail "killed: no new refusal of slot a's run $a_run in the log after the shadow was killed ($a_before, then $a_after)"
	fi
	explicit_reads "after the kill"
	probes_end
	probes_judge
	exit "$status"
	;;

named)
	need_slot_a
	probes_start named
	apid="$(a_pid)"
	pendings > "$d/pend-before"
	mark_event active-slot-b
	put_active b
	mark_event shadow-starting
	if ! start_shadow named; then
		fail "named: guardd in slot b did not read the processes already running within 30 s"
		stop_shadow "$d/b.err"
		probes_end
		reset_a
		exit 1
	fi
	mark_event shadow-ready
	sleep 3
	if sudo -n grep -q -F "started as a shadow, but active-slot names this slot, so it runs as the one that enforces and tells." "$bd/b.err"; then
		pass "named: with active-slot b, it said it runs as the one that enforces and tells"
	else
		fail "named: it did not say it runs as the one that enforces and tells"
	fi
	if sudo -n grep -q -F "a shadow in slot b: no public socket is bound" "$bd/b.err"; then
		fail "named: it logged that it is a shadow"
	else
		pass "named: it did not take itself for a shadow"
	fi
	pendings > "$d/pend-after"
	if cmp -s "$d/pend-before" "$d/pend-after"; then
		pass "named: it wrote no pending log"
	else
		fail "named: new pending logs: $(comm -13 "$d/pend-before" "$d/pend-after" | tr '\n' ' ')"
	fi
	wait_until 20 shadow_answers
	b_st="$(status_of socket)"
	b_run="${b_st##* }"
	if [ "${b_st%% *}" = "$bpid" ]; then
		pass "named: guard status by the socket answers from it, pid $bpid, run $b_run: it took the control socket"
	else
		fail "named: guard status by the socket answers from ${b_st:-nothing}, not pid $bpid"
	fi
	sleep 3
	if [ "$(runs_in "$dlog" "$b_run")" -gt 0 ]; then
		pass "named: it writes the decision log: refusals of its run $b_run are in it"
	else
		fail "named: no refusal of its run $b_run in the decision log"
	fi
	explicit_reads "with slot b enforcing"
	probes_end
	probes_judge
	reset_a
	exit "$status"
	;;

early)
	early_case "${2:-}"
	;;

handover)
	need_slot_a
	probes_start handover
	apid="$(a_pid)"
	a_run="$(status_of socket | awk '{print $3}')"
	places > "$d/places-before"
	pendings > "$d/pend-before"
	mark_event shadow-starting
	if ! start_shadow handover; then
		fail "handover: the shadow did not read the processes already running within 30 s"
		stop_shadow "$d/b.err"
		probes_end
		exit 1
	fi
	mark_event shadow-seeded
	# The order is taken up only once the shadow says it can be promoted, not
	# once its seed is read: one that comes sooner is dropped.
	if ! wait_until 60 shadow_promotable; then
		fail "handover: the shadow did not say within 60 s of its seed that it can be promoted"
		stop_shadow "$d/b.err"
		probes_end
		exit 1
	fi
	mark_event shadow-ready
	ready_line_ok
	shadow_shape
	sleep 2
	if [ "$(sudo -n stat -f %z "$logs/$h_new" 2> /dev/null || echo 0)" -gt 0 ]; then
		pass "handover: the shadow's pending log holds its decisions"
	else
		fail "handover: the shadow's pending log is empty after the session's refused reads"
	fi
	promote_and_judge
	explicit_reads "after the handover"
	sleep 5
	probes_end
	probes_judge
	reset_a
	exit "$status"
	;;

notrun)
	note "sigterm-between: NOT RUN: the shadow stopped with SIGTERM between promote and promoted needs a way to delay slot a's daemon's give-up, which guardd has none of; the manual step is in the header of scripts/vm/handover-check.sh"
	;;

clean)
	for c_p in $(cat "$R/shadow.pids" 2> /dev/null); do
		if ps -o comm= -p "$c_p" 2> /dev/null | grep -q 'guardd$'; then
			sudo -n kill -TERM "$c_p"
			sleep 2
			ps -o comm= -p "$c_p" 2> /dev/null | grep -q 'guardd$' && sudo -n kill -9 "$c_p"
		fi
	done
	stop_signallers "$S"
	sudo -n pkill -9 -f "$R/worker.pl" 2> /dev/null
	if [ -s "$active" ] && ! active_reads a; then
		put_active a
		echo "put active-slot back to a"
	fi
	if [ -f "$R/aws-made" ]; then
		as_e2 /bin/sh -c 'rm -f "$1"; rmdir ~/.aws' sh "$decoy" 2> /dev/null
	else
		as_e2 /bin/sh -c 'rm -f "$1"' sh "$decoy" 2> /dev/null
	fi
	sudo -n rm -rf "$S"
	echo "cleaned: the shadows, the probes, the decoy and $S; $base left for inspection"
	;;

*)
	echo "setup, peer, killed, early, named, handover, notrun or clean" >&2
	exit 2
	;;
esac
