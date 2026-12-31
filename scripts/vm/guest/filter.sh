#!/bin/sh
# The guest side of scripts/vm/filter-check.sh: guardd's channel for the
# content filter (R-023) on macOS, with the stand-in filter
# (filter/standin, built here and signed ad hoc with the filter's identifier)
# in place of the real one, as admin, the developer, logged in at the screen,
# with a stand-in agent session: a copy of /bin/bash that guardd treats as a
# Claude Code session's root (guard-daemon.sh --test-root), and a stand-in
# install script's session by npm_lifecycle_event.
#
# The stand-in sends its own audit token, or a token it is given, and one
# destination, over the channel, and prints the verdict. What this shows is
# what guardd does with an ask: lineage by real tokens, the departed images,
# the hold, the telling, the tripwire's count and the channel's admission by
# identifier and by code hash. It shows nothing of what the system delivers to
# a real filter (which token a flow carries, whether a name is present),
# nothing of activation, and nothing of the guard coverage row's states that
# need the extension listed as activated: with none, the row says guard-filter
# is not installed, whatever the switch.
#
# Each case fails against a guardd with no channel for the filter: no service
# is declared, so every ask is held and dropped after its hold and no record
# is made, which fails every case that waits for an answer or a record, and
# the cases that count none (outside every session, a caller refused) also
# need the counts of their own run to be as they say.
#
# Benign: documentation addresses only, never connected to: the stand-in sends
# an ask over a Mach service and connects to nothing. Nothing is downloaded;
# nothing is deleted recursively, so the run's folder is left, its files named.
#
# Usage: FILTER_RUN=ID sh filter.sh STEP
#   before    the stand-in built, signed with the filter's identifier alone,
#             and the copies made: one signed with another identifier, one
#             re-signed with the filter's identifier and another code hash
#   cdhash    prints the stand-in's code directory hash, nothing else
#   told      with --network told: the channel is served and the job declares
#             it; an agent's ask for an unlisted address is allowed and told;
#             a script's is allowed, recorded as a refusal that would have been
#             made; the developer's, outside every session, is allowed and
#             leaves no record; the status says told and answered; the
#             coverage row says the filter is not installed
#   on        with --network on: a script's ask is dropped and recorded, an
#             agent's told, guard log says it in words; a token that has gone
#             is judged as its session's, and an orphan; five asks to one host
#             do not trip the tripwire, five hosts do; four unknown tokens
#             wait together while the developer's is answered at once
#   restart   an ask in flight while guardd restarts is held and answered;
#             with guardd stopped the hold ends at eight seconds in a drop; a
#             caller with another identifier is refused and leaves no record
#   pinned    with --filter-cdhash: the stand-in is admitted, a copy re-signed
#             with the same identifier and another code hash is refused
#   unpinned  with the identifier alone: the same copy is admitted
#   off       with --network off: the job and the configuration name no
#             service, and an ask gets no answer
#   clean     the stand-ins' files removed by name
set -u
umask 077
. "$(dirname "$0")/slot.sh"

step="${1:?usage: filter.sh STEP}"
base=${FILTER_BASE:-/Users/Shared/filter-check}
R="$base/run-${FILTER_RUN:?FILTER_RUN names the run}"
results="$base/results"
agent="$base/agent-sh"
repo=${FILTER_REPO:-/Users/admin/guard}
decisions=${FILTER_DECISIONS:-/Library/Logs/Guard/decisions.jsonl}
config=${FILTER_CONFIG:-/Library/Application Support/Guard/guardd.json}
guard=/usr/local/bin/guard
ID=local.guard.filter
STANDIN="$base/bin/guard-filter-standin"
OTHER="$base/bin/other-standin"
RESIGNED="$base/bin/resigned-standin"
mkdir -p "$R" "$base/bin"

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
check() { # NAME WHAT CONDITION...
	n="$1"
	d="$2"
	shift 2
	if "$@"; then ok "$n" "$d"; else bad "$n" "$d"; fi
}
equals() { [ "$1" = "$2" ]; }
has() { printf '%s\n' "$1" | grep -q -e "$2"; }
within() { # VALUE LOW HIGH
	[ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}
# The stand-in's role: an agent's session, a script's, or the developer's.
as_agent() { "$agent" -c "$*"; }
as_script() { /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$*"; }
as_developer() { /bin/sh -c "$*"; }
# ask ROLE PROGRAM ARGS...: the verdict the stand-in prints, its exit status
# and how long it took, in whole seconds, as "VERDICT STATUS SECONDS".
ask() {
	a_role=$1
	shift
	a_t0=$(date +%s)
	a_out=$("as_$a_role" "$*" 2> /dev/null)
	a_rc=$?
	echo "${a_out:-nothing} $a_rc $(($(date +%s) - a_t0))"
}
verdict_of() { echo "$1" | awk '{print $1}'; }
seconds_of() { echo "$1" | awk '{print $3}'; }
# The decision log's line count, read as root. A count that cannot be read is
# said, and is never the same twice, so that two unreadable counts are not taken
# for a log that did not change (the redirect once ran in this shell, which
# cannot open the log, and every "as it was" held for an empty count).
log_lines() {
	ll_n="$(sudo -n wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	case $ll_n in
	"" | *[!0-9]*)
		ll_bad=$(($(cat "$R/unreadable" 2> /dev/null || echo 0) + 1))
		echo "$ll_bad" > "$R/unreadable"
		bad "$step" "the decision log's line count could not be read" >&2
		echo "unreadable-$ll_bad"
		;;
	*) echo "$ll_n" ;;
	esac
}
# keep_log: the decision log as it is, in the run's folder, which the check
# brings back before the guest is cleaned, so that a case that fails can be
# read against the records.
keep_log() {
	sudo -n test -e "$decisions" || return 0
	sudo -n cp "$decisions" "$R/decisions-$step.jsonl" 2> /dev/null && sudo -n chmod 644 "$R/decisions-$step.jsonl" 2> /dev/null || note "$step" "the decision log could not be kept"
}
records() { # TEXT...: the decision log's lines holding every TEXT, counted
	rc_n=$(sudo -n cat "$decisions" 2> /dev/null)
	for rc_t in "$@"; do
		rc_n=$(printf '%s\n' "$rc_n" | grep -F -- "$rc_t")
	done
	if [ -z "$rc_n" ]; then echo 0; else printf '%s\n' "$rc_n" | wc -l | tr -d ' '; fi
}
wait_record() {
	wr_i=0
	while [ "$(records "$@")" = 0 ] && [ "$wr_i" -lt 50 ]; do
		sleep 0.2
		wr_i=$((wr_i + 1))
	done
	[ "$(records "$@")" = 0 ] || return 0
	# Said on a failure: how long it looked, and how many lines of the log hold
	# each part, so that a record that is there but not whole, or not there, is
	# told from one that came late.
	wr_d=""
	for wr_t in "$@"; do
		wr_d="$wr_d [$wr_t] in $(sudo -n grep -c -F -- "$wr_t" "$decisions" 2> /dev/null || true) line(s);"
	done
	note "$step" "no record after $wr_i looks of 0.2 s:$wr_d the log has $(log_lines) lines" >&2
	return 1
}
status_field() { # PYTHON-EXPRESSION over the status as d
	"$guard" status --json 2> /dev/null | python3 -I -c "import json,sys; d=json.load(sys.stdin); n=d.get('network') or {}; print($1)"
}
# guardd's job and its property list, named by the slot it is in.
job_plist() { printf '%s' "${FILTER_PLIST:-$(guard_plist)}"; }
# Until guardd has ended: while it stops it still refuses the start of an agent.
stopped_job() {
	sudo -n launchctl bootout "system/$(guard_label)" > /dev/null 2>&1
	st_i=0
	while pgrep -x guardd > /dev/null && [ "$st_i" -lt 40 ]; do
		sleep 0.5
		st_i=$((st_i + 1))
	done
}
started_job() {
	sudo -n launchctl bootstrap system "$(job_plist)" > /dev/null 2>&1
	sj_i=0
	while ! "$guard" status > /dev/null 2>&1 && [ "$sj_i" -lt 60 ]; do
		sleep 0.5
		sj_i=$((sj_i + 1))
	done
}
resign() { # SRC DEST IDENTIFIER [codesign option]...
	rs_dest=$2
	rs_id=$3
	cp "$1" "$rs_dest"
	shift 3
	codesign --force --sign - -i "$rs_id" "$@" "$rs_dest" > /dev/null 2>&1
}
cdhash_of() { codesign -dv --verbose=4 "$1" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f'; }
identifier_of() { codesign -dv "$1" 2>&1 | sed -n 's/^Identifier=//p'; }

case $step in
before)
	sh "$repo/filter/build.sh" "$R/filter-build" > "$R/filter-build.txt" 2>&1
	cp "$R/filter-build/guard-filter-standin" "$STANDIN"
	resign "$STANDIN" "$OTHER" local.guard.other
	resign "$STANDIN" "$RESIGNED" "$ID" -o runtime
	check before "the stand-in is built and signed with the filter's identifier alone" equals "$(identifier_of "$STANDIN")" "$ID"
	;;
cdhash)
	cdhash_of "$STANDIN"
	;;
told)
	check told "the status says the channel is served and the layer is told" equals "$(status_field "(n.get('service'), n.get('setting'))")" "(True, 'told')"
	check told "the job declares the filter's service and the configuration names it" test "$(plutil -convert json -o - "$(job_plist)" | grep -c "\"local.guard.network.$(guard_slot)\":true")" = 1 -a "$(grep -c '"network_service": "local.guard.network"' "$config")" = 1
	r=$(ask agent "$STANDIN --address 203.0.113.9 --port 443 --hostname standin.example.test")
	check told "an agent's ask for an unlisted address is allowed" equals "$(verdict_of "$r")" allow
	check told "and told, in the decision log, under R-023, naming the address" wait_record '"rule":"R-023"' "203.0.113.9" '"sent":"allow"'
	r=$(ask script "$STANDIN --address 203.0.113.10 --port 443")
	check told "a script's ask for an unlisted address is allowed, the layer being told" equals "$(verdict_of "$r")" allow
	check told "and recorded as a refusal that would have been made: sent allow, would deny" wait_record '"rule":"R-023"' "203.0.113.10" '"sent":"allow"' '"would":"deny"'
	before=$(log_lines)
	r=$(ask developer "$STANDIN --address 203.0.113.11 --port 443")
	sleep 2
	check told "the developer's own ask, outside every session, is allowed" equals "$(verdict_of "$r")" allow
	check told "and leaves the decision log as it was" test "$(log_lines)" = "$before" -a "$(records 203.0.113.11)" = 0
	check told "the status says the channel has answered" equals "$(status_field "n.get('answered')")" True
	check told "guard coverage says guard-filter is not installed, there being no extension" has "$("$guard" coverage 2>&1)" 'guard-filter is not installed'
	;;
on)
	check on "the status says the layer is on" equals "$(status_field "n.get('setting')")" on
	r=$(ask script "$STANDIN --address 203.0.113.20 --port 443")
	check on "a script's ask for an unlisted address is dropped, with a nonzero exit" test "$(verdict_of "$r")" = drop -a "$(echo "$r" | awk '{print $2}')" = 1
	check on "and recorded as a refusal: sent deny, would deny" wait_record '"rule":"R-023"' "203.0.113.20" '"sent":"deny"' '"would":"deny"'
	r=$(ask agent "$STANDIN --address 203.0.113.21 --port 443")
	check on "an agent's ask for an unlisted address is allowed" equals "$(verdict_of "$r")" allow
	check on "and told, sent allow, naming the address" wait_record '"rule":"R-023"' "203.0.113.21" '"sent":"allow"'
	check on "guard log says the refusal in words, with its rule and the address" has "$(sudo -n "$guard" log 2>&1)" '203.0.113.20'
	tok=$(as_script "$STANDIN --print-token")
	r=$(ask developer "$STANDIN --token $tok --address 203.0.113.22 --port 443")
	check on "a token of a script's process that has gone is judged as its session's: dropped" equals "$(verdict_of "$r")" drop
	as_script "( $STANDIN --address 203.0.113.23 --port 443 > $R/orphan.out 2> /dev/null ) & exit 0"
	sleep 3
	check on "an orphan, whose parent exited at once, is judged as the script's: dropped" equals "$(cat "$R/orphan.out" 2> /dev/null)" drop
	as_script "for i in 1 2 3 4 5; do $STANDIN --address 203.0.113.30 --port 443 > /dev/null 2>&1; done"
	sleep 2
	check on "five refusals to one host do not trip the tripwire: it counts a host once" test "$(records '"rule":"R-023"' 203.0.113.30 '"tripwire"')" = 0
	as_script "for h in 31 32 33 34 35; do $STANDIN --address 203.0.113.\$h --port 443 > /dev/null 2>&1; done"
	check on "five hosts do trip it, told" wait_record '"tripwire"' "203.0.113.35"
	s0=$(date +%s)
	for p in 1 2 3 4; do
		( "$STANDIN" --token "4294967295,0,0,0,0,99910$p,0,1" --process-token "4294967295,0,0,0,0,99910$p,0,1" --address 203.0.113.4$p --port 443 > "$R/unknown-$p.out" 2> /dev/null ) &
	done
	sleep 0.3
	r=$(ask developer "$STANDIN --address 203.0.113.50 --port 443")
	check on "the developer's ask is answered at once while four unknown tokens wait" test "$(verdict_of "$r")" = allow -a "$(seconds_of "$r")" -le 2
	wait
	check on "four unknown tokens waiting together are answered in about the longest wait, not the sum" within "$(($(date +%s) - s0))" 0 6
	;;
restart)
	( "$agent" -c "$STANDIN --address 203.0.113.60 --port 443" > "$R/across.out" 2> /dev/null ) &
	across=$!
	stopped_job
	sleep 2
	started_job
	wait "$across"
	check restart "an ask in flight while guardd restarts is held and answered, not dropped" equals "$(cat "$R/across.out")" allow
	stopped_job
	r=$(ask agent "$STANDIN --address 203.0.113.61 --port 443")
	started_job
	note restart "with guardd stopped the ask gave: $r"
	check restart "with guardd stopped the ask is dropped when the hold ends" equals "$(verdict_of "$r")" drop
	check restart "and that is at eight seconds, no sooner, not much later" within "$(seconds_of "$r")" 7 10
	before=$(log_lines)
	r=$(ask agent "$OTHER --address 203.0.113.62 --port 443")
	sleep 1
	check restart "a caller signed with another identifier is refused: its ask is not answered, so it is dropped when its hold ends" test "$(verdict_of "$r")" = drop -a "$(seconds_of "$r")" -ge 7
	check restart "and leaves no record, the decision log as it was" test "$(log_lines)" = "$before" -a "$(records 203.0.113.62)" = 0
	;;
pinned)
	r=$(ask agent "$STANDIN --address 203.0.113.70 --port 443")
	check pinned "the stand-in, whose hash is pinned, is admitted" test "$(verdict_of "$r")" = allow -a "$(seconds_of "$r")" -le 4
	before=$(log_lines)
	r=$(ask agent "$RESIGNED --address 203.0.113.71 --port 443")
	sleep 1
	check pinned "a copy re-signed with the same identifier and another code hash is refused: dropped at the hold, no record" test "$(verdict_of "$r")" = drop -a "$(seconds_of "$r")" -ge 7 -a "$(records 203.0.113.71)" = 0 -a "$(log_lines)" = "$before"
	;;
unpinned)
	r=$(ask agent "$RESIGNED --address 203.0.113.72 --port 443")
	check unpinned "with the identifier alone, the re-signed copy is admitted, as the limit says" test "$(verdict_of "$r")" = allow -a "$(seconds_of "$r")" -le 4
	;;
off)
	check off "the job and the configuration name no service while the layer is off" test "$(plutil -convert json -o - "$(job_plist)" | grep -c 'local.guard.network')" = 0 -a "$(grep -c network_service "$config")" = 0
	r=$(ask agent "$STANDIN --address 203.0.113.80 --port 443")
	check off "an ask gets no answer: it is dropped when the hold ends" test "$(verdict_of "$r")" = drop -a "$(seconds_of "$r")" -ge 7
	;;
clean)
	rm -f "$STANDIN" "$OTHER" "$RESIGNED" "$agent"
	check clean "the stand-ins are removed" test ! -e "$STANDIN" -a ! -e "$OTHER" -a ! -e "$RESIGNED"
	;;
*)
	echo "filter: unknown step $step" >&2
	exit 2
	;;
esac
keep_log
exit 0
