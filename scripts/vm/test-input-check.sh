#!/bin/sh
# Host test of the input check (scripts/vm/input-check.sh, guest/input.sh and
# what they share, guest/batch-lib.sh's paired cases and check-lib.sh): the
# syntax of each script; that the floor is the count of the cases the guest
# script makes, by hand; `paired` and `ended_as` over stand-in sessions and a
# synthetic decision log, each judgement wrong when one of eight mutants of
# them is put in; the stop of a run whose guest reaches the host or whose
# daemon is not running or does not hold the rules; and the driver, with a
# stand-in tart and ssh, judging by its floor, with six mutants of it; and the
# stand-in helper (guest/helper-stand.sh) put and taken away in made-up
# folders, with sudo, install, launchctl and pgrep standing in, with six
# mutants of it; and the stand-in engine (guest/engine-stand.sh) put, reached
# and taken away in a made-up home, with three mutants of it. Nothing here starts a VM, runs guardd, talks to launchd, or
# asks for the screen, the clipboard or a password.
#
# Usage: sh scripts/vm/test-input-check.sh
set -u
name=test-input-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/input-check.sh
guestdir=$here/guest
guest=$guestdir/input.sh
lib=$guestdir/batch-lib.sh
stand=$guestdir/helper-stand.sh
engine=$guestdir/engine-stand.sh

for f in "$driver" "$guest" "$lib" "$here/check-lib.sh" "$stand" "$guestdir/helper-stand.c" "$engine"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$driver" "$guest" "$here/check-lib.sh" "$stand" "$engine"

# The floor is what the script's cases make: two passes for each paired case
# and one for each other `pass` of the guest, and the host's own two.
paired=$(grep -c '^	paired ' "$guest")
extra=$(grep -c '^		pass ' "$guest")
floor=$(sed -n 's/^FLOOR=//p' "$driver")
[ "$paired" = 19 ] && [ "$extra" = 11 ] && [ "$floor" = $((paired * 2 + extra + 2)) ] && pass "the floor, $floor, is the guest's $paired paired cases twice over, its $extra other passes and the host's two" || fail "the floor $floor is not $paired paired cases twice, $extra and 2"
grep -q '^# 1)\. Every one passed on macOS 26 and 27\.$' "$driver" && pass "the floor says which runs passed it" || fail "the floor does not say which runs passed it"
# Every case of the check names the rule it is under, and the rules are the
# three of the batch.
for r in R-018 R-021 R-035; do
	grep -q "$r" "$guest" && pass "the guest script has cases under $r" || fail "the guest script has none under $r"
done
# The refused cases of an agent, and the cases that are told, are not mixed:
# the forms refused are the three that hide typing or ask for privileges.
for w in "hidden answer" "administrator privileges"; do
	grep -q "R-021 deny deny \"$w\"" "$guest" && pass "an agent's request holding '$w' is expected refused under R-021" || fail "no refused case for '$w'"
done
grep -q 'R-018 log allow' "$guest" && grep -q 'R-035 log allow' "$guest" && grep -q 'R-035 deny deny' "$guest" && pass "the told and the refused cases of R-018 and R-035 are both made" || fail "a told or a refused case is missing"

# The stand-in helper. Its program builds, and is never run here.
if [ "$(uname -s)" = Darwin ] && command -v cc > /dev/null; then
	cc -Wall -Wextra -Werror -o "$T/helper-stand" "$guestdir/helper-stand.c" 2> "$T/cc-helper.txt" && pass "helper-stand.c builds with -Wall -Wextra -Werror" || fail "helper-stand.c does not build: $(head -n 3 "$T/cc-helper.txt" | tr '\n' ' ')"
fi
# The guest's step sets its trap before it installs the helper.
trapped=$(grep -n '^	trap helper_gone EXIT$' "$guest" | cut -d : -f 1)
putting=$(grep -n '^	helper_put ' "$guest" | cut -d : -f 1)
[ -n "$trapped" ] && [ -n "$putting" ] && [ "$trapped" -lt "$putting" ] && pass "the helper is taken away by a trap set before it is installed" || fail "the helper is installed (line ${putting:-none}) without the trap set first (line ${trapped:-none})"

# helpertest LIB: how many of its scenarios the library met wrongly. Each run
# has a folder of its own in $T, and every path the library uses is in it.
helpertest() {
	(
		h=$(mktemp -d "$T/helper.XXXXXX") || exit 1
		base="$h/base"
		GUARD_CHECK_HELPERS="$h/Library/PrivilegedHelperTools"
		GUARD_CHECK_HELPER_JOB="$h/root/job.plist"
		mkdir "$base" "$h/Library" "$h/root"
		echo program > "$base/program"
		bootstrap=ok stays=no runs=no
		sudo() { "$@"; }
		sleep() { :; }
		install() {
			while [ "$#" -gt 2 ]; do shift; done
			cp "$1" "$2"
		}
		pgrep() { [ "$runs" = yes ]; }
		launchctl() {
			case "$1 $2" in
			"bootstrap system") [ "$bootstrap" = ok ] && [ -f "$3" ] && : > "$h/job" ;;
			"bootout system/local.guard.check.helper") [ "$stays" = yes ] || rm -f "$h/job" ;;
			"print system/local.guard.check.helper") [ -e "$h/job" ] ;;
			*) return 64 ;;
			esac
		}
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		none_left() { [ ! -e "$h/job" ] && [ ! -e "$helpers/$helper" ] && [ ! -e "$helper_job" ] && [ ! -e "$helper_job_new" ] && [ ! -e "$helper_folder_made" ]; }
		bad=0
		# 1. Nothing there: put, then everything gone, the folder too.
		helper_gone && none_left || bad=$((bad + 1))
		helper_put "$base/program" && [ "$(cat "$helpers/$helper")" = program ] && [ -e "$h/job" ] && [ ! -e "$helper_job_new" ] || bad=$((bad + 1))
		grep -q "<string>$helpers/$helper</string>" "$helper_job" && grep -q "<key>$helper</key>" "$helper_job" || bad=$((bad + 1))
		if command -v plutil > /dev/null; then plutil -lint -s "$helper_job" > /dev/null || bad=$((bad + 1)); fi
		helper_gone && none_left && [ ! -d "$helpers" ] || bad=$((bad + 1))
		# 2. The step ends half way: its trap takes everything away.
		(
			trap 'exit 130' INT TERM HUP
			trap helper_gone EXIT
			helper_put "$base/program"
			exit 7
		)
		[ "$?" = 7 ] && none_left && [ ! -d "$helpers" ] || bad=$((bad + 1))
		# 3. launchd refuses the job: said, and what was put is taken away.
		bootstrap=refused
		helper_put "$base/program" && bad=$((bad + 1))
		helper_gone && none_left && [ ! -d "$helpers" ] || bad=$((bad + 1))
		bootstrap=ok
		# 4. The folder was there: it stays, empty or with another's file.
		mkdir "$helpers"
		helper_put "$base/program" && helper_gone && none_left && [ -d "$helpers" ] || bad=$((bad + 1))
		[ -d "$helpers" ] || mkdir "$helpers"
		echo another > "$helpers/com.example.kept"
		helper_put "$base/program" && helper_gone && none_left && [ "$(cat "$helpers/com.example.kept")" = another ] || bad=$((bad + 1))
		# 5. A job launchd keeps, and a program that runs on, are each said.
		helper_put "$base/program" || bad=$((bad + 1))
		stays=yes
		helper_gone && bad=$((bad + 1))
		stays=no
		helper_gone || bad=$((bad + 1))
		runs=yes
		helper_gone && bad=$((bad + 1))
		echo "$bad"
	) 2> /dev/null
}
bad=$(helpertest "$stand")
[ "$bad" = 0 ] && pass "the stand-in helper is put, and taken away by name also after a step that ended half way, and nothing else is" || fail "the stand-in helper: ${bad:-no} judgement(s) wrong"
helpercaught() {
	hc_name=$1
	if mutate "$stand" "$T/mutant-stand.sh"; then
		hc_bad=$(helpertest "$T/mutant-stand.sh")
		[ "$hc_bad" != 0 ] && pass "helper mutant $hc_name: caught (${hc_bad:-no} judgement(s) wrong)" || fail "helper mutant $hc_name: not caught"
	else
		fail "helper mutant $hc_name: its text is not in the library exactly once"
	fi
}
helpercaught "the program is left" << 'EOF'
	sudo rm -f "$helpers/$helper"
===
	true
EOF
helpercaught "the job's description is left" << 'EOF'
	sudo rm -f "$helper_job"
===
	true
EOF
helpercaught "the job is left" << 'EOF'
	sudo launchctl bootout "system/$helper" > /dev/null 2>&1
===
	true
EOF
helpercaught "a folder made here is left" << 'EOF'
	if [ -e "$helper_folder_made" ]; then
===
	if false; then
EOF
helpercaught "a folder that was there is taken away" << 'EOF'
	if [ -e "$helper_folder_made" ]; then
===
	if true; then
EOF
helpercaught "a helper that still runs is not said" << 'EOF'
	! helper_runs && ! sudo test
===
	! sudo test
EOF

# The stand-in engine, for real, in a home of its own, named from inside it
# since a socket's path may not be long.
trapped=$(grep -n "^	trap 'helper_gone; engine_gone' EXIT\$" "$guest" | cut -d : -f 1)
putting=$(grep -n '^	engine_put ' "$guest" | cut -d : -f 1)
[ -n "$trapped" ] && [ -n "$putting" ] && [ "$trapped" -lt "$putting" ] && pass "the engine is taken away by a trap set before it listens" || fail "the engine listens (line ${putting:-none}) without the trap set first (line ${trapped:-none})"
# enginetest LIB: how many of its scenarios the library met wrongly.
enginetest() {
	(
		cd "$(mktemp -d "$T/engine.XXXXXX")" || exit 1
		base=base
		GUARD_CHECK_ENGINE_HOME=.
		mkdir base
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		none_left() { [ ! -e .colima ] && [ ! -e "$engine_made" ] && [ ! -e "$engine_pid" ]; }
		bad=0
		# 1. Nothing there; put, reached twice, and gone, its program too.
		engine_gone && none_left || bad=$((bad + 1))
		sh -c "$engine_ask" && bad=$((bad + 1))
		engine_put || bad=$((bad + 1))
		p=$(cat "$engine_pid")
		sh -c "$engine_ask && $engine_ask" || bad=$((bad + 1))
		engine_gone && none_left || bad=$((bad + 1))
		sleep 0.5
		if kill -0 "$p"; then
			bad=$((bad + 1))
			kill "$p"
		fi
		# 2. A Colima that was there is let be, and said.
		mkdir -p .colima
		engine_put && bad=$((bad + 1))
		engine_gone && [ -d .colima ] || bad=$((bad + 1))
		echo "$bad"
	) 2> /dev/null
}
bad=$(enginetest "$engine")
[ "$bad" = 0 ] && pass "the stand-in engine is put, reached and taken away, and a Colima that was there is let be" || fail "the stand-in engine: ${bad:-no} judgement(s) wrong"
enginecaught() {
	ec_name=$1
	if mutate "$engine" "$T/mutant-engine.sh"; then
		ec_bad=$(enginetest "$T/mutant-engine.sh")
		[ "$ec_bad" != 0 ] && pass "engine mutant $ec_name: caught (${ec_bad:-no} judgement(s) wrong)" || fail "engine mutant $ec_name: not caught"
	else
		fail "engine mutant $ec_name: its text is not in the library exactly once"
	fi
}
enginecaught "its program is left running" << 'EOF'
		kill "$(cat "$engine_pid")" 2> /dev/null
===
		true
EOF
enginecaught "its socket is left" << 'EOF'
	rm -f "$engine_sock"
===
	true
EOF
enginecaught "a Colima that was there is taken" << 'EOF'
	if [ -e "$engine_folder" ]; then
===
	if false; then
EOF

# paired and ended_as, over stand-in sessions that write the records the
# product would, to a synthetic log. `libtest LIB` runs six scenarios and
# gives the count of those judged wrongly.
libtest() {
	(
		base="$T/pbase"
		guest=$guestdir
		rm -rf "$T/pbase"
		mkdir -p "$base/work"
		GUARD_DECISIONS="$T/pdecisions.jsonl"
		: > "$GUARD_DECISIONS"
		sudo() { "$@"; }
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		sleep() { :; }
		# The stand-in sessions: each says what happened and, as the product
		# would, writes a record of a refusal or of a told case.
		refuse_and_record() {
			printf '%s\n' '{"rule":"R-035","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"actor":{"path":"/usr/sbin/screencapture"}}' >> "$GUARD_DECISIONS"
			echo "sh: Operation not permitted"
			echo "exit 126"
		}
		refuse_no_record() { echo "sh: Operation not permitted"; echo "exit 126"; }
		runs_and_records() {
			printf '%s\n' '{"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code"},"actor":{"path":"/usr/sbin/screencapture"}}' >> "$GUARD_DECISIONS"
			echo "exit 0"
		}
		runs_clean() { echo "exit 0"; }
		runs_but_records_a_session() {
			printf '%s\n' '{"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code"}}' >> "$GUARD_DECISIONS"
			echo "exit 0"
		}
		bad=0
		# expect LABEL WANT_PASSES WANT_FAILS: the counts since the last call.
		last_pass=0
		last_fail=0
		expect() {
			now_pass=$(grep -c '^pass: ' "$res")
			now_fail=$(grep -c '^FAIL: ' "$res")
			[ "$((now_pass - last_pass))" = "$2" ] && [ "$((now_fail - last_fail))" = "$3" ] || bad=$((bad + 1))
			last_pass=$now_pass
			last_fail=$now_fail
		}
		: > "$res"
		as_developer() { "$@"; }
		# 1. Refused and recorded, the control clean.
		in_session() { refuse_and_record; }
		as_developer() { runs_clean; }
		paired a R-035 deny deny screencapture in_session x x refused ran > /dev/null
		expect refused-and-recorded 2 0
		# 2. Refused but nothing recorded: the session's half fails.
		in_session() { refuse_no_record; }
		paired b R-035 deny deny screencapture in_session x x refused ran > /dev/null
		expect refused-without-a-record 1 1
		# 3. Wanted refused, but it ran.
		in_session() { runs_clean; }
		paired c R-035 deny deny screencapture in_session x x refused ran > /dev/null
		expect not-refused 1 1
		# 4. The control is refused.
		in_session() { refuse_and_record; }
		as_developer() { refuse_no_record; }
		paired d R-035 deny deny screencapture in_session x x refused ran > /dev/null
		expect control-refused 1 1
		# 5. The control leaves a session's record.
		in_session() { refuse_and_record; }
		as_developer() { runs_but_records_a_session; }
		paired e R-035 deny deny screencapture in_session x x refused ran > /dev/null
		expect control-recorded-as-a-session 1 1
		# 6. A told case: ran or unrefused, a record of log and allow.
		in_session() { runs_and_records; }
		as_developer() { runs_clean; }
		paired f R-035 log allow screencapture in_session x x unrefused unrefused > /dev/null
		expect told 2 0
		# 7. A case whose tool fails for its own reasons is still unrefused.
		in_session() {
			printf '%s\n' '{"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code"},"actor":{"path":"/usr/sbin/screencapture"}}' >> "$GUARD_DECISIONS"
			echo "could not create image from display"
			echo "exit 1"
		}
		paired g R-035 log allow screencapture in_session x x unrefused unrefused > /dev/null
		expect told-though-the-tool-failed 2 0
		# 8. A record of another rule does not count.
		in_session() { refuse_and_record; }
		as_developer() { runs_clean; }
		paired h R-021 deny deny screencapture in_session x x refused ran > /dev/null
		expect another-rule 1 1
		# 9. The runner named is the runner that runs: a script's session is
		# not the agent's.
		in_session() { echo "wrong runner"; echo "exit 0"; }
		in_script() { refuse_and_record; }
		as_developer() { runs_clean; }
		paired i R-035 deny deny screencapture in_script x x refused ran > /dev/null
		expect the-named-runner 2 0
		# ended_as's own table.
		ended_as ran 0 "" && ended_as refused 1 "" && ended_as unrefused 1 "failed" || bad=$((bad + 1))
		ended_as ran 1 "" && bad=$((bad + 1))
		ended_as refused 0 "" && bad=$((bad + 1))
		ended_as refused "" "" && bad=$((bad + 1))
		ended_as unrefused 126 "sh: Operation not permitted" && bad=$((bad + 1))
		ended_as nonsense 0 "" > /dev/null 2>&1
		[ "$?" = 2 ] || bad=$((bad + 1))
		echo "$bad"
	)
}
bad=$(libtest "$lib")
[ "$bad" = 0 ] && pass "paired and ended_as judge each of nine scenarios and the table of ends rightly" || fail "paired and ended_as: $bad judgement(s) wrong"
libcaught() {
	lc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		lm_bad=$(libtest "$T/mutant-lib.sh")
		[ "$lm_bad" != 0 ] && pass "paired mutant $lc_name: caught ($lm_bad judgement(s) wrong)" || fail "paired mutant $lc_name: not caught"
	else
		fail "paired mutant $lc_name: its text is not in the library exactly once"
	fi
}
libcaught "ended_as ran takes any exit" << 'EOF'
	ran) [ "$2" = 0 ] ;;
===
	ran) true ;;
EOF
libcaught "ended_as refused takes exit 0" << 'EOF'
	refused) [ -n "$2" ] && [ "$2" != 0 ] ;;
===
	refused) true ;;
EOF
libcaught "unrefused ignores the system's word" << 'EOF'
	unrefused) ! printf '%s' "$3" | grep -q 'Operation not permitted' ;;
===
	unrefused) true ;;
EOF
libcaught "the session's half does not need a record" << 'EOF'
	if ended_as "$p_want" "$p_rc" "$p_out" && recorded "$p_mark" "$p_rule" "$p_would" "$p_sent" "$p_pattern"; then
===
	if ended_as "$p_want" "$p_rc" "$p_out"; then
EOF
libcaught "the control may be a session's" << 'EOF'
	if ended_as "$p_cwant" "$(exit_of "$c_out")" "$c_out" && ! log_since "$c_mark" | grep -F "\"rule\":\"$p_rule\"" | grep -F -q '"agent":{'; then
===
	if ended_as "$p_cwant" "$(exit_of "$c_out")" "$c_out"; then
EOF
libcaught "the control may be refused" << 'EOF'
	if ended_as "$p_cwant" "$(exit_of "$c_out")" "$c_out" && ! log_since
===
	if ! log_since
EOF
libcaught "a record under another rule counts" << 'EOF'
&& recorded "$p_mark" "$p_rule" "$p_would" "$p_sent" "$p_pattern"; then
===
&& recorded "$p_mark" "R-035" "$p_would" "$p_sent" "$p_pattern"; then
EOF
libcaught "the session's own run is not run by its runner" << 'EOF'
	p_out="$($p_runner "$7")"
===
	p_out="$(in_session "$7")"
EOF

# The check library: the stop of a run, and the floor.
mkfake
chk() {
	# chk "ENV" FUNCTION ARG...: the library's function, with the stand-ins.
	c_env=$1
	shift
	(
		cd "$T/tree" || exit 1
		PATH="$T/bin:$PATH" HOME="$T/home" FAKE_CALLS="$T/calls" FAKE_GUESTBIN="$T/guestbin" status=0
		for kv in $c_env; do export "${kv?}"; done
		export PATH HOME FAKE_CALLS FAKE_GUESTBIN
		# shellcheck disable=SC1091 # beside this script.
		. "$here/check-lib.sh"
		check_init tahoe-base "$T/chk-out"
		"$@"
	) > "$T/chk.out" 2>&1
	chk_rc=$?
}
chk "" check_contained
[ "$chk_rc" = 0 ] && pass "a guest that cannot reach the host passes the containment check" || fail "containment: $(cat "$T/chk.out")"
chk "FAKE_PING=0" check_contained
[ "$chk_rc" = 1 ] && grep -q 'STOP: the guest can reach the host' "$T/chk.out" && pass "a guest that reaches the host stops the run" || fail "containment, reached: exit $chk_rc"
chk "FAKE_ESLOGGER=0" check_contained
[ "$chk_rc" = 1 ] && grep -q 'eslogger is running' "$T/chk.out" && pass "an eslogger running stops the run" || fail "eslogger running: exit $chk_rc"
# The daemon under test: each scenario is the stand-in guest's answers to the
# check's own commands, run by the shell as a guest would, so what judges is the
# library's pipes and tests and not the stand-in's reading of them.
chk "" check_fresh R-021 R-035
[ "$chk_rc" = 0 ] && grep -q 'runs as the installed file, holds R-021 R-035, and serves' "$T/chk.out" && pass "a daemon that is the payload's build, runs as the installed file, holds the rules and serves passes" || fail "fresh: $(cat "$T/chk.out")"
freshcase() {
	# freshcase ENV WORDS DESCRIPTION: the library stops the run, exit 1, saying WORDS.
	chk "$1" check_fresh R-021 R-035
	if [ "$chk_rc" = 1 ] && grep -q -F -- "$2" "$T/chk.out"; then pass "$3"; else fail "$3: exit $chk_rc: $(cat "$T/chk.out")"; fi
}
freshcase "FAKE_GUARDD=1" 'STOP: guardd is not running' "a daemon that is not running stops the run, loudly"
freshcase "FAKE_BUILT=aaaa FAKE_INSTALLED=bbbb" "STOP: the program the job runs, /Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd (sha256 bbbb), is not the one this tree's payload holds (aaaa)" "an installed guardd that is not the payload this tree made, by its hash, stops the run, loudly"
freshcase "FAKE_RUN=/tmp/guardd" 'STOP: the guardd that runs is /tmp/guardd, not the installed' "a process that is not the installed file stops the run, loudly"
freshcase "FAKE_PROGRAM=/g/slots/a/guardd.app/Contents/MacOS/guardd FAKE_RUN=/g/slots/a/guardd" 'STOP: the guardd that runs is /g/slots/a/guardd, not the installed /g/slots/a/guardd.app/Contents/MacOS/guardd.' "a bare guardd that runs when the job runs the bundle's stops the run, naming both"
freshcase "FAKE_STRINGS=1" 'STOP: the installed guardd does not hold R-021' "a build that does not hold a rule stops the run, naming it, loudly"
freshcase "FAKE_RULES=R-021" 'STOP: the installed guardd does not hold R-035' "a build that holds the first rule and not the second stops the run, naming the second"
freshcase "FAKE_NOSERVE=1" 'STOP: guardd runs but does not answer guard status, so it is not serving' "a daemon that runs and does not answer guard status stops the run, loudly"
freshcaught() {
	fc_name=$1
	if mutate "$here/check-lib.sh" "$T/mutant-check-lib.sh"; then
		fc_got=""
		for fc_env in "FAKE_BUILT=aaaa FAKE_INSTALLED=bbbb" "FAKE_RUN=/tmp/guardd" "FAKE_PROGRAM=/g/slots/a/guardd.app/Contents/MacOS/guardd FAKE_RUN=/g/slots/a/guardd" "FAKE_STRINGS=1" "FAKE_RULES=R-021" "FAKE_NOSERVE=1"; do
			(
				cd "$T/tree" || exit 1
				PATH="$T/bin:$PATH" HOME="$T/home" FAKE_CALLS="$T/calls" FAKE_GUESTBIN="$T/guestbin" status=0
				for kv in $fc_env; do export "${kv?}"; done
				export PATH HOME FAKE_CALLS FAKE_GUESTBIN
				# shellcheck disable=SC1090 # the library under test.
				. "$T/mutant-check-lib.sh"
				check_init tahoe-base "$T/chk-out"
				check_fresh R-021 R-035
			) > "$T/fc.out" 2>&1
			[ "$?" = 0 ] && fc_got="$fc_got $fc_env"
		done
		[ -n "$fc_got" ] && pass "check_fresh mutant $fc_name: caught (it lets pass:$fc_got)" || fail "check_fresh mutant $fc_name: not caught"
	else
		fail "check_fresh mutant $fc_name: its text is not in the library exactly once"
	fi
}
freshcaught "the payload's hash is not compared" << 'EOF'
	if [ -z "$built" ] || [ "$built" != "$put" ]; then
===
	if false; then
EOF
freshcaught "the process that runs is not compared" << 'EOF'
	if [ "$running" != "$program" ]; then
===
	if false; then
EOF
freshcaught "the rule's name is not looked for" << 'EOF'
		if ! g "strings '$program' | grep -q -F '$rule'"; then
===
		if ! g "strings '$program' | true"; then
EOF
freshcaught "the second rule is not looked for" << 'EOF'
	for rule in "$@"; do
===
	for rule in "$1"; do
EOF
freshcaught "serving is not asked" << 'EOF'
	if ! g '/usr/local/bin/guard status --json' | python3
===
	if false && ! g '/usr/local/bin/guard status --json' | python3
EOF
printf 'pass: a\npass: b\npass: c\n' > "$T/sum.txt"
summary() {
	# summary STATUS FLOOR FILE: the library's verdict for a results file.
	(
		out="$T/sumout"
		mkdir -p "$out"
		cp "$3" "$out/results.txt"
		vm=tahoe-base
		status=$1
		# shellcheck disable=SC1091 # beside this script.
		. "$here/check-lib.sh"
		check_summary "X" "$2"
		echo "status=$status"
	)
}
summary 0 3 "$T/sum.txt" | grep -q 'every check passed, 3 cases' && pass "a run with its floor's passes and no failure passes" || fail "summary at the floor: $(summary 0 3 "$T/sum.txt")"
summary 0 4 "$T/sum.txt" | grep -q 'not every check passed' && pass "a run below its floor fails, though nothing failed" || fail "summary below the floor"
printf 'pass: a\nFAIL: b\npass: c\npass: d\n' > "$T/sum2.txt"
summary 0 3 "$T/sum2.txt" | grep -q 'not every check passed: 3 passed, 1 failed' && pass "a failing case fails the run, whatever the floor" || fail "summary with a failure"
summary 1 3 "$T/sum.txt" | grep -q 'not every check passed' && pass "a status the run already set to failure is kept" || fail "summary with status 1"

# The driver, with the stand-ins: the order, the stop before the cases, the
# floor, and the uninstall that leaves something.
all_pass() {
	n=$1
	i=0
	: > "$T/results"
	while [ "$i" -lt "$n" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
}
floor=$(sed -n 's/^FLOOR=//p' "$driver")
# The stand-in guest's results hold the guest's cases but not the host's own
# first (written to the guest's file, which the stand-in does not keep); the
# driver adds the uninstall's, so a run at the floor has floor - 1 of them.
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && grep -q "every check passed, $floor cases" "$T/out" && pass "a run with the floor's passes passes" || fail "the floor's run: exit $rc: $(tail -n 2 "$T/out")"
order=$(grep -o 'input.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "input.sh setup input.sh cases input.sh clean " ] && pass "the steps ran in order: setup, cases, clean" || fail "the steps ran as: $order"
called "guard-daemon.sh install --test-root /Users/Shared/input/agent-sh --log-level all" && pass "Guard was installed with the stand-in agent at log level all" || fail "the install is not as the check says"
called "guard-daemon.sh uninstall" && pass "and uninstalled" || fail "no uninstall"
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && grep -q 'not every check passed' "$T/out" && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
echo "FAIL: x" >> "$T/results"
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing case fails the run" || fail "a failing case: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_LEFT=a-file" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && grep -q 'FAIL: the uninstall left something' "$T/out4/results.txt" && pass "an uninstall that leaves something fails the run" || fail "an uninstall that left: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_GUARDD=1" "$driver" tahoe-base "$T/out5"
[ "$rc" = 1 ] && ! called "input.sh cases" && pass "a daemon that is not running stops the run before any case" || fail "no daemon: exit $rc, calls: $(grep -c . "$T/calls")"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && ! called "input.sh cases" && pass "a build that does not hold the rules stops the run before any case" || fail "stale build: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && ! called "input.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a reaching guest: exit $rc"

scenarios() {
	# What the driver did in each: the floor's run, one below, a failure, a
	# stale build, a daemon not running, an uninstall that left something, a
	# step of the guest that failed, a guest that reaches the host.
	all_pass $((floor - 1))
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s1=$rc
	all_pass $((floor - 2))
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s2=$rc
	all_pass $((floor - 1))
	echo "FAIL: x" >> "$T/results"
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s3=$rc
	all_pass $((floor - 1))
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$1" tahoe-base "$T/outs"
	s4="$rc $(called 'input.sh cases' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_GUARDD=1" "$1" tahoe-base "$T/outs"
	s5="$rc $(called 'input.sh cases' && echo ran || echo stopped)"
	drive "FAKE_RESULTS=$T/results FAKE_LEFT=x" "$1" tahoe-base "$T/outs"
	s6=$rc
	drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=cases" "$1" tahoe-base "$T/outs"
	s7=$rc
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$1" tahoe-base "$T/outs"
	s8="$rc $(called 'input.sh setup' && echo ran || echo stopped)"
	echo "$s1 $s2 $s3 | $s4 | $s5 | $s6 | $s7 | $s8"
}
right=$(scenarios "$driver")
[ "$right" = "0 1 1 | 1 stopped | 1 stopped | 1 | 1 | 1 stopped" ] && pass "the driver meets the eight scenarios as it should: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		# The mutant keeps the library beside it, as the driver reads it.
		cp "$here/check-lib.sh" "$T/check-lib.sh"
		mkdir -p "$T/mutant" && cp "$T/mutant-driver.sh" "$T/mutant/input-check.sh" && cp "$here/check-lib.sh" "$T/mutant/check-lib.sh"
		dc_got=$(scenarios "$T/mutant/input-check.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "the freshness check is not made" << 'EOF'
check_fresh R-021 R-035
===
true
EOF
drivercaught "no floor" << 'EOF'
check_summary "What a session may ask of the screen, the clipboard and a password prompt" "$FLOOR"
===
check_summary "What a session may ask of the screen, the clipboard and a password prompt" 0
EOF
drivercaught "a run's own failure is not kept" << 'EOF'
g "sh $guest/input.sh cases" > "$out/cases.txt" 2>&1 || status=1
===
g "sh $guest/input.sh cases" > "$out/cases.txt" 2>&1 || true
EOF
drivercaught "the uninstall's leavings are let be" << 'EOF'
	echo "FAIL: the uninstall left something: $(grep '^left:' "$out/uninstall.txt" | head -n 1)" >> "$out/results.txt"
	status=1
===
	echo "pass: the uninstall left nothing" >> "$out/results.txt"
EOF
drivercaught "the containment check is not made" << 'EOF'
check_contained
===
true
EOF

# The driver's traps, run: killed by TERM, INT or HUP in the middle of its run,
# in dash where the host has it, it calls its guest's clean step, and uninstalls Guard, goes no further.
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed by TERM, INT or HUP mid-run, calls its guest's clean step, and uninstalls Guard and goes no further" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"
trapcaught "$driver" "the trap on exit is gone" << 'EOF'
trap cleanup EXIT
===
true
EOF
trapcaught "$driver" "the trap on a signal is gone" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapcaught "$driver" "the guest's clean step is not called on exit" << 'EOF'
		g "sh $guest/input.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
===
	true
EOF

done_with
