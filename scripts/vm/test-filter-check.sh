#!/bin/sh
# Host test of the filter's channel check (scripts/vm/filter-check.sh and its
# guest script): the syntax of each, the guest's way of refusing a step it does
# not know, the floor of cases the driver wants being the guest's own checks
# and the driver's, every step the driver runs being one the guest has and
# every step named in its header, the driver's refusals to run where a guest
# can reach the host, without a key or without admin at the screen, its
# refusal of the real filter's sections and the soak anywhere, the order of its
# steps and the installs it makes between them, its hash taken only as forty
# hex digits, its clean-up, its judgement by failures and by the floor, the
# guest's identifier being the control crate's, and each of fourteen mutants of
# the pair being told apart by the audit. Each case of the guest says it was
# written to fail against a guardd with no channel for the filter. Nothing here
# starts a VM, runs guardd, signs a program or makes an Endpoint Security
# client.
#
# Usage: sh scripts/vm/test-filter-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
driver=$here/filter-check.sh
guest=$here/guest/filter.sh
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-filter-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-filter-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guest" "$root/crates/control/src/lib.rs"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-filter-check: $passes passed, $fails failed"
		exit 1
	}
done

# 1. Syntax, and the guest's way of refusing a step it does not know.
for f in "$driver" "$guest"; do
	sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
	fi
done
env -i PATH="$PATH" FILTER_RUN=test FILTER_BASE="$T/base" sh "$guest" nonsense > "$T/unknown.txt" 2>&1
[ "$?" = 2 ] && grep -q "unknown step nonsense" "$T/unknown.txt" && pass "the guest refuses a step it does not know" || fail "the guest did not refuse an unknown step"
env -i PATH="$PATH" FILTER_BASE="$T/base" sh "$guest" told > "$T/norun.txt" 2>&1
[ "$?" != 0 ] && grep -q "FILTER_RUN" "$T/norun.txt" && pass "the guest wants the run named" || fail "the guest ran with no run named"

# 2. The audit of a pair of files: what a mutant of either must fail. It gives
# the first aspect that is wrong, or nothing.
audit() { # DRIVER GUEST
	d=$1
	gu=$2
	floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$d")
	checks=$(awk '/^\t;;$/ { on = 0 } /^[a-z]+\)$/ { on = 1 } on && /^\tcheck / { n++ } END { print n + 0 }' "$gu")
	expects=$(grep -c -E '^expect [A-Za-z0-9./]+ ' "$d")
	[ -n "$floor" ] && [ "$floor" = "$((checks + expects))" ] || {
		echo "the floor is ${floor:-none}, the checks are $checks and the driver's $expects"
		return
	}
	grep -q -F 'at least $FLOOR wanted' "$d" && grep -q -F '"$passed" -ge "$FLOOR"' "$d" || {
		echo "the count is not judged against the floor"
		return
	}
	grep -q -F 'the guest can reach the host' "$d" && grep -q -F 'start-contained.sh' "$d" && grep -q -F 'if g "ping -c 2 -t 3 $gateway' "$d" || {
		echo "the containment guard is missing"
		return
	}
	grep -q -F 'trap cleanup EXIT' "$d" || {
		echo "no clean-up on exit"
		return
	}
	grep -q -F '/dev/console' "$d" && grep -q -F 'ssh-key.sh' "$d" || {
		echo "no check of the key or of admin at the screen"
		return
	}
	grep -q -F -- '--real | --soak)' "$d" && grep -q -F 'needs the AMFI-off clones' "$d" || {
		echo "the real filter's sections and the soak are not refused"
		return
	}
	grep -q -F '*[!0-9a-f]* | "")' "$d" && grep -q -F '"${#hash}" -eq 40' "$d" || {
		echo "the stand-in's hash is not taken as forty hex digits alone"
		return
	}
	# Every step the driver runs is one the guest has.
	for s in $(sed -n 's/^step \([a-z]*\)$/\1/p' "$d"); do
		grep -q "^$s)" "$gu" || {
			echo "the driver runs step $s, which the guest has not"
			return
		}
	done
	order=$(sed -n 's/^step \([a-z]*\)$/\1/p' "$d" | tr '\n' ' ')
	[ "$order" = "before told on restart pinned unpinned off " ] || {
		echo "the driver's steps are: $order"
		return
	}
	installs=$(sed -n 's/^install \([a-z]*\) \(.*\)$/\1 \2/p' "$d" | tr '\n' '|')
	[ "$installs" = 'told --network told|on --network on|pinned --network on --filter-cdhash "$hash"|unpinned --network on|off --network off|' ] || {
		echo "the driver's installs are: $installs"
		return
	}
	# The installs sit between the steps that need them.
	n_told=$(grep -n '^install told' "$d" | cut -d: -f1)
	n_st_told=$(grep -n '^step told$' "$d" | cut -d: -f1)
	n_on=$(grep -n '^install on' "$d" | cut -d: -f1)
	n_st_on=$(grep -n '^step on$' "$d" | cut -d: -f1)
	n_pin=$(grep -n '^install pinned' "$d" | cut -d: -f1)
	n_st_pin=$(grep -n '^step pinned$' "$d" | cut -d: -f1)
	n_un=$(grep -n '^install unpinned' "$d" | cut -d: -f1)
	n_st_un=$(grep -n '^step unpinned$' "$d" | cut -d: -f1)
	n_off=$(grep -n '^install off' "$d" | cut -d: -f1)
	n_st_off=$(grep -n '^step off$' "$d" | cut -d: -f1)
	[ "${n_told:-0}" -lt "${n_st_told:-0}" ] && [ "${n_st_told:-0}" -lt "${n_on:-0}" ] && [ "${n_on:-0}" -lt "${n_st_on:-0}" ] && [ "${n_st_on:-0}" -lt "${n_pin:-0}" ] && [ "${n_pin:-0}" -lt "${n_st_pin:-0}" ] && [ "${n_st_pin:-0}" -lt "${n_un:-0}" ] && [ "${n_un:-0}" -lt "${n_st_un:-0}" ] && [ "${n_st_un:-0}" -lt "${n_off:-0}" ] && [ "${n_off:-0}" -lt "${n_st_off:-0}" ] || {
		echo "an install is not before the step that needs it"
		return
	}
	for s in before cdhash told on restart pinned unpinned off clean; do
		grep -q "^#   $s " "$gu" && grep -q "^$s)" "$gu" || {
			echo "the guest's step $s is not in its header and body"
			return
		}
	done
	# The stand-in's identifier is the control crate's, the other's is not, and
	# the re-signed copy changes the code hash by its flags.
	real=$(sed -n 's/^ *pub const FILTER_IDENTIFIER: &str = "\(.*\)";$/\1/p' "$root/crates/control/src/lib.rs")
	[ "$(sed -n 's/^ID=\(.*\)$/\1/p' "$gu")" = "$real" ] || {
		echo "the guest's ID is not the control crate's FILTER_IDENTIFIER, $real"
		return
	}
	grep -q -F 'resign "$STANDIN" "$OTHER" local.guard.other' "$gu" && grep -q -F 'resign "$STANDIN" "$RESIGNED" "$ID" -o runtime' "$gu" || {
		echo "the copies are not signed with another identifier, and with the same identifier and other flags"
		return
	}
	# What each case reads.
	for need in '"$RESIGNED --address 203.0.113.71' '"$OTHER --address 203.0.113.62' '"$RESIGNED --address 203.0.113.72' '--print-token' '"would":"deny"' '"sent":"deny"' '"sent":"allow"' '"tripwire"' 'within "$(seconds_of "$r")" 7 10' 'within "$(($(date +%s) - s0))" 0 6' 'guard-filter is not installed' 'plutil -convert json -o - "$(job_plist)"' 'test "$(log_lines)" = "$before" -a "$(records 203.0.113.11)" = 0' 'npm_lifecycle_event=postinstall' 'status_field'; do
		grep -q -F -- "$need" "$gu" || {
			echo "the guest does not: $need"
			return
		}
	done
	# The overlap's bound is six seconds at most, not a prefix of a larger one.
	grep -q -E 'within "\$\(\(\$\(date \+%s\) - s0\)\)" 0 6$' "$gu" && grep -q -E 'within "\$\(seconds_of "\$r"\)" 7 10$' "$gu" || {
		echo "a bound of the overlap or of the hold is not as designed"
		return
	}
	grep -q -E '^(# )?Each case fails against a guardd with no channel' "$gu" && grep -q -F 'Sections B and C' "$d" || {
		echo "a header does not say what each case fails against, or what is not written"
		return
	}
}
out=$(audit "$driver" "$guest")
[ -z "$out" ] && pass "the pair's floor, steps, installs, identifiers, bounds and headers are as designed: a floor of $(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")" || fail "the pair: $out"
grep -q -E '\(N[0-9]+\)|review round|round [0-9]' "$driver" "$guest" && fail "a header names a plan step or a round" || pass "neither header names a plan step or a round"

# 3. The driver, over a stand-in tart and ssh that record their calls.
mkdir -p "$T/repo/scripts/vm" "$T/bin" "$T/home/.ssh"
cat > "$T/repo/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
printf 'sync|%s\n' "$*" >> "$STUB/calls"
EOF
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
case $1 in ip) echo 192.0.2.10 ;; esac
exit 0
EOF
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
for last; do :; done
printf 'ssh|%s\n' "$last" >> "$STUB/calls"
case "$last" in
*"stat -f %Su /dev/console"*) echo "${FAKE_CONSOLE:-admin}"; exit 0 ;;
*"route -n get default"*) [ -n "${FAKE_NOROUTE:-}" ] || echo "${FAKE_GATEWAY:-192.0.2.1}"; exit 0 ;;
*ping*) [ -n "${FAKE_PING:-}" ]; exit $? ;;
*sw_vers*) printf 'ProductName:\tmacOS\nProductVersion:\t26.0\n'; exit 0 ;;
"echo '"*">> /Users/Shared/filter-check/results") eval "$(printf '%s' "$last" | sed "s#/Users/Shared/filter-check/results#$STUB/results#")"; exit 0 ;;
*"cat /Users/Shared/filter-check/results"*) cat "$STUB/results"; exit 0 ;;
*"tar -C"*) tar -cf - -T /dev/null; exit 0 ;;
*"guard-daemon.sh uninstall"*) [ -z "${FAKE_LEFT:-}" ] && echo "left: none" || echo "left: /Library/Application Support/Guard"; exit 0 ;;
*"guard-daemon.sh install"*) [ -z "${FAKE_INSTALL_FAIL:-}" ] || { echo "stand-in: install failed"; exit 1; }; exit 0 ;;
*"filter.sh cdhash"*) echo "${FAKE_HASH:-2e3eb377881dca0f24c407abcc4b933ec3d66ecf}"; exit 0 ;;
*"filter.sh "*) step=${last##*filter.sh }
	case " ${FAKE_FAIL_STEP:-} " in *" $step "*) echo "stand-in: $step failed"; exit 1 ;; esac
	exit 0 ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/repo/scripts/vm/sync.sh"
: > "$T/home/.ssh/guard_vm_ed25519.pub"
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")
results() { # N [FAILURE]
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "told: ok case $i" >> "$T/results"
		i=$((i + 1))
	done
	[ -z "${2:-}" ] || echo "told: FAILED $2" >> "$T/results"
}
drive() { # TAG [VAR=VALUE]... -- [DRIVER ARGS...]
	d_tag=$1
	shift
	: > "$T/calls"
	(
		cd "$T/repo" || exit 99
		while [ $# -gt 0 ] && [ "$1" != -- ]; do
			export "${1?}"
			shift
		done
		[ $# -gt 0 ] && shift
		cp "${DRIVER_FILE:-$driver}" scripts/vm/filter-check.sh
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/filter-check.sh "${VM:-stand-in-vm}" "$T/out-$d_tag" "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
steps() { sed -n 's/^ssh|FILTER_RUN=[0-9TZ]* sh .*\/filter\.sh \([a-z]*\)$/\1/p' "$T/calls" | tr '\n' ' '; }

results $((floor - 1)) ""
drive ok --
[ "$d_rc" = 0 ] && [ "$d_last" = "The filter's channel in stand-in-vm: every check passed, $floor cases, at least $floor wanted." ] && pass "a run with the floor's cases and no failure passes" || fail "an ok run: exit $d_rc, last line \"$d_last\""
want="before told on restart cdhash pinned unpinned off clean clean "
[ "$(steps)" = "$want" ] && pass "the steps run in order: ${want% }" || fail "the steps ran as: $(steps)"
installs=$(sed -n 's/^ssh|sh .*\/guard-daemon\.sh install --test-root [^ ]* \(.*\)$/\1/p' "$T/calls" | tr '\n' '|')
[ "$installs" = '--network told|--network on|--network on --filter-cdhash 2e3eb377881dca0f24c407abcc4b933ec3d66ecf|--network on|--network off|' ] && pass "Guard is installed with each setting in turn, the pin given with the stand-in's own hash alone" || fail "the installs were: $installs"
n_un=$(grep -c 'guard-daemon.sh uninstall' "$T/calls")
[ "$n_un" = 2 ] && pass "Guard is uninstalled before the run and after it, and not again at the end" || fail "$n_un uninstalls"
grep -q -F "echo 'uninstall.txt: ok says it'" "$T/calls" && pass "the driver's own expectation of the uninstall is recorded as a pass" || fail "no record of the uninstall's expectation"
results $((floor - 2)) ""
drive low --
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a run one short of the floor fails: a step that did not run is not read as a pass" || fail "a short run: exit $d_rc, \"$d_last\""
results $((floor + 3)) "an ask was not answered"
drive failing --
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a failure among enough passes fails the run" || fail "a failing run: exit $d_rc, \"$d_last\""
results $((floor - 1)) ""
drive left FAKE_LEFT=1 --
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && grep -q "does NOT say" "$T/driver-left.txt" && pass "an uninstall that leaves something fails the run" || fail "a left run: exit $d_rc"
results $((floor - 1)) ""
drive stepfail FAKE_FAIL_STEP=on --
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a guest step that fails fails the run" || fail "a step failure: exit $d_rc"
case "$(steps)" in *"on restart cdhash pinned"*) pass "and the steps after it still run" ;; *) fail "the steps after the failure did not run: $(steps)" ;; esac
results $((floor - 1)) ""
drive badhash FAKE_HASH=not-a-hash --
[ "$d_rc" = 1 ] && grep -q "is not 40 hex digits" "$T/driver-badhash.txt" && ! grep -q -e '--filter-cdhash' "$T/calls" && pass "a hash that is not forty hex digits stops the run before it is given to the installer" || fail "the hash refusal: exit $d_rc"
drive shorthash FAKE_HASH=2e3eb377 --
[ "$d_rc" = 1 ] && grep -q "is not 40 hex digits" "$T/driver-shorthash.txt" && pass "and a short one" || fail "the short hash: exit $d_rc"
results $((floor - 1)) ""
drive installfail FAKE_INSTALL_FAIL=1 --
install_at=$(grep -n 'guard-daemon.sh install' "$T/calls" | head -n 1 | cut -d: -f1)
uninstall_after=$(grep -n 'guard-daemon.sh uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
clean_after=$(grep -n 'filter.sh clean' "$T/calls" | tail -n 1 | cut -d: -f1)
[ "$d_rc" = 1 ] && grep -q "STOP: the told install failed" "$T/driver-installfail.txt" && [ -n "$install_at" ] && [ "${clean_after:-0}" -gt "$install_at" ] && [ "${uninstall_after:-0}" -gt "$install_at" ] && pass "an install that fails stops the run, and the clean-up still cleans and uninstalls" || fail "the install failure: exit $d_rc"

# The refusals: nothing is run in the guest.
results $((floor - 1)) ""
drive reach FAKE_PING=1 --
[ "$d_rc" = 1 ] && grep -q "STOP: the guest can reach the host" "$T/driver-reach.txt" && ! grep -q 'filter.sh\|guard-daemon' "$T/calls" && pass "a guest that reaches the host stops the run before anything is done in it" || fail "the containment refusal: exit $d_rc"
drive console FAKE_CONSOLE=root --
[ "$d_rc" = 1 ] && grep -q "admin is not logged in at the screen" "$T/driver-console.txt" && ! grep -q 'filter.sh\|guard-daemon' "$T/calls" && pass "a guest with no admin at the screen stops the run" || fail "the console refusal: exit $d_rc"
drive noroute FAKE_NOROUTE=1 --
[ "$d_rc" = 1 ] && grep -q "no default gateway that is an address" "$T/driver-noroute.txt" && ! grep -q 'filter.sh\|guard-daemon' "$T/calls" && pass "a guest with no default gateway is not taken as contained" || fail "the gateway refusal: exit $d_rc"
mv "$T/home/.ssh/guard_vm_ed25519.pub" "$T/home/.ssh/gone.pub"
drive nokey --
[ "$d_rc" = 1 ] && grep -q "there is no .*guard_vm_ed25519.pub" "$T/driver-nokey.txt" && ! grep -q 'filter.sh\|guard-daemon' "$T/calls" && pass "no key stops the run" || fail "the key refusal: exit $d_rc"
mv "$T/home/.ssh/gone.pub" "$T/home/.ssh/guard_vm_ed25519.pub"
drive real -- --real
[ "$d_rc" = 2 ] && grep -q "needs the AMFI-off clones tahoe-filter and gate-filter, not stand-in-vm" "$T/driver-real.txt" && [ ! -s "$T/calls" ] && pass "the real filter's sections are refused in a guest that is not an AMFI-off clone, nothing run" || fail "the --real refusal: exit $d_rc"
drive soak -- --soak 24
[ "$d_rc" = 2 ] && grep -q "needs the AMFI-off clones" "$T/driver-soak.txt" && [ ! -s "$T/calls" ] && pass "the soak is refused too" || fail "the --soak refusal: exit $d_rc"
drive realclone VM=tahoe-filter -- --real
[ "$d_rc" = 2 ] && grep -q "not written; nothing is run here" "$T/driver-realclone.txt" && [ ! -s "$T/calls" ] && pass "and in the clone itself, where it says they are not written and runs nothing" || fail "the clone's --real: exit $d_rc"
drive badarg -- --nonsense
[ "$d_rc" = 2 ] && grep -q "usage: filter-check.sh" "$T/driver-badarg.txt" && [ ! -s "$T/calls" ] && pass "an argument it does not know is refused with the usage" || fail "the argument refusal: exit $d_rc"

# 3b. The guest's count of the decision log's lines is read as root, says when
# it cannot be read, and is never the same twice then, so that an unreadable log
# is not taken for one that did not change; and the log is kept for the host.
ll_body=$(sed -n '/^log_lines() {$/,/^}$/p' "$guest")
keep_body=$(sed -n '/^keep_log() {$/,/^}$/p' "$guest")
ll_run() { # FUNCTION-TEXT STAND-IN-SUDO: two counts, one per line, and what bad was told
	printf '%s\n' "R=$T/ll-run; mkdir -p \"\$R\"; rm -f \"\$R/unreadable\"; step=told; decisions=/x/decisions.jsonl; results=/dev/null" \
		"bad() { echo \"bad \$*\" >&2; }" "sudo() { $2; }" "$1" 'log_lines; log_lines' > "$T/ll-harness.sh"
	sh "$T/ll-harness.sh" 2> "$T/ll-bad.txt"
}
ll_ok=$(ll_run "$ll_body" '[ "$1" = -n ] && shift; echo "   57 $3"' | tr '\n' ' ')
[ "$ll_ok" = "57 57 " ] && pass "the guest reads the decision log's line count as root: a count is the number alone" || fail "log_lines read a count as: $ll_ok"
ll_un=$(ll_run "$ll_body" 'return 1' | tr '\n' ' ')
ll_a=$(printf '%s' "$ll_un" | awk '{print $1}')
ll_b=$(printf '%s' "$ll_un" | awk '{print $2}')
if [ "$ll_a" != "$ll_b" ] && [ "${ll_a#unreadable-}" != "$ll_a" ] && [ "${ll_b#unreadable-}" != "$ll_b" ] && [ "$(grep -c '^bad told' "$T/ll-bad.txt")" = 2 ]; then
	pass "a count that cannot be read is said each time and is never equal to another, so no case holds for two unreadable counts"
else
	fail "log_lines with an unreadable log said: $ll_un, bad: $(tr '\n' '|' < "$T/ll-bad.txt")"
fi
ll_old=$(ll_run 'log_lines() { sudo -n wc -l < "$decisions" 2> /dev/null | tr -d " "; }' 'return 1' | tr '\n' ' ')
[ "$ll_old" = "  " ] || [ "$ll_old" = " " ] || [ -z "$(printf '%s' "$ll_old" | tr -d ' ')" ] && pass "the earlier way, a redirect run by the shell that cannot open the log, gives an empty count twice, equal to itself, as the defect was" || fail "the earlier log_lines gave: $ll_old"
ll_mut=$(printf '%s\n' "$ll_body" | sed 's/^	"" | \*\[!0-9\]\*)$/	NEVER)/')
ll_mutrun=$(ll_run "$ll_mut" 'return 1' | tr '\n' ' ')
ll_c=$(printf '%s' "$ll_mutrun" | awk '{print $1}')
ll_d=$(printf '%s' "$ll_mutrun" | awk '{print $2}')
if [ "$ll_c" = "$ll_d" ]; then pass "a log_lines that does not say an unreadable count gives equal counts, which the case above refuses"; else fail "the mutant log_lines is not told apart: $ll_mutrun"; fi
if printf '%s\n' "$keep_body" | grep -q 'cp "$decisions" "$R/decisions-$step.jsonl"' && grep -q '^keep_log$' "$guest"; then
	pass "the guest keeps the decision log in the run's folder, which the driver brings back, after each step"
else
	fail "keep_log: $keep_body"
fi
grep -q 'tar -C \$base/run-\$run' "$driver" && pass "the driver brings the run's folder back before the guest is cleaned" || fail "the driver does not bring the run's folder back"

# 3c. A run's results are its own: the guest's results file is emptied before
# the first step, since the file is the one the driver brings back and counts,
# and an earlier run's lines in it (a failure the earlier build had) were counted
# as this run's; and a record that is not found says how long it looked and what
# the log holds of each part.
if grep -n '`: > \$base/results`\|: > \$base/results"$' "$driver" > /dev/null && [ "$(grep -n ': > $base/results' "$driver" | head -n 1 | cut -d: -f1)" -lt "$(grep -n '^step before$' "$driver" | head -n 1 | cut -d: -f1)" ]; then
	pass "the driver empties the guest's results file before its first step, so an earlier run's lines are not counted as this run's"
else
	fail "the driver does not empty the results file before the first step"
fi
wr_body=$(sed -n '/^wait_record() {$/,/^}$/p' "$guest")
wr_run() { # LOOKS-COUNT-FOR-RECORDS: records says 0 until it has been asked that many times
	printf '%s\n' 'step=told; decisions=/x/d.jsonl; results=/dev/null' \
		"records() { n=\$(cat \"$T/wr-n\" 2> /dev/null || echo 0); n=\$((n + 1)); echo \"\$n\" > \"$T/wr-n\"; [ \"\$n\" -gt $1 ] && echo 1 || echo 0; }" \
		'sleep() { :; }' 'sudo() { [ "$1" = -n ] && shift; if [ "$1" = grep ]; then echo 0; return 1; fi; "$@"; }' 'log_lines() { echo 41; }' \
		'note() { echo "NOTE $*"; }' "$wr_body" 'wait_record A B; echo "rc=$?"' > "$T/wr-harness.sh"
	rm -f "$T/wr-n"
	sh "$T/wr-harness.sh" 2>&1
}
wr_late=$(wr_run 12 | tr '\n' ' ')
wr_never=$(wr_run 100000 | tr '\n' ' ')
if [ "$wr_late" = "rc=0 " ] && printf '%s' "$wr_never" | grep -q 'NOTE told no record after 50 looks of 0.2 s: \[A\] in 0 line(s); \[B\] in 0 line(s); the log has 41 lines' && printf '%s' "$wr_never" | grep -q 'rc=1'; then
	pass "a record that comes after twelve looks is found, and one that does not says that it looked fifty times and how many lines hold each part"
else
	fail "wait_record said: late $wr_late, never $wr_never"
fi

# keep_log copies the decision log into the run's results after a step, and says
# nothing where there is no log yet, as before the first install and after the
# last uninstall, where a "could not be kept" is no fault of the run.
kl_body=$(sed -n '/^keep_log() {$/,/^}$/p' "$guest")
kl_run() { # DECISIONS-FILE: what the step said and whether the copy is in the results
	rm -rf "$T/kl" && mkdir -p "$T/kl"
	printf '%s\n' 'step=told' "R=$T/kl" "decisions=$1" 'sudo() { [ "$1" != -n ] || shift; "$@"; }' 'note() { echo "NOTE $*"; }' "$kl_body" 'keep_log; echo "rc=$?"' > "$T/kl/h.sh"
	sh "$T/kl/h.sh" 2>&1 | tr '\n' ' '
	[ -f "$T/kl/decisions-told.jsonl" ] && echo "copied" || echo "not copied"
}
echo '{"seq":1}' > "$T/kl-log.jsonl"
kl_there=$(kl_run "$T/kl-log.jsonl")
kl_none=$(kl_run "$T/kl-no-such-log.jsonl")
[ "$kl_there" = "rc=0 copied" ] && [ "$kl_none" = "rc=0 not copied" ] && pass "keep_log copies a log that is there and says nothing of one that is not yet" || fail "keep_log: there: $kl_there; none: $kl_none"

# 4. Mutants of the pair, each told apart by the audit: by a finding the
# unmutated pair does not give.
base_audit=$(audit "$driver" "$guest")
mutant() { # NAME KIND(driver|guest) OLD NEW
	m_file=$T/mutant-$1
	m_kind=$2
	if [ "$m_kind" = driver ]; then m_src=$driver; else m_src=$guest; fi
	"$(command -v python3 || echo python3)" -I - "$m_src" "$m_file" "$3" "$4" << 'EOF'
import sys
src, dst, old, new = sys.argv[1:5]
text = open(src).read()
if text.count(old) != 1:
    print("MISSING %d" % text.count(old))
    sys.exit(1)
open(dst, "w").write(text.replace(old, new))
EOF
	[ -f "$m_file" ] || {
		fail "mutant $1 did not apply"
		return
	}
	if [ "$m_kind" = driver ]; then got=$(audit "$m_file" "$guest"); else got=$(audit "$driver" "$m_file"); fi
	if [ -n "$got" ] && [ "$got" != "$base_audit" ]; then
		pass "mutant $1 is told apart: $got"
	else
		fail "mutant $1 SURVIVES the audit"
	fi
}
mutant identifier-not-the-filters guest 'ID=local.guard.filter' 'ID=local.guard.filterx'
mutant resigned-copy-with-the-same-flags guest 'resign "$STANDIN" "$RESIGNED" "$ID" -o runtime' 'resign "$STANDIN" "$RESIGNED" "$ID"'
mutant developer-judged-by-allow-alone guest 'test "$(log_lines)" = "$before" -a "$(records 203.0.113.11)" = 0' 'true'
mutant hold-bound-widened guest 'within "$(seconds_of "$r")" 7 10' 'within "$(seconds_of "$r")" 0 100'
mutant overlap-bound-widened guest 'within "$(($(date +%s) - s0))" 0 6' 'within "$(($(date +%s) - s0))" 0 60'
mutant floor-wrong driver 'FLOOR=35' 'FLOOR=34'
mutant floor-not-judged driver '[ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]' '[ "$status" -eq 0 ] && [ "$bad" -eq 0 ]'
mutant refused-copy-is-the-stand-in guest '"$RESIGNED --address 203.0.113.71' '"$STANDIN --address 203.0.113.71'
mutant containment-guard-removed driver 'if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then' 'if false; then'
mutant real-sections-not-refused driver '--real | --soak)' '--real-never | --soak-never)'
mutant uninstall-not-judged driver 'expect uninstall.txt "left: none"' 'true'
mutant pinned-before-on driver 'step on
' 'step pinned
'
mutant hash-not-validated driver '*[!0-9a-f]* | "") echo' '"") echo'
mutant unpinned-case-dropped guest '"$RESIGNED --address 203.0.113.72' '"$STANDIN --address 203.0.113.72'

echo "test-filter-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
