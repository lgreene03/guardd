#!/bin/sh
# Host test of the filter's probe script (scripts/vm/netfilter-probe.sh and its
# guest script): the syntax of each, the guest's way of refusing a step it
# does not know, the two floors of cases the driver wants being the guest's
# own checks in each mode and the driver's, every step the driver runs being
# one the guest has and every step named in its header, the driver's refusals
# to run where a guest can reach the host, without a key or without admin at
# the screen, the order of its steps in each mode, its clean-up when a step
# fails, its judgement by failures and by the floor, and each of thirteen
# mutants of the pair being told apart by the audit. Each case of the guest
# says it was written to fail against a guest where its probe did not run.
# Nothing here starts a VM, activates an extension or makes an Endpoint
# Security client.
#
# Usage: sh scripts/vm/test-netfilter-probe.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
driver=$here/netfilter-probe.sh
guest=$here/guest/netfilter-probe.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-netfilter-probe.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-netfilter-probe: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guest"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-netfilter-probe: $passes passed, $fails failed"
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
env -i PATH="$PATH" NFP_RUN=test NFP_BASE="$T/base" sh "$guest" nonsense > "$T/unknown.txt" 2>&1
[ "$?" = 2 ] && grep -q "unknown step nonsense" "$T/unknown.txt" && pass "the guest refuses a step it does not know" || fail "the guest did not refuse an unknown step"
env -i PATH="$PATH" NFP_BASE="$T/base" sh "$guest" before > "$T/norun.txt" 2>&1
[ "$?" != 0 ] && grep -q "NFP_RUN" "$T/norun.txt" && pass "the guest wants the run named" || fail "the guest ran with no run named"

# 2. The audit of a pair of files: what a mutant of either must fail. It gives
# the first aspect that is wrong, or nothing.
checks_in() { # GUEST STEP: the checks of one step's block
	awk -v s="$2" '$0 ~ "^" s "\\)$" { on = 1; next } on && /^\t;;$/ { on = 0 } on && /^\tcheck / { n++ } END { print n + 0 }' "$1"
}
audit() { # DRIVER GUEST
	d=$1
	gu=$2
	# The floors are each mode's checks and the driver's one.
	floor_on=$(sed -n 's/^FLOOR_ON=\([0-9]*\)$/\1/p' "$d")
	floor_off=$(sed -n 's/^FLOOR_OFF=\([0-9]*\)$/\1/p' "$d")
	on=0
	for s in before f1 f2 clean; do on=$((on + $(checks_in "$gu" "$s"))); done
	off=0
	for s in before f5 f6 f7 owner clean; do off=$((off + $(checks_in "$gu" "$s"))); done
	expects=$(grep -c -E '^expect [A-Za-z0-9./]+ ' "$d")
	[ -n "$floor_on" ] && [ "$floor_on" = "$((on + expects))" ] || {
		echo "the floor for amfi-on is ${floor_on:-none}, the checks are $on and the driver's $expects"
		return
	}
	[ -n "$floor_off" ] && [ "$floor_off" = "$((off + expects))" ] || {
		echo "the floor for amfi-off is ${floor_off:-none}, the checks are $off and the driver's $expects"
		return
	}
	grep -q -F 'at least $FLOOR wanted' "$d" && grep -q -F '"$passed" -ge "$FLOOR"' "$d" || {
		echo "the count is not judged against the floor"
		return
	}
	# The containment guard, the key, the admin at the screen, the clean-up.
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
	# Every step the driver runs is one the guest has, in order, per mode.
	for s in $(sed -n 's/^[[:space:]]*step \([a-z0-9]*\)$/\1/p' "$d"); do
		grep -q "^$s)" "$gu" || {
			echo "the driver runs step $s, which the guest has not"
			return
		}
	done
	order=$(sed -n 's/^[[:space:]]*step \([a-z0-9]*\)$/\1/p' "$d" | tr '\n' ' ')
	[ "$order" = "before f1 f2 f5 f6 f7 owner " ] || {
		echo "the driver's steps are: $order"
		return
	}
	n_f1=$(grep -n '^[[:space:]]*step f1$' "$d" | cut -d: -f1)
	n_f2=$(grep -n '^[[:space:]]*step f2$' "$d" | cut -d: -f1)
	n_f5=$(grep -n '^[[:space:]]*step f5$' "$d" | cut -d: -f1)
	n_f6=$(grep -n '^[[:space:]]*step f6$' "$d" | cut -d: -f1)
	n_f7=$(grep -n '^[[:space:]]*step f7$' "$d" | cut -d: -f1)
	n_ow=$(grep -n '^[[:space:]]*step owner$' "$d" | cut -d: -f1)
	[ "${n_f1:-0}" -lt "${n_f2:-0}" ] && [ "${n_f5:-0}" -lt "${n_f6:-0}" ] && [ "${n_f6:-0}" -lt "${n_f7:-0}" ] && [ "${n_f7:-0}" -lt "${n_ow:-0}" ] || {
		echo "the steps are out of order: $n_f1 $n_f2 $n_f5 $n_f6 $n_f7 $n_ow"
		return
	}
	for s in before f1 f2 f5 f6 f7 owner clean; do
		grep -q "^#   $s " "$gu" && grep -q "^$s)" "$gu" || {
			echo "the guest's step $s is not in its header and body"
			return
		}
	done
	# Each probe writes its own file of facts.
	for need in '} > "$R/F0.txt"' '"$R/F1-activate.txt" "$H" activate' '"$R/F1-deactivate.txt" "$H" deactivate' '"$R/F2-activate.txt" "$H" activate' '"$R/F2-deactivate.txt" "$H" deactivate' 'systemextensionsctl developer on' 'systemextensionsctl developer off' '> "$R/F5-$1.txt"' '} > "$R/F6.txt"' '>> "$R/F7.txt"' '} > "$R/owner.txt"'; do
		grep -q -F -- "$need" "$gu" || {
			echo "the guest does not: $need"
			return
		}
	done
	# F5 is the probe's alone, never the real build's.
	grep -q -F 'PROBE_ID=local.guard.filter.probe' "$gu" && grep -q -F 'active_id "$PROBE_ID"' "$gu" || {
		echo "F5 does not name the probe's own identifier"
		return
	}
	[ "$(grep -c 'not_active "\$REAL_ID"' "$gu")" = 1 ] && ! grep -q 'active_id "\$REAL_ID"' "$gu" || {
		echo "the real identifier is looked for other than to see the guest put back"
		return
	}
	# F7's five states, and the guest left as it was found.
	for st in not-approved active disabled killed removed; do
		grep -q -F "flow $st" "$gu" || {
			echo "F7 has no state $st"
			return
		}
	done
	grep -q -F 'pkill -9 -f' "$gu" && grep -q -F 'stopped() {' "$gu" || {
		echo "F7 does not kill the extension, or the clean-up is not judged"
		return
	}
	grep -q -E '^(# )?Each case fails against a guest' "$gu" && grep -q -F 'F3 and F4' "$gu" && grep -q -F 'F3 and F4' "$d" || {
		echo "a header does not say what is done by hand, or that each case fails against a guest where its probe did not run"
		return
	}
}
out=$(audit "$driver" "$guest")
[ -z "$out" ] && pass "the pair's floors, steps, files of facts, probe identifier, states and headers are as designed: floors $(sed -n 's/^FLOOR_ON=\([0-9]*\)$/\1/p' "$driver") and $(sed -n 's/^FLOOR_OFF=\([0-9]*\)$/\1/p' "$driver")" || fail "the pair: $out"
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
"echo '"*">> /Users/Shared/netfilter-probe/results") eval "$(printf '%s' "$last" | sed "s#/Users/Shared/netfilter-probe/results#$STUB/results#")"; exit 0 ;;
*"cat /Users/Shared/netfilter-probe/results"*) cat "$STUB/results"; exit 0 ;;
*"tar -C"*) mkdir -p "$STUB/fetched"; printf 'ProductVersion: 26.0\n' > "$STUB/fetched/F0.txt"; tar -C "$STUB/fetched" -cf - . ; exit 0 ;;
*"netfilter-probe.sh "*) step=${last##*netfilter-probe.sh }
	case " ${FAKE_FAIL_STEP:-} " in *" $step "*) echo "stand-in: $step failed"; exit 1 ;; esac
	exit 0 ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/repo/scripts/vm/sync.sh"
: > "$T/home/.ssh/guard_vm_ed25519.pub"
floor_on=$(sed -n 's/^FLOOR_ON=\([0-9]*\)$/\1/p' "$driver")
floor_off=$(sed -n 's/^FLOOR_OFF=\([0-9]*\)$/\1/p' "$driver")
# results N [FAILURE]: a results file of N passes and, if given, one failure.
results() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "f0: ok case $i" >> "$T/results"
		i=$((i + 1))
	done
	[ -z "${2:-}" ] || echo "f0: FAILED $2" >> "$T/results"
}
drive() { # TAG MODE [VAR=VALUE]...
	d_tag=$1
	d_mode=$2
	shift 2
	: > "$T/calls"
	(
		cd "$T/repo" || exit 99
		for v in "$@"; do export "${v?}"; done
		cp "${DRIVER_FILE:-$driver}" scripts/vm/netfilter-probe.sh
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/netfilter-probe.sh stand-in-vm "$T/out-$d_tag" $d_mode
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
steps() { sed -n 's/^ssh|NFP_RUN=[0-9TZ]* sh .*\/netfilter-probe\.sh \([a-z0-9]*\)$/\1/p' "$T/calls" | tr '\n' ' '; }

results $((floor_on - 1)) ""
drive on amfi-on
[ "$d_rc" = 0 ] && [ "$d_last" = "The filter's probes (amfi-on) in stand-in-vm: every check passed, $floor_on cases, at least $floor_on wanted." ] && pass "an amfi-on run with the floor's cases and no failure passes" || fail "an amfi-on run: exit $d_rc, last line \"$d_last\""
want="before f1 f2 clean clean "
[ "$(steps)" = "$want" ] && pass "the amfi-on steps run in order: ${want% }" || fail "the amfi-on steps ran as: $(steps)"
results $((floor_off - 1)) ""
drive off amfi-off
[ "$d_rc" = 0 ] && [ "$d_last" = "The filter's probes (amfi-off) in stand-in-vm: every check passed, $floor_off cases, at least $floor_off wanted." ] && pass "an amfi-off run with the floor's cases and no failure passes" || fail "an amfi-off run: exit $d_rc, last line \"$d_last\""
want="before f5 f6 f7 owner clean clean "
[ "$(steps)" = "$want" ] && pass "the amfi-off steps run in order: ${want% }" || fail "the amfi-off steps ran as: $(steps)"
grep -q -F "echo 'run/F0.txt: ok says it'" "$T/calls" && pass "the driver's own expectation of the fetched facts is recorded as a pass" || fail "no record of the fetched file's expectation"
results $((floor_on - 2)) ""
drive low amfi-on
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a run one short of the floor fails: a probe that did not run is not read as a pass" || fail "a short run: exit $d_rc, \"$d_last\""
results $((floor_on + 3)) "F0 was not written"
drive failing amfi-on
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a failure among enough passes fails the run" || fail "a failing run: exit $d_rc, \"$d_last\""
results $((floor_off - 1)) ""
drive stepfail amfi-off FAKE_FAIL_STEP=f6
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a guest step that fails fails the run" || fail "a step failure: exit $d_rc"
case "$(steps)" in *"f6 f7 owner clean"*) pass "the steps after it still run, and the guest is cleaned" ;; *) fail "the steps after the failure did not run: $(steps)" ;; esac
results $((floor_on - 1)) ""
drive early amfi-on FAKE_FAIL_STEP=before
case "$(steps)" in *"clean"*) pass "a step that fails leaves the guest cleaned, the extension deactivated by the guest's clean step" ;; *) fail "no clean step after a failure: $(steps)" ;; esac

# The refusals: nothing is run in the guest.
results $((floor_on - 1)) ""
drive reach amfi-on FAKE_PING=1
[ "$d_rc" = 1 ] && grep -q "STOP: the guest can reach the host" "$T/driver-reach.txt" && ! grep -q 'netfilter-probe.sh' "$T/calls" && pass "a guest that reaches the host stops the run before anything is done in it" || fail "the containment refusal: exit $d_rc"
drive console amfi-on FAKE_CONSOLE=root
[ "$d_rc" = 1 ] && grep -q "admin is not logged in at the screen" "$T/driver-console.txt" && ! grep -q 'netfilter-probe.sh' "$T/calls" && pass "a guest with no admin at the screen stops the run" || fail "the console refusal: exit $d_rc"
drive noroute amfi-on FAKE_NOROUTE=1
[ "$d_rc" = 1 ] && grep -q "no default gateway that is an address" "$T/driver-noroute.txt" && ! grep -q 'netfilter-probe.sh' "$T/calls" && pass "a guest with no default gateway is not taken as contained" || fail "the gateway refusal: exit $d_rc"
mv "$T/home/.ssh/guard_vm_ed25519.pub" "$T/home/.ssh/gone.pub"
drive nokey amfi-on
[ "$d_rc" = 1 ] && grep -q "there is no .*guard_vm_ed25519.pub" "$T/driver-nokey.txt" && ! grep -q 'netfilter-probe.sh' "$T/calls" && pass "no key stops the run" || fail "the key refusal: exit $d_rc"
mv "$T/home/.ssh/gone.pub" "$T/home/.ssh/guard_vm_ed25519.pub"
drive badmode nonsense
[ "$d_rc" = 2 ] && grep -q "usage: netfilter-probe.sh VM OUT amfi-on|amfi-off" "$T/driver-badmode.txt" && ! grep -q 'netfilter-probe.sh' "$T/calls" && pass "a mode that is neither is refused with the usage" || fail "the mode refusal: exit $d_rc"

# 4. Mutants of the pair, each told apart by the audit: by a finding the
# unmutated pair does not give.
base_audit=$(audit "$driver" "$guest")
mutant() { # NAME FILE-KIND(driver|guest) OLD NEW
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
mutant a-probes-file-not-written guest '	} > "$R/F6.txt"' '	} > /dev/null'
mutant f1-not-cleaning-up-with-deactivate guest '	bounded 25 "$R/F1-deactivate.txt" "$H" deactivate
' ''
mutant containment-guard-removed driver 'if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then' 'if false; then'
mutant floor-wrong driver 'FLOOR_OFF=25' 'FLOOR_OFF=24'
mutant step-order driver '	step f1
	echo "5. F2' '	step f2
	echo "5. F2'
mutant f5-using-the-real-build guest 'PROBE_ID=local.guard.filter.probe' 'PROBE_ID=local.guard.filter'
mutant developer-mode-not-put-back guest '	systemextensionsctl developer off >> "$R/F2.txt" 2>&1
' ''
mutant killed-state-dropped guest '	pkill -9 -f '"'"'GuardFilter.systemextension'"'"' 2> /dev/null
' ''
mutant clean-up-not-trapped driver 'trap cleanup EXIT' 'true'
mutant floor-not-judged driver '[ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]' '[ "$status" -eq 0 ] && [ "$bad" -eq 0 ]'
mutant disabled-state-dropped guest '	flow disabled
' ''
mutant owner-facts-not-written guest '	} > "$R/owner.txt"' '	} > /dev/null'
mutant admin-not-required driver "[ \"\$(g 'stat -f %Su /dev/console')\" = admin ]" 'true'

echo "test-netfilter-probe: $passes passed, $fails failed"
[ "$fails" = 0 ]
