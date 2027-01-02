#!/bin/sh
# Host test of scripts/vm/release-check.sh: which checks it runs, with what
# arguments, in which tier, and what its summary says. It runs on the host
# with no VM: a stand-in tart and ssh answer the driver's header, and a
# stand-in for every check script only records how it was called and prints
# a last line. Nothing here starts a VM, runs guardd or makes an Endpoint
# Security client, and nothing outside a folder of its own is changed.
#
# Usage: sh scripts/vm/test-release-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
script=$here/release-check.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-vm-release-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-release-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
# Everything below is made in T; removed by name at the end.
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ ! -f "$script" ]; then
	fail "release-check.sh is not beside this test, at $script"
	echo "test-release-check: $passes passed, $fails failed"
	exit 1
fi

# The stand-in repository the driver runs from: the driver, and a stand-in
# for each script its run lines name. Each stand-in writes its name and its
# arguments, each after a bar, to STUB/calls, so an argument with a space in
# it stays one; FAKE_FAIL names scripts that fail, FAKE_LOST those that print a
# failed case and still end as passed, and FAKE_REBOOT makes the
# reboot check end as one that missed the race (untested) or left something
# (left).
mkdir -p "$T/repo/scripts/vm" "$T/bin" "$T/home"
cp "$script" "$T/repo/scripts/vm/release-check.sh"
scripts=$(sed -n -E 's/^(run|optin) [a-z0-9]+ sh scripts\/vm\/([A-Za-z0-9_.-]*) .*/\2/p' "$script")
for s in $scripts; do
	cat > "$T/repo/scripts/vm/$s" << 'EOF'
#!/bin/sh
n=$(basename "$0")
{
	printf '%s' "$n"
	for a in "$@"; do printf '|%s' "$a"; done
	echo
} >> "$STUB/calls"
echo "stand-in $n running"
case " ${FAKE_MOVE:-} " in *" $n "*) echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb > "$STUB/head" ;; esac
case " ${FAKE_DIRTY:-} " in *" $n "*) printf ' M scripts/x.sh\n?? scripts/y.sh\n' >> "$STUB/status" ;; esac
case " ${FAKE_FAIL:-} " in *" $n "*) echo "stand-in $n: FAILED"; exit 1 ;; esac
case " ${FAKE_LOST:-} " in *" $n "*) printf '%s\n' "pass: one" "   FAIL: two" ;; esac
if [ "$n" = reboot-uninstall-check.sh ]; then
	case ${FAKE_REBOOT:-} in
	untested)
		echo "Uninstall after a reboot in $1: NOT TESTED, root never held the console in ${3:-5} round(s); run more rounds."
		exit 1
		;;
	left)
		echo "Uninstall after a reboot in $1: something left in 1 of ${3:-5} round(s)."
		exit 1
		;;
	esac
fi
echo "stand-in $n: passed"
EOF
done

# The stand-in tart and ssh: each records its call and runs nothing.
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
printf 'tart %s\n' "$*" >> "$STUB/vm-calls"
[ "$1" = ip ] && echo 192.0.2.10
exit 0
EOF
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
printf 'ssh %s\n' "$*" >> "$STUB/vm-calls"
printf 'ProductName:\tmacOS\nProductVersion:\t26.0\nBuildVersion:\tstand-in\n'
exit 0
EOF
# The stand-in git: the commit and the changes the driver reads are two files
# the test sets, and a stand-in check may change them while it runs. The
# repository the driver runs in is no git repository.
cat > "$T/bin/git" << 'EOF'
#!/bin/sh
[ -z "${FAKE_GIT_DOWN:-}" ] || exit 1
case "$1 ${2:-}" in
"rev-parse HEAD") cat "$STUB/head" ;;
"status --porcelain") cat "$STUB/status" ;;
*) echo "stand-in git: no $*" >&2; exit 1 ;;
esac
EOF
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/bin/git"
A40=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
B40=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
tree_is() { echo "$A40" > "$T/head"; printf '%s' "$1" > "$T/status"; }
tree_is ""

# run TAG [ENV=VALUE...] -- ARG...: the driver, run from the stand-in
# repository with the stand-ins first on the PATH and the arguments as
# given; sets rc, and out to T/out-TAG, which the caller names as OUT.
run() {
	r_tag=$1
	shift
	out=$T/out-$r_tag
	: > "$T/calls"
	: > "$T/vm-calls"
	(
		cd "$T/repo" || exit 99
		while [ $# -gt 0 ] && [ "$1" != -- ]; do
			export "${1?}"
			shift
		done
		[ $# -gt 0 ] && shift
		PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh scripts/vm/release-check.sh "$@"
	) > "$T/driver-$r_tag.txt" 2>&1
	rc=$?
}
has_line() { grep -E -q "^$1 +$2 +[0-9]+s  " "$out/summary.txt" 2> /dev/null; }
said() { grep -F -q -- "$1" "$out/summary.txt" 2> /dev/null; }
verdict() { tail -n 1 "$out/summary.txt" 2> /dev/null; }
order_of() { sed -E -n 's/^([a-z0-9]+) +(pass|FAIL|skip) +[0-9]+s  .*/\1/p' "$out/summary.txt" 2> /dev/null | tr '\n' ' '; }
called() { grep -F -x -q -- "$1" "$T/calls"; }
nothing_ran() { [ ! -s "$T/calls" ] && [ ! -s "$T/vm-calls" ] && [ ! -e "$out" ]; }

all="service realwork notices cycle tamper reports upgrade nettrace tokens codex history restart channel reboot boundary pm terminal sshagent breadth privacy diagnose canary mutes tripwire signin elevate phrase filter volume input programs disguise records timeline connections settings attackcred attackpersist reach"

# The list of checks and the run lines agree, name for name and in order,
# so a check added to one and not the other is caught here.
listed=$(sed -n 's/^CHECKS="\(.*\)"$/\1/p' "$script")
lines=$(sed -n 's/^run \([a-z0-9]*\) sh scripts\/vm\/.*/\1/p' "$script" | tr '\n' ' ')
[ "$listed " = "$lines" ] && [ "$listed" = "$all" ] && pass "CHECKS names every run line's check, in its order" || fail "CHECKS \"$listed\", run lines \"$lines\""
# The opt-in checks, outside that list, agree with their optin lines the same
# way, and none is in the list.
optin_listed=$(sed -n 's/^OPT_IN="\(.*\)"$/\1/p' "$script")
optin_lines=$(sed -n 's/^optin \([a-z0-9]*\) sh scripts\/vm\/.*/\1/p' "$script" | tr '\n' ' ')
[ "$optin_listed " = "$optin_lines" ] && [ "$optin_listed" = "handover netfilter" ] && pass "OPT_IN names every optin line's check, in its order" || fail "OPT_IN \"$optin_listed\", optin lines \"$optin_lines\""
for o in $optin_listed; do
	case " $all " in *" $o "*) fail "the opt-in check $o is in the default list" ;; *) pass "the opt-in check $o is not in the default list" ;; esac
done
# The header's paragraph for a check names the floor the check's own script
# sets, so a floor changed in a script is changed here too.
floor_named() { # LABEL SCRIPT VARIABLE [VARIABLE]: the floor is the sum of the variables a run adds up
	f_floor=$(sed -n "s/^$3=\([0-9]*\)\$/\1/p" "$here/$2")
	[ -z "${4:-}" ] || f_floor=$((f_floor + $(sed -n "s/^$4=\([0-9]*\)\$/\1/p" "$here/$2")))
	[ -n "$f_floor" ] && sed -n "/^#   $1 /,/($2/p" "$script" | tr -d '#' | tr '\n' ' ' | tr -s ' ' | grep -q -F "at least $f_floor cases" && pass "the header's paragraph for $2 names its floor, $f_floor" || fail "the header's paragraph for $2 does not name its floor, ${f_floor:-none}"
}
floor_named Signin signin-check.sh FLOOR
floor_named Elevate elevate-check.sh FLOOR
floor_named Phrase phrase-check.sh FLOOR
floor_named Filter filter-check.sh FLOOR
floor_named Volume volume-check.sh FLOOR SHARE_FLOOR
floor_named Input input-check.sh FLOOR
floor_named Programs programs-check.sh FLOOR
floor_named Disguise disguise-check.sh FLOOR
floor_named Records records-check.sh FLOOR
floor_named Connections connections-check.sh FLOOR
floor_named Settings system-settings-check.sh FLOOR
floor_named netfilter netfilter-probe.sh FLOOR_ON

# Usage errors: a usage or a refusal, exit 2, and nothing run, no OUT made.
run noargs --
[ "$rc" = 2 ] && nothing_ran && grep -q "^usage: " "$T/driver-noargs.txt" && pass "no arguments: a usage, exit 2, nothing run" || fail "no arguments: exit $rc: $(cat "$T/driver-noargs.txt")"
grep -q "^opt-in checks, run only when named: handover netfilter$" "$T/driver-noargs.txt" && pass "the usage names the opt-in checks" || fail "usage: $(cat "$T/driver-noargs.txt")"
run onlyvm -- stand-in-vm
[ "$rc" = 2 ] && nothing_ran && grep -q "^usage: " "$T/driver-onlyvm.txt" && pass "no OUT: a usage, exit 2, nothing run" || fail "no OUT: exit $rc: $(cat "$T/driver-onlyvm.txt")"
run unknown -- stand-in-vm "$T/out-unknown" diagnose no-such-check
[ "$rc" = 2 ] && nothing_ran && grep -q "no-such-check" "$T/driver-unknown.txt" && pass "an unknown check: refused by name, exit 2, nothing run" || fail "an unknown check: exit $rc: $(cat "$T/driver-unknown.txt")"
grep -q "the opt-in checks, run only when named: handover netfilter$" "$T/driver-unknown.txt" && pass "the refusal of an unknown check names the opt-in checks" || fail "unknown check: $(cat "$T/driver-unknown.txt")"
run badopt -- --fast stand-in-vm "$T/out-badopt"
[ "$rc" = 2 ] && nothing_ran && grep -q -e "--fast" "$T/driver-badopt.txt" && pass "an unknown option: refused by name, exit 2, nothing run" || fail "an unknown option: exit $rc: $(cat "$T/driver-badopt.txt")"
run badtier -- --tier quick stand-in-vm "$T/out-badtier"
[ "$rc" = 2 ] && nothing_ran && grep -q "quick" "$T/driver-badtier.txt" && pass "an unknown tier: refused by name, exit 2, nothing run" || fail "an unknown tier: exit $rc: $(cat "$T/driver-badtier.txt")"
run notier -- stand-in-vm "$T/out-notier" --tier
[ "$rc" = 2 ] && nothing_ran && pass "--tier with no value: refused, exit 2, nothing run" || fail "--tier alone: exit $rc: $(cat "$T/driver-notier.txt")"
for bad in 0 abc 2x; do
	run badrounds -- --rounds "$bad" stand-in-vm "$T/out-badrounds"
	[ "$rc" = 2 ] && nothing_ran && pass "--rounds $bad: refused, exit 2, nothing run" || fail "--rounds $bad: exit $rc: $(cat "$T/driver-badrounds.txt")"
done
run zerorounds -- stand-in-vm "$T/out-zerorounds" 0
[ "$rc" = 2 ] && nothing_ran && pass "ROUNDS 0: refused, exit 2, nothing run" || fail "ROUNDS 0: exit $rc: $(cat "$T/driver-zerorounds.txt")"
run tworounds -- --rounds 3 stand-in-vm "$T/out-tworounds" 4
[ "$rc" = 2 ] && nothing_ran && grep -q "twice" "$T/driver-tworounds.txt" && pass "ROUNDS given twice: refused, exit 2, nothing run" || fail "ROUNDS twice: exit $rc: $(cat "$T/driver-tworounds.txt")"

# No check named and no option: every check, in its order, each with the
# arguments it has always had, cycle for 5 rounds and the reboot check for
# its own default; one line each, the verdict as it has always been.
run all -- stand-in-vm "$T/out-all"
O=$T/out-all
expected="service-check.sh|stand-in-vm|$O/service
realwork-suite.sh|stand-in-vm|$O/realwork|rc
notices-check.sh|stand-in-vm|$O/notices
cycle-check.sh|stand-in-vm|$O/cycle|5
tamper-check.sh|stand-in-vm|$O/tamper
report-check.sh|stand-in-vm|$O/reports
upgrade-check.sh|stand-in-vm|$O/upgrade
nettrace-check.sh|stand-in-vm|$O/nettrace
tokens-check.sh|stand-in-vm|$O/tokens
codex-check.sh|stand-in-vm|$O/codex
history-check.sh|stand-in-vm|$O/history
restart-check.sh|stand-in-vm|$O/restart
channel-check.sh|stand-in-vm|$O/channel
reboot-uninstall-check.sh|stand-in-vm|$O/reboot
boundary-check.sh|stand-in-vm|$O/boundary
pm-check.sh|stand-in-vm|$O/pm
terminal-check.sh|stand-in-vm|$O/terminal|--allow-download
sshagent-check.sh|stand-in-vm|$O/sshagent
breadth-check.sh|stand-in-vm|$O/breadth
privacy-check.sh|stand-in-vm|$O/privacy
diagnose-check.sh|stand-in-vm|$O/diagnose
canary-check.sh|stand-in-vm|$O/canary|--floor|58
mutes-check.sh|stand-in-vm|$O/mutes
tripwire-check.sh|stand-in-vm|$O/tripwire
signin-check.sh|stand-in-vm|$O/signin
elevate-check.sh|stand-in-vm|$O/elevate
phrase-check.sh|stand-in-vm|$O/phrase
filter-check.sh|stand-in-vm|$O/filter
volume-check.sh|stand-in-vm|$O/volume
input-check.sh|stand-in-vm|$O/input
programs-check.sh|stand-in-vm|$O/programs
disguise-check.sh|stand-in-vm|$O/disguise
records-check.sh|stand-in-vm|$O/records
timeline-check.sh|stand-in-vm|$O/timeline
connections-check.sh|stand-in-vm|$O/connections
system-settings-check.sh|stand-in-vm|$O/settings
attack-check.sh|stand-in-vm|$O/attack-cred|cred
attack-check.sh|stand-in-vm|$O/attack-persist|persist
reach-check.sh|stand-in-vm|$O/reach"
[ "$rc" = 0 ] && [ "$(cat "$T/calls")" = "$expected" ] && pass "no check named: every check, in order, with today's arguments" || fail "no check named: exit $rc, calls: $(cat "$T/calls")"
[ "$(order_of)" = "$all " ] && pass "no check named: a pass line for each, in order" || fail "order: $(order_of)"
! grep -q -e "^handover-check.sh" -e "^netfilter-probe.sh" "$T/calls" && ! grep -q -e "^handover " -e "^netfilter " "$out/summary.txt" && pass "no check named: the opt-in checks are not run, and have no line" || fail "an opt-in check ran by default: $(cat "$T/calls")"
[ "$(verdict)" = "Release check in stand-in-vm: every check passed." ] && pass "no check named: the verdict as it has always been" || fail "verdict: $(verdict)"
head -n 1 "$out/summary.txt" | grep -q "^Release check, .*, stand-in-vm$" && sed -n 2p "$out/summary.txt" | grep -q "ProductVersion:.26.0" && pass "the summary starts with the run, the VM and its macOS" || fail "header: $(head -n 2 "$out/summary.txt")"
grep -q "^Tier: full, the release check\.$" "$out/summary.txt" && pass "the summary says the full tier ran" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
grep -q "^ssh .*admin@192.0.2.10 sw_vers$" "$T/vm-calls" && pass "the guest's macOS is read over SSH at the address tart gives" || fail "vm calls: $(cat "$T/vm-calls")"
grep -q "^stand-in service-check.sh: passed$" "$out/service.log" && pass "each check's output is kept in OUT/NAME.log" || fail "service.log: $(cat "$out/service.log" 2> /dev/null)"

# The tree the run tests: named on the third line, the second still the
# guest's macOS, and said again, before the verdict, to be as it was.
sed -n 3p "$out/summary.txt" | grep -q "^Tree: $A40, the working tree as scripts/vm/sync.sh copies it, with no uncommitted change$" && pass "the summary names the commit and no uncommitted change on its third line" || fail "tree line: $(sed -n 3p "$out/summary.txt")"
[ "$(tail -n 2 "$out/summary.txt" | head -n 1)" = "Tree at the end: unchanged" ] && pass "the line before the verdict says the tree is unchanged" || fail "end line: $(tail -n 2 "$out/summary.txt")"

# Uncommitted changes are counted as git sees them, less what sync leaves out
# and this run's own folder, and named in the summary.
tree_is " M scripts/a.sh
?? scripts/b.sh
"
run dirty -- stand-in-vm "$T/out-dirty" diagnose
sed -n 3p "$out/summary.txt" | grep -q "^Tree: $A40, the working tree as scripts/vm/sync.sh copies it, with 2 uncommitted change(s) in it$" && [ "$(tail -n 2 "$out/summary.txt" | head -n 1)" = "Tree at the end: unchanged" ] && pass "two uncommitted changes: counted, and unchanged at the end" || fail "dirty: $(head -n 4 "$out/summary.txt")"
tree_is "?? results/release-2026-12-18-x-macos26/
?? results/release-2026-12-18-y-macos27/
?? .claude/worktrees/w/
"
run leftout -- stand-in-vm "$T/out-leftout" diagnose
sed -n 3p "$out/summary.txt" | grep -q "with no uncommitted change$" && pass "release check folders and .claude, which sync leaves out, are not counted" || fail "left out: $(sed -n 3p "$out/summary.txt")"
tree_is "?? results/own-run/
?? results/other-run/
"
run own -- stand-in-vm results/own-run diagnose
out=$T/repo/results/own-run
sed -n 3p "$out/summary.txt" | grep -q "with 1 uncommitted change(s) in it$" && pass "this run's own folder inside the repository is not counted, another's is" || fail "own folder: $(sed -n 3p "$out/summary.txt")"
tree_is ""
run nogit FAKE_GIT_DOWN=1 -- stand-in-vm "$T/out-nogit" diagnose
sed -n 3p "$out/summary.txt" | grep -q "^Tree: unknown, " && pass "no git: the tree is named unknown, never a commit" || fail "no git: $(sed -n 3p "$out/summary.txt")"

# A tree that changes during the run, its commit or its changes, is said
# before the verdict and in it, and the checks' own lines are as they were.
run moved FAKE_MOVE=notices-check.sh -- stand-in-vm "$T/out-moved"
tree_is ""
[ "$rc" = 0 ] && [ "$(order_of)" = "$all " ] && sed -n 3p "$out/summary.txt" | grep -q "^Tree: $A40, " && pass "a commit that moves during the run: the third line names the commit it began at, every check run" || fail "moved: exit $rc: $(head -n 4 "$out/summary.txt")"
[ "$(tail -n 2 "$out/summary.txt" | head -n 1)" = "Tree at the end: CHANGED during the run: this summary names no single tree (it began at $A40 with 0 uncommitted change(s) and ended at $B40 with 0 uncommitted change(s))" ] && pass "a commit that moves: the end line says so, with both commits" || fail "moved end line: $(tail -n 2 "$out/summary.txt")"
[ "$(verdict)" = "Release check in stand-in-vm: every check passed; the tree changed during the run, so this summary names no single tree." ] && pass "a commit that moves: the verdict says the tree changed" || fail "moved verdict: $(verdict)"
run dirtied FAKE_DIRTY=notices-check.sh -- stand-in-vm "$T/out-dirtied"
tree_is ""
[ "$(tail -n 2 "$out/summary.txt" | head -n 1)" = "Tree at the end: CHANGED during the run: this summary names no single tree (it began at $A40 with 0 uncommitted change(s) and ended at $A40 with 2 uncommitted change(s))" ] && pass "changes that come during the run: the end line says so, with both counts" || fail "dirtied end line: $(tail -n 2 "$out/summary.txt")"
run movedbranch FAKE_MOVE=notices-check.sh -- --tier branch stand-in-vm "$T/out-movedbranch"
tree_is ""
[ "$(verdict)" = "Release check in stand-in-vm, branch tier, not a release check: every check run passed; left out: realwork; the tree changed during the run, so this summary names no single tree." ] && pass "the branch tier's verdict says the tree changed" || fail "moved branch verdict: $(verdict)"
run movedfail FAKE_MOVE=notices-check.sh FAKE_FAIL=tamper-check.sh -- stand-in-vm "$T/out-movedfail"
tree_is ""
[ "$rc" = 1 ] && [ "$(verdict)" = "Release check in stand-in-vm: 1 check(s) failed; see $T/out-movedfail/*.log; the tree changed during the run, so this summary names no single tree." ] && pass "a failure and a changed tree: the verdict says both" || fail "moved fail: exit $rc: $(verdict)"

# The positional ROUNDS, as it has always been given, and --rounds.
run rounds7 -- stand-in-vm "$T/out-rounds7" 7
[ "$rc" = 0 ] && called "cycle-check.sh|stand-in-vm|$T/out-rounds7/cycle|7" && [ "$(order_of)" = "$all " ] && pass "ROUNDS after OUT: cycle for 7 rounds, every check run" || fail "ROUNDS 7: exit $rc: $(grep cycle "$T/calls")"
run rounds3 -- --rounds 3 stand-in-vm "$T/out-rounds3"
[ "$rc" = 0 ] && called "cycle-check.sh|stand-in-vm|$T/out-rounds3/cycle|3" && pass "--rounds 3: cycle for 3 rounds" || fail "--rounds 3: exit $rc: $(grep cycle "$T/calls")"
run roundsafter -- stand-in-vm "$T/out-roundsafter" cycle --rounds=2
[ "$rc" = 0 ] && called "cycle-check.sh|stand-in-vm|$T/out-roundsafter/cycle|2" && pass "--rounds=2 after a name: cycle for 2 rounds" || fail "--rounds=2: exit $rc: $(cat "$T/calls")"

# Checks named: those alone, each once, in the release check's own order;
# the summary says only those were named.
run one -- stand-in-vm "$T/out-one" diagnose
[ "$rc" = 0 ] && [ "$(cat "$T/calls")" = "diagnose-check.sh|stand-in-vm|$T/out-one/diagnose" ] && [ "$(order_of)" = "diagnose " ] && pass "diagnose named: diagnose alone runs" || fail "one: exit $rc, calls: $(cat "$T/calls"), order $(order_of)"
grep -q "^Tier: full; only the checks named: diagnose\.$" "$out/summary.txt" && pass "the summary says only diagnose was named" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
[ "$(verdict)" = "Release check in stand-in-vm: every check passed." ] && pass "a named run's verdict keeps the release check's words" || fail "verdict: $(verdict)"
run several -- stand-in-vm "$T/out-several" diagnose service diagnose boundary
[ "$rc" = 0 ] && [ "$(order_of)" = "service boundary diagnose " ] && [ "$(wc -l < "$T/calls" | tr -d ' ')" = 3 ] && pass "names out of order and twice: each once, in the release check's order" || fail "several: exit $rc, order $(order_of), calls: $(cat "$T/calls")"
run namedrounds -- stand-in-vm "$T/out-namedrounds" 2 cycle diagnose
[ "$rc" = 0 ] && [ "$(order_of)" = "cycle diagnose " ] && called "cycle-check.sh|stand-in-vm|$T/out-namedrounds/cycle|2" && pass "ROUNDS then names: cycle for 2 rounds, and diagnose" || fail "named rounds: exit $rc, calls: $(cat "$T/calls")"

# An opt-in check runs only when named, last, in either tier, and fails the run
# as any check does.
run optin -- stand-in-vm "$T/out-optin" handover
[ "$rc" = 0 ] && [ "$(cat "$T/calls")" = "handover-check.sh|stand-in-vm|$T/out-optin/handover" ] && [ "$(order_of)" = "handover " ] && pass "handover named: it alone runs, with the arguments of any check" || fail "optin: exit $rc, calls: $(cat "$T/calls"), order $(order_of)"
grep -q "^Tier: full; only the checks named: handover\.$" "$out/summary.txt" && pass "the summary says only handover was named" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
run optinmixed -- stand-in-vm "$T/out-optinmixed" handover diagnose service
[ "$rc" = 0 ] && [ "$(order_of)" = "service diagnose handover " ] && pass "handover named with others: the others in order, then handover" || fail "optin mixed: exit $rc, order $(order_of)"
run optinbranch -- --tier branch stand-in-vm "$T/out-optinbranch" handover
[ "$rc" = 0 ] && called "handover-check.sh|stand-in-vm|$T/out-optinbranch/handover" && has_line handover pass && pass "branch tier: handover named is run, not left out" || fail "optin branch: exit $rc: $(cat "$out/summary.txt")"
run optinfail FAKE_FAIL=handover-check.sh -- stand-in-vm "$T/out-optinfail" diagnose handover
[ "$rc" = 1 ] && has_line handover FAIL && has_line diagnose pass && pass "a failing opt-in check: FAIL, the others still run, exit 1" || fail "optin fail: exit $rc: $(cat "$out/summary.txt")"
run netfilter -- stand-in-vm "$T/out-netfilter" netfilter
[ "$rc" = 0 ] && [ "$(cat "$T/calls")" = "netfilter-probe.sh|stand-in-vm|$T/out-netfilter/netfilter|amfi-on" ] && [ "$(order_of)" = "netfilter " ] && pass "netfilter named: it alone runs, in the amfi-on mode" || fail "netfilter: exit $rc, calls: $(cat "$T/calls"), order $(order_of)"
grep -q "^Tier: full; only the checks named: netfilter\.$" "$out/summary.txt" && pass "the summary says only netfilter was named" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
run optinboth -- stand-in-vm "$T/out-optinboth" netfilter handover diagnose service
[ "$rc" = 0 ] && [ "$(order_of)" = "service diagnose handover netfilter " ] && pass "both opt-in checks named with others: the others in order, then handover, then netfilter" || fail "optin both: exit $rc, order $(order_of)"
grep -q "^Tier: full; only the checks named: service diagnose handover netfilter\.$" "$out/summary.txt" && pass "the summary names the checks in the release check's order, then the opt-in checks'" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
run netfilterbranch -- --tier branch stand-in-vm "$T/out-netfilterbranch" netfilter
[ "$rc" = 0 ] && called "netfilter-probe.sh|stand-in-vm|$T/out-netfilterbranch/netfilter|amfi-on" && has_line netfilter pass && pass "branch tier: netfilter named is run, not left out" || fail "netfilter branch: exit $rc: $(cat "$out/summary.txt")"
run netfilterfail FAKE_FAIL=netfilter-probe.sh -- stand-in-vm "$T/out-netfilterfail" diagnose netfilter
[ "$rc" = 1 ] && has_line netfilter FAIL && has_line diagnose pass && pass "a failing netfilter: FAIL, the others still run, exit 1" || fail "netfilter fail: exit $rc: $(cat "$out/summary.txt")"

# A failing check fails the run and stops none of the others.
run onefail FAKE_FAIL=tamper-check.sh -- stand-in-vm "$T/out-onefail"
[ "$rc" = 1 ] && has_line tamper FAIL && has_line diagnose pass && [ "$(order_of)" = "$all " ] && pass "a failing check: FAIL, the rest still run, exit 1" || fail "onefail: exit $rc: $(cat "$out/summary.txt")"
[ "$(verdict)" = "Release check in stand-in-vm: 1 check(s) failed; see $T/out-onefail/*.log." ] && pass "the verdict counts the failure" || fail "verdict: $(verdict)"
run lost FAKE_LOST=tamper-check.sh -- stand-in-vm "$T/out-lost" tamper diagnose
[ "$rc" = 1 ] && has_line tamper FAIL && has_line diagnose pass && grep -q '^tamper .* ended as passed with a failed case in its log: FAIL: two$' "$out/summary.txt" && pass "a check that prints a failed case and ends as passed: FAIL, and the case named" || fail "lost: exit $rc: $(cat "$out/summary.txt")"
run fullnottested FAKE_REBOOT=untested -- stand-in-vm "$T/out-fullnottested" reboot
[ "$rc" = 1 ] && has_line reboot FAIL && called "reboot-uninstall-check.sh|stand-in-vm|$T/out-fullnottested/reboot" && pass "full tier: a reboot check that missed the race fails, as it always has" || fail "full not tested: exit $rc: $(cat "$out/summary.txt")"

# The branch tier: real work left out with a skip line saying so, cycle and the
# reboot check one round each, and a summary that cannot be taken for a
# release check's.
run branch -- --tier branch stand-in-vm "$T/out-branch"
O=$T/out-branch
[ "$rc" = 0 ] && ! grep -q "^realwork-suite.sh" "$T/calls" && has_line realwork skip && grep -E -q "^realwork +skip +0s  left out by the branch tier; the full release check runs it$" "$out/summary.txt" && pass "branch tier: the real work suite is not run, and its line says it was left out" || fail "branch realwork: exit $rc: $(grep realwork "$out/summary.txt")"
called "cycle-check.sh|stand-in-vm|$O/cycle|1" && called "reboot-uninstall-check.sh|stand-in-vm|$O/reboot|1" && pass "branch tier: cycle and the reboot check one round each" || fail "branch rounds: $(grep -e cycle -e reboot "$T/calls")"
[ "$(order_of)" = "$all " ] && [ "$(wc -l < "$T/calls" | tr -d ' ')" = 38 ] && pass "branch tier: every other check runs, each line in order" || fail "branch order: $(order_of)"
grep -q "^Tier: branch, not a release check: realwork left out, cycle for 1 round(s) and the reboot check for 1, the rest as in the full release check\.$" "$out/summary.txt" && pass "branch tier: the tier line says what it leaves out" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
[ "$(verdict)" = "Release check in stand-in-vm, branch tier, not a release check: every check run passed; left out: realwork." ] && pass "branch tier: the verdict says the tier and what was left out" || fail "verdict: $(verdict)"
run branchafter -- stand-in-vm "$T/out-branchafter" --tier=branch diagnose realwork
[ "$rc" = 0 ] && [ "$(order_of)" = "realwork diagnose " ] && has_line realwork skip && has_line diagnose pass && ! grep -q "^realwork-suite.sh" "$T/calls" && pass "--tier=branch after OUT, realwork named: realwork left out, diagnose run" || fail "branch named: exit $rc: $(cat "$out/summary.txt")"
grep -q "^Tier: branch, not a release check: .*; only the checks named: realwork diagnose\.$" "$out/summary.txt" && pass "branch tier with names: the tier line says both" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
run branchrounds -- --tier branch --rounds 3 stand-in-vm "$T/out-branchrounds" cycle reboot
called "cycle-check.sh|stand-in-vm|$T/out-branchrounds/cycle|3" && called "reboot-uninstall-check.sh|stand-in-vm|$T/out-branchrounds/reboot|1" && pass "branch tier with --rounds 3: cycle for 3, the reboot check for 1" || fail "branch rounds 3: $(cat "$T/calls")"
run branchuntested FAKE_REBOOT=untested -- --tier branch stand-in-vm "$T/out-branchuntested" reboot diagnose
[ "$rc" = 0 ] && has_line reboot skip && grep -q "^reboot .*NOT TESTED" "$out/summary.txt" && [ "$(verdict)" = "Release check in stand-in-vm, branch tier, not a release check: every check run passed; skipped: reboot." ] && pass "branch tier: a reboot round that missed the race is a skip, said in the verdict" || fail "branch untested: exit $rc: $(cat "$out/summary.txt")"
run branchleft FAKE_REBOOT=left -- --tier branch stand-in-vm "$T/out-branchleft" reboot
[ "$rc" = 1 ] && has_line reboot FAIL && [ "$(verdict)" = "Release check in stand-in-vm, branch tier, not a release check: 1 check(s) failed; see $T/out-branchleft/*.log." ] && pass "branch tier: a reboot round that left something fails, the verdict saying the tier" || fail "branch left: exit $rc: $(cat "$out/summary.txt")"
run fullexplicit -- --tier full stand-in-vm "$T/out-fullexplicit"
[ "$rc" = 0 ] && called "realwork-suite.sh|stand-in-vm|$T/out-fullexplicit/realwork|rc" && called "cycle-check.sh|stand-in-vm|$T/out-fullexplicit/cycle|5" && [ "$(verdict)" = "Release check in stand-in-vm: every check passed." ] && pass "--tier full: the release check itself" || fail "full explicit: exit $rc: $(verdict)"

# Run from anywhere but the repository root: refused before anything runs.
mkdir -p "$T/elsewhere"
: > "$T/calls"
: > "$T/vm-calls"
(cd "$T/elsewhere" && PATH=$T/bin:$PATH HOME=$T/home STUB=$T sh "$T/repo/scripts/vm/release-check.sh" stand-in-vm "$T/out-elsewhere") > "$T/driver-elsewhere.txt" 2>&1
rc=$?
out=$T/out-elsewhere
[ "$rc" != 0 ] && nothing_ran && grep -q "repository root" "$T/driver-elsewhere.txt" && pass "run from outside the repository root: refused, nothing run" || fail "elsewhere: exit $rc: $(cat "$T/driver-elsewhere.txt")"

echo "test-release-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
