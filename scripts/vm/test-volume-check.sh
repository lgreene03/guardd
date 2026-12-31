#!/bin/sh
# Host test of the volume check (scripts/vm/volume-check.sh and guest/
# volume.sh): the syntax of each script; that the floor is what the guest
# script's cases make; the flags each arm gives the installer and the rule
# every case is under; the guest's `reinstall`, over stand-in installer,
# daemon and build, saying which way an arm can fail, with three mutants of
# it; and the driver, with a stand-in tart and ssh, judging by its floor and
# stopping before any case where the daemon is not the tree's own, with five
# mutants of it. The shared helpers (paired, the freshness check, the floor's
# verdict) are tested in test-input-check.sh. Nothing here starts a VM, runs
# guardd, mounts an image or writes to a volume.
#
# Usage: sh scripts/vm/test-volume-check.sh
set -u
name=test-volume-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/volume-check.sh
guestdir=$here/guest
guest=$guestdir/volume.sh

for f in "$driver" "$guest" "$guestdir/batch-lib.sh" "$here/check-lib.sh"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$driver" "$guest"

# The floor is what the script's cases make: a pass for each site that makes
# one, two for each paired case, and the host's own two.
sites=$(grep -c -E '(^|[[:space:]])pass "' "$guest")
paired=$(grep -c -E '^[[:space:]]*paired ' "$guest")
base_floor=$(sed -n 's/^FLOOR=//p' "$driver")
share_floor=$(sed -n 's/^SHARE_FLOOR=//p' "$driver")
floor=$((base_floor + share_floor))
[ "$floor" = $((sites + paired * 2 + 2)) ] && pass "the floors, $base_floor with no share and $share_floor that need it, make $floor: the guest's $sites passes, its $paired paired cases twice over and the host's two" || fail "the floors $base_floor and $share_floor are not $sites passes, $paired paired twice and 2"
# The base floor is the default arm's cases and the host's two; the rest need
# the share the setup makes.
default_sites=$(awk '/^default\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$guest" | grep -c -E '(^|[[:space:]])pass "')
[ "$base_floor" = $((default_sites + 2)) ] && pass "the floor of what needs no share is the default arm's $default_sites and the host's two" || fail "the base floor $base_floor is not $default_sites and 2"
# The export is the line mountd reads, and the tools are named by their paths.
grep -q -F -e '-network 127.0.0.0 -mask 255.255.255.0 -alldirs' "$guest" && ! grep -q -F '255.255.255.255' "$guest" "$guestdir/volume-probe.sh" && pass "the export names a network and its mask, as mountd takes them, not a host with a mask of one" || fail "the export line is not the one mountd reads"
! grep -v '^[[:space:]]*#' "$guest" | grep -E -q 'sudo (nfsd|mount_nfs|umount)\b' && grep -q 'sudo /sbin/nfsd checkexports' "$guest" && grep -q 'sudo /sbin/mount_nfs' "$guest" && pass "nfsd, mount_nfs and umount are named by their paths, and nfsd checkexports is asked" || fail "a tool of the share is named without its path, or checkexports is not asked"
grep -q 'PROVISIONAL' "$driver" && pass "the floor says it is provisional" || fail "the floor does not say it is provisional"
# Each arm that needs the share says so and stops where there is none, so a
# run that could not make one says what it did not show.
[ "$(grep -c 'if ! share_made; then' "$guest")" = 3 ] && [ "$(grep -c 'not run: no share was made in setup' "$guest")" = 3 ] && pass "each of the shared, refused and off arms stops, saying why, where setup made no share" || fail "an arm does not say it needs the share"
grep -q 'a loopback NFS mount of the check.s own folder is made' "$guest" && pass "setup passes only where the share is made" || fail "setup does not say the share was made"
# Every judged case is under R-036, and each arm gives the installer the flags
# the macOS build has, none of the Linux one's.
[ "$(grep -c '^[[:space:]]*paired .* R-036 ' "$guest")" = "$(grep -c '^[[:space:]]*paired ' "$guest")" ] && pass "every paired case is under R-036" || fail "a paired case is under another rule"
grep -q 'reinstall --volumes told && pass' "$guest" && grep -q 'reinstall --volumes told --volume-own "$mnt/nfs"' "$guest" && pass "the shared arm gives --volumes told, and --volume-own for the share" || fail "the shared arm's flags"
grep -q 'reinstall --volumes refused --no-volume-own && pass' "$guest" && pass "the refused arm gives --volumes refused, with no volume the developer's own" || fail "the refused arm's flags"
grep -q 'reinstall --volumes off --no-volume-own && pass' "$guest" && pass "the off arm gives --volumes off, with no volume the developer's own" || fail "the off arm's flags"
! grep -v '^[[:space:]]*#' "$guest" | grep -q -e '--volume "' && pass "no flag the macOS installer has not is given: there is no --volume there" || fail "the guest script gives --volume, which the macOS installer does not take"
grep -q 'R-036 deny deny .*in_script' "$guest" && grep -q 'R-036 log allow .*in_session' "$guest" && pass "an install script's write is expected refused, an agent's told" || fail "the classes' expectations"
# The own case can fail: the same write is told without --volume-own, in the
# arm before it, and not with it, and it is shown made.
grep -q 'wrote_by in_session "$mnt/nfs/own1" own1' "$guest" && pass "the own case shows its write made" || fail "the own case shows no write"
# nfsd is put back as found, and the export removed only if it is the check's.
grep -q 'nfsd.was' "$guest" && grep -q 'is not running' "$guest" && grep -q 'service is disabled' "$guest" && grep -q 'cmp -s "$exports" "$work/exports.new"' "$guest" && pass "clean puts nfsd back as found and removes only the export it wrote" || fail "clean's restore of nfsd"

# A share that cannot be made is a failure where it is expected, which is every
# VM unless the caller says VOLUME_NO_SHARE=yes, when it is a note and the arms are
# skipped; every way setup can fail to make one goes through share_unmade, and
# each step it takes says its exit status.
su_body=$(sed -n '/^share_unmade() {$/,/^}$/p' "$guest")
su_run() { # FLAG-VALUE-OR-NOTHING BODY
	{
		echo 'note() { echo "NOTE $*"; }'
		echo 'fail() { echo "FAIL $*"; }'
		printf '%s\n' "$2"
		[ -z "$1" ] || echo "VOLUME_NO_SHARE=$1"
		echo 'share_unmade why'
	} > "$T/su.sh"
	sh "$T/su.sh" 2>&1 | cut -c 1-12
}
[ "$(su_run "" "$su_body")" = "FAIL setup: " ] && [ "$(su_run no "$su_body")" = "FAIL setup: " ] && [ "$(su_run yes "$su_body")" = "NOTE setup: " ] && pass "an unmade share is a failure, and a note only where the caller says VOLUME_NO_SHARE=yes" || fail "share_unmade: unset $(su_run "" "$su_body"), no $(su_run no "$su_body"), yes $(su_run yes "$su_body")"
su_mut=$(printf '%s\n' "$su_body" | sed 's/^	if \[ "${VOLUME_NO_SHARE:-no}" = yes \]; then$/	if true; then/')
[ "$(su_run "" "$su_mut")" = "NOTE setup: " ] && pass "a share_unmade that ignores the flag is told apart" || fail "the mutant share_unmade is not told apart"
[ "$(grep -c 'share_unmade "' "$guest")" -ge 4 ] && ! grep -q 'note "setup: no loopback NFS mount could be made' "$guest" && ! grep -q 'note "setup: the export or nfsd would not start' "$guest" && pass "every way setup can fail to make the share says so through share_unmade, none as a plain note" || fail "a setup failure is still a plain note"
[ "$(grep -c 'setup_step ' "$guest")" -ge 5 ] && grep -q 'setup_step showmount\|note "setup: step showmount' "$guest" && grep -q 'setup_step rpcbind' "$guest" && grep -q 'setup_step mount ' "$guest" && grep -q 'step checkexports: exit' "$guest" && pass "setup says the steps it ran, the export, nfsd start and update, rpcbind, showmount, checkexports and the mount, each with its exit status" || fail "the setup's steps are not said"

# reinstall, over stand-ins: it takes the flags to the installer, and says
# which way an arm failed: the installer would not take them, or the daemon
# does not run, or does not hold the rule.
awk '/^reinstall\(\) \{/ {f = 1} f {print} f && /^}/ {exit}' "$guest" > "$T/reinstall.sh"
[ -s "$T/reinstall.sh" ] && pass "reinstall is in the guest script" || fail "reinstall is not in the guest script"
reinstalltest() {
	# reinstalltest FILE INSTALLER_RC PGREP_RC HOLDS: reinstall's status and what it said.
	(
		base="$T/rbase"
		mkdir -p "$base/work"
		guest=$guestdir
		agent="$base/agent-sh"
		payload="$T/payload"
		status=0
		inst_rc=$2
		pgrep_rc=$3
		holds=$4
		GUARD_DECISIONS="$T/none"
		# shellcheck disable=SC1091 # the library is beside the guest script.
		. "$guestdir/batch-lib.sh"
		: > "$res"
		# shellcheck disable=SC1090 # the function under test.
		. "$1"
		sudo() {
			echo "$*" >> "$T/sudo.log"
			case $* in
			*"guard-setup install"*) return "$inst_rc" ;;
			esac
			return 0
		}
		sleep() { :; }
		pgrep() { return "$pgrep_rc"; }
		strings() {
			echo "R-021 is named here, as in any build"
			[ "$holds" = yes ] && echo "R-036 is named here"
		}
		reinstall --volumes off
		echo "rc=$?"
		cat "$res"
	) 2>&1
}
: > "$T/sudo.log"
r=$(reinstalltest "$T/reinstall.sh" 0 0 yes)
case $r in
*"rc=0"*) pass "reinstall: with an installer that takes the flags and a daemon that runs and holds the rule, it succeeds" ;;
*) fail "reinstall, the good case: $r" ;;
esac
grep -q -- '--volumes off' "$T/sudo.log" && grep -q -- '--root claude_code:path:' "$T/sudo.log" && grep -q -- '--log-level all' "$T/sudo.log" && pass "reinstall gives the installer the payload, the stand-in agent, the log level and the flags" || fail "reinstall's call: $(cat "$T/sudo.log")"
r=$(reinstalltest "$T/reinstall.sh" 1 0 yes)
case $r in
*"rc=1"*"the installer would not take the flags"*) pass "reinstall: an installer that refuses the flags fails the arm and says so" ;;
*) fail "reinstall, a refusing installer: $r" ;;
esac
r=$(reinstalltest "$T/reinstall.sh" 0 1 yes)
case $r in
*"rc=1"*"guardd does not run, or does not hold R-036"*) pass "reinstall: a daemon that does not run fails the arm and says so" ;;
*) fail "reinstall, no daemon: $r" ;;
esac
r=$(reinstalltest "$T/reinstall.sh" 0 0 no)
case $r in
*"rc=1"*"guardd does not run, or does not hold R-036"*) pass "reinstall: a build that does not hold the rule fails the arm and says so" ;;
*) fail "reinstall, a stale build: $r" ;;
esac
reinstallcaught() {
	rc_name=$1
	if mutate "$T/reinstall.sh" "$T/mutant-reinstall.sh"; then
		a=$(reinstalltest "$T/mutant-reinstall.sh" 1 0 yes)
		b=$(reinstalltest "$T/mutant-reinstall.sh" 0 1 yes)
		c=$(reinstalltest "$T/mutant-reinstall.sh" 0 0 no)
		case "$a|$b|$c" in
		*"rc=1"*"rc=1"*"rc=1"*) fail "reinstall mutant $rc_name: not caught" ;;
		*) pass "reinstall mutant $rc_name: caught" ;;
		esac
	else
		fail "reinstall mutant $rc_name: its text is not in the function exactly once"
	fi
}
reinstallcaught "the installer's refusal is let be" << 'EOF'
	if sudo /bin/sh "$payload/bin/guard-setup" install
===
	if true || sudo /bin/sh "$payload/bin/guard-setup" install
EOF
reinstallcaught "a daemon that does not run is let be" << 'EOF'
		if pgrep -x guardd > /dev/null && strings
===
		if true || strings
EOF
reinstallcaught "the build's rule is not asked for" << 'EOF'
 | grep -q -F R-036; then
===
 | grep -q -F ''; then
EOF

mkfake
# The driver, with the stand-ins: the order, the stop before the cases, the
# floor, and the uninstall that leaves something.
all_pass() {
	n=$1
	i=0
	: > "$T/results"
	# The first is the share's own, which a run where it is expected must hold.
	[ "$n" -lt 1 ] || echo "pass: setup: a loopback NFS mount of the check's own folder is made: stand-in" >> "$T/results"
	while [ "$i" -lt $((n - 1)) ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
}
floor=$((base_floor + share_floor))
# The stand-in guest's results hold the guest's cases but not the host's own
# first (written to the guest's file, which the stand-in does not keep); the
# driver adds the uninstall's, so a run at the floor has floor - 1 of them.
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && grep -q "every check passed, $floor cases" "$T/out" && pass "a run with the floor's passes passes" || fail "the floor's run: exit $rc: $(tail -n 2 "$T/out")"
order=$(grep -o 'volume.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "volume.sh setup volume.sh default volume.sh shared volume.sh refused volume.sh off volume.sh clean " ] && pass "the steps ran in order: setup, default, shared, refused, off, clean" || fail "the steps ran as: $order"
called "guard-daemon.sh install --test-root /Users/Shared/volume/agent-sh --log-level all" && pass "Guard was installed with the stand-in agent at log level all" || fail "the install is not as the check says"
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
[ "$rc" = 1 ] && ! called "volume.sh default" && pass "a daemon that is not running stops the run before any case" || fail "no daemon: exit $rc, calls: $(grep -c . "$T/calls")"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && ! called "volume.sh default" && pass "a build that does not hold the rules stops the run before any case" || fail "stale build: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && ! called "volume.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a reaching guest: exit $rc"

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
	s4="$rc $(called 'volume.sh default' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_GUARDD=1" "$1" tahoe-base "$T/outs"
	s5="$rc $(called 'volume.sh default' && echo ran || echo stopped)"
	drive "FAKE_RESULTS=$T/results FAKE_LEFT=x" "$1" tahoe-base "$T/outs"
	s6=$rc
	drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=shared" "$1" tahoe-base "$T/outs"
	s7=$rc
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$1" tahoe-base "$T/outs"
	s8="$rc $(called 'volume.sh setup' && echo ran || echo stopped)"
	# No share was made where one is expected: the whole floor's passes, none of them
	# the share's own, fail; with VOLUME_NO_SHARE=yes the base floor is the run's
	# and says the three arms were skipped, and one short of it fails.
	all_pass $((floor - 1))
	sed -i.bak '/^pass: setup: a loopback NFS mount/d' "$T/results"
	echo "pass: another" >> "$T/results"
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s9="$rc $(grep -c '^FAIL: the share was expected in this VM and was not made' "$T/outs/results.txt")"
	all_pass $((base_floor - 1))
	sed -i.bak '/^pass: setup: a loopback NFS mount/d' "$T/results"
	echo "pass: another" >> "$T/results"
	drive "VOLUME_NO_SHARE=yes FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s10="$rc $(grep -c '^note: VOLUME_NO_SHARE=yes: the shared, refused and off arms are skipped' "$T/outs/results.txt")"
	all_pass $((base_floor - 2))
	sed -i.bak '/^pass: setup: a loopback NFS mount/d' "$T/results"
	echo "pass: another" >> "$T/results"
	drive "VOLUME_NO_SHARE=yes FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s11=$rc
	echo "$s1 $s2 $s3 | $s4 | $s5 | $s6 | $s7 | $s8 | $s9 | $s10 | $s11"
}
right=$(scenarios "$driver")
[ "$right" = "0 1 1 | 1 stopped | 1 stopped | 1 | 1 | 1 stopped | 1 1 | 0 1 | 1" ] && pass "the driver meets its scenarios as it should: the eight, a share expected and not made, and with VOLUME_NO_SHARE=yes the base floor's run passing and saying the arms skipped and one short failing: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		# The mutant keeps the library beside it, as the driver reads it.
		cp "$here/check-lib.sh" "$T/check-lib.sh"
		mkdir -p "$T/mutant" && cp "$T/mutant-driver.sh" "$T/mutant/volume-check.sh" && cp "$here/check-lib.sh" "$T/mutant/check-lib.sh"
		dc_got=$(scenarios "$T/mutant/volume-check.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "the freshness check is not made" << 'EOF'
check_fresh R-036
===
true
EOF
drivercaught "no floor" << 'EOF'
check_summary "What a session's use of a volume that is not the Mac's own is judged as" "$run_floor"
===
check_summary "What a session's use of a volume that is not the Mac's own is judged as" 0
EOF
drivercaught "the share is not expected" << 'EOF'
	run_floor=$((FLOOR + SHARE_FLOOR))
===
	run_floor=$FLOOR
EOF
drivercaught "a share not made is not failed" << 'EOF'
	if ! grep -q '^pass: setup: a loopback NFS mount of the check.s own folder is made' "$out/results.txt"; then
===
	if false; then
EOF
drivercaught "the flag is ignored" << 'EOF'
if [ "$VOLUME_NO_SHARE" = yes ]; then
===
if false; then
EOF
drivercaught "a run's own failure is not kept" << 'EOF'
	g "sh $guest/volume.sh $arm" > "$out/$arm.txt" 2>&1 || status=1
===
	g "sh $guest/volume.sh $arm" > "$out/$arm.txt" 2>&1 || true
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
		g "sh $guest/volume.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
===
	true
EOF

# What the clean step does to nfsd: the export it wrote removed and nothing of
# another's, and nfsd stopped only if it was found not running and disabled
# only if it was found disabled, run over stand-ins, with three mutants.
[ "$(nfsd_unmet "$guest")" = 0 ] && pass "the clean step puts nfsd back as it was found, and removes only the export the script wrote" || fail "the clean step's nfsd: $(nfsd_unmet "$guest") of five cases wrong"
nfsd_caught "$guest" "nfsd is stopped and disabled whatever it was" << 'EOF'
		case $was in *"is not running"*) sudo /sbin/nfsd stop > /dev/null 2>&1 ;; esac
		case $was in *"service is disabled"*) sudo /sbin/nfsd disable > /dev/null 2>&1 ;; esac
===
		sudo /sbin/nfsd stop > /dev/null 2>&1
		sudo /sbin/nfsd disable > /dev/null 2>&1
EOF
nfsd_caught "$guest" "an export that is another's is removed" << 'EOF'
	if [ -e "$exports" ] && cmp -s "$exports" "$work/exports.new" 2> /dev/null; then
===
	if [ -e "$exports" ]; then
EOF
nfsd_caught "$guest" "nfsd is disabled where it was enabled" << 'EOF'
		case $was in *"service is disabled"*) sudo /sbin/nfsd disable > /dev/null 2>&1 ;; esac
===
		case $was in *"service is"*) sudo /sbin/nfsd disable > /dev/null 2>&1 ;; esac
EOF

done_with
