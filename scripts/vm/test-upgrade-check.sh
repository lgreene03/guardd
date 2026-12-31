#!/bin/sh
# Host test of the upgrade check's way back to a bare guardd, weak build 2 and
# killed probe (scripts/vm/upgrade-check.sh, 2b, 5b and 5e): their own lines run with stand-ins
# for the guest, the installer's output and exit code among them, once for each
# way a right build answers and once for each way a wrong one could. Nothing
# here starts a VM, signals a probe or runs the installer or guardd.
#
# Usage: sh scripts/vm/test-upgrade-check.sh
set -u
name=test-upgrade-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
check=$here/upgrade-check.sh
syntax "$check" "$here/guest/upgrade.sh"

awk '/^serving\(\) \{/ {f = 1} /^echo "5c\. / {exit} f {print}' "$check" > "$T/5b.sh"
[ "$(grep -c '^g "sudo .*/weak2/bin/guard-setup install' "$T/5b.sh")" = 2 ] && pass "5b installs weak build 2 twice" || fail "5b does not install weak build 2 twice"
[ "$(grep '^g "sudo .*/weak2/bin/guard-setup install' "$T/5b.sh" | grep -c -e '--handover off')" = 1 ] && pass "once of them with --handover off" || fail "5b does not install once with --handover off"

mkdir "$T/right" "$T/case"
cat > "$T/right/off" << 'EOF2'
   self-test, as uid 501: 18 of 20 file opens not enforced.
   guardd answers after 3.2 s, but did not refuse the self-test's probe, so it does not count as enforcing
   self-test, as uid 501: All 20 file opens denied.
guard-setup: Guard 0.0.1+weak2 did not enforce, so Guard 0.0.1+new, installed T is back and running as pid 42
EOF2
cat > "$T/right/handover" << 'EOF2'
   handover: the daemon in slot b is the primary and slot a is free: the new guardd starts in slot a as a shadow and takes over, so nothing stops enforcing
   self-test, as uid 501: 18 of 20 file opens could not be confirmed denied.
   handover: the self-test did not show whether the daemon in slot a enforces; run again, 2 of 3
   self-test, as uid 501: 18 of 20 file opens could not be confirmed denied.
   handover: the self-test did not show whether the daemon in slot a enforces; run again, 3 of 3
   self-test, as uid 501: 18 of 20 file opens could not be confirmed denied.
   handover: stopped: the daemon in slot a was not shown to enforce: unknown; the daemon in slot b is as it was
   self-test, as uid 501: All 20 file opens denied.
guard-setup: Guard 0.0.1+weak2 did not take over: whether it enforces could not be shown, so Guard 0.0.1+new, installed T is the one running, as pid 42
EOF2
printf '%s\n' "off_code=4 handover_code=6 slot=b pid=42 role=primary after_slot=b after_pid=42 after_role=primary" > "$T/right/facts"
printf 'guards 1\nmanifest Guard 0.0.1+new, installed T\n' > "$T/right/state"
cp "$T/right/state" "$T/right/state-after"
echo "All 20 file opens denied." > "$T/right/self-test"

# run5b CASE-FOLDER: 5b's lines over that folder's answers, its results in
# $T/said, the check's own status its last line.
cat > "$T/harness.sh" << 'EOF2'
set -eu
dir=$1 body=$2 out=$3
base=/b guest=/g agent_base=/a off="" status=0
. "$dir/facts"
res() { echo "$*"; }
fail() { echo "FAILED $*"; status=1; }
app_state() { echo app-and-job; }
g() {
	case $1 in
	*"guard-setup install"*"--handover off"*) cat "$dir/off"; return "$off_code" ;;
	*"guard-setup install"*) : > "$out/handed"; cat "$dir/handover"; return "$handover_code" ;;
	*guard_slot*) if [ -e "$out/handed" ]; then printf %s "$after_slot"; else printf %s "$slot"; fi ;;
	*"launchctl print"*) if [ -e "$out/handed" ]; then printf 'x = {\n\tpid = %s\n}\n' "$after_pid"; else printf 'x = {\n\tpid = %s\n}\n' "$pid"; fi ;;
	*"status --daemon"*) if [ -e "$out/handed" ]; then echo "Handover: $after_role, seeded."; else echo "Handover: $role, seeded."; fi ;;
	*"upgrade.sh state"*) if [ -e "$out/handed" ]; then cat "$dir/state-after"; else cat "$dir/state"; fi ;;
	*"guard self-test"*) if [ -e "$out/handed" ]; then cat "$dir/self-test"; else echo "All 20 file opens denied."; fi ;;
	esac
}
cp "$dir/state" "$out/state-new.txt"
. "$body"
echo "status $status"
EOF2
run5b() {
	sh "$T/harness.sh" "$1" "$T/5b.sh" "$(mktemp -d "$T/out.XXXXXX")" > "$T/said" 2>&1
	tail -n 1 "$T/said"
}
[ "$(run5b "$T/right")" = "status 0" ] && [ "$(grep -c '^weak build 2, handover: ' "$T/said")" = 10 ] && ! grep -q '^FAILED' "$T/said" \
	&& pass "a right build passes, with 10 lines for the handover" || fail "a right build: $(cat "$T/said")"

# wrong NAME FILE SED WORDS: FILE of the right answers changed by SED makes 5b
# fail with a line that holds WORDS.
wrong() {
	cp "$T/right/"* "$T/case/"
	sed "$3" "$T/right/$2" > "$T/case/$2"
	cmp -s "$T/right/$2" "$T/case/$2" && { fail "$1: the change changed nothing"; return; }
	[ "$(run5b "$T/case")" = "status 1" ] && grep -q "^FAILED .*$4" "$T/said" && pass "$1: 5b fails" || fail "$1: $(cat "$T/said")"
}
wrong "the stop and start exits 6" facts 's/off_code=4/off_code=6/' "weak build 2: the installer exited 6, not 4"
wrong "the stop and start does not say the earlier version is back" off 's/did not enforce, so/x/' "weak build 2: it does NOT say"
wrong "a handover that exits 4, as before the fix" facts 's/handover_code=6/handover_code=4/' "handover: the installer exited 4, not 6"
wrong "a handover that says the build did not enforce" handover 's/did not take over: whether it enforces could not be shown, so/did not enforce, so/' "it says the build did not enforce"
wrong "a handover that does not say it could not be shown" handover '$d' "it does NOT say so"
wrong "a self-test run once" handover '/run again/d' "NOT run three times"
wrong "an install by stop and start" handover '1d' "a handover was NOT tried"
wrong "the weak build in the other slot the primary" facts 's/after_slot=b/after_slot=a/' "primary throughout"
wrong "the earlier guardd started again" facts 's/after_pid=42/after_pid=43/' "primary throughout"
wrong "the earlier guardd retired" facts 's/after_role=primary/after_role=retired/' "primary throughout"
wrong "neither reading of the daemon answers" facts 's/pid=42/pid=/g' "primary throughout"
wrong "a takeover handed back" handover '1a\
   nothing stopped enforcing: slot a took over after 5 s
' "primary throughout"
wrong "the weak build's manifest left" state-after 's/+new/+weak2/' "manifest or the guards file CHANGED"
wrong "the guards file changed" state-after 's/guards 1/guards 2/' "manifest or the guards file CHANGED"
wrong "the earlier version refusing nothing afterwards" self-test 's/All 20/2 of 20/' "does NOT pass its self-test"

cc -Wall -Wextra -Werror -c -o "$T/kill-probe.o" "$here/guest/kill-probe.c" 2> "$T/cc.txt" && pass "kill-probe.c builds with no warning" || fail "kill-probe.c: $(head -n 3 "$T/cc.txt")"

awk '/^serving\(\) \{/ {f = 1} /^echo "5b\. / {f = 0} /^echo "5e\. / {f = 1} /^echo "5f\. / {exit} f {print}' "$check" > "$T/5e-whole.sh"
# 5e's two cases are its last lines; the harness runs the one a case names.
grep '^kp_case ' "$T/5e-whole.sh" > "$T/5e-cases"
[ "$(tr '\n' ';' < "$T/5e-cases")" = "kp_case once 1 again;kp_case every 3 all;" ] && pass "5e asks for one self-test's probe, then for all three" || fail "5e's cases: $(cat "$T/5e-cases")"
grep -v '^kp_case ' "$T/5e-whole.sh" > "$T/5e.sh"

# A try of 5e is a folder N of the case's: letters, the self-tests before the
# takeover or the giving up; then, those after it; how, took or stopped or
# none (no handover); code; now, the slot, pid and role after it; words, the
# last line. install.sh writes the install's output from them. report, if there,
# is what the watcher said; else it says that it ended the probe of each K.
cat > "$T/install.sh" << 'EOF2'
line() {
	case $1 in
	K) echo "   self-test, as uid 502: the probe /Library/Application Support/Guard/bin/guard-probe failed: signal: 9 (SIGKILL)" ;;
	A) echo "   self-test, as uid 502: All 20 file opens denied." ;;
	O) echo "   self-test, as uid 502: 3 of 20 file opens could not be confirmed denied." ;;
	F) echo "   self-test, as uid 502: All 2 file opens denied." ;;
	N) echo "   self-test, as uid 502: 3 of 20 file opens not enforced." ;;
	T) echo "   self-test, as uid 502: the probe /Library/Application Support/Guard/bin/guard-probe did not answer within 30s, so it was ended" ;;
	esac
}
if [ "$how" = none ]; then
	echo "   handover: not used: the version kept aside is from an earlier upgrade, and may not be the one that runs, to hand back to; guardd is stopped and started, so nothing enforces for a few seconds"
else
	echo "   handover: the daemon in slot b is the primary and slot a is free: the new guardd starts in slot a as a shadow and takes over, so nothing stops enforcing"
fi
n=1
for l in $letters; do
	[ "$n" = 1 ] || [ -n "${silent:-}" ] || echo "   handover: the self-test did not show whether the daemon in slot a enforces; run again, $n of 3"
	line "$l"
	n=$((n + 1))
done
[ "$how" != stopped ] || echo "   handover: stopped: the daemon in slot a was not shown to enforce: unknown; the daemon in slot b is as it was"
[ "$how" = stopped ] || echo "6. Rotate guardd's stderr at 1 MiB, keeping three"
n=1
for l in $then; do
	[ "$n" = 1 ] || [ -n "${unsaid:-}" ] || echo "   whether Guard P enforces was not shown; the self-test is run again, $n of 3, which can take two minutes"
	line "$l"
	n=$((n + 1))
done
[ "$how" != took ] || [ "$then" != A ] || echo "   nothing stopped enforcing: slot a took over after 5 s"
echo "guard-setup: $words"
EOF2
cat > "$T/harness-5e.sh" << 'EOF2'
set -eu
dir=$1 body=$2 out=$3 lib=$4
base=/b guest=/g agent_base=/a e2_uid=502 status=0 try=0 kept=$(cat "$dir/kept")
slot=b pid=42 role=primary manifest=earlier
echo "   self-test, as uid 502: All 20 file opens denied." > "$out/install-e2.txt"
res() { echo "$*"; echo "$*" >> "$out/results"; }
fail() { echo "FAILED $*"; status=1; }
sleep() { :; }
load() { [ ! -f "$out/now" ] || . "$out/now"; }
g() {
	load
	case $1 in
	*"test -d "*previous*) [ -e "$out/kept" ] ;;
	*kill-probe-watch*)
		[ ! -e "$dir/no-watch" ] || { echo "an earlier watcher is still running"; return 1; }
		echo "$1" | sed 's/.*kill-probe-watch //' >> "$out/asked"
		try=$(tail -n 1 "$out/asked" | sed 's/^[a-z]*-\([0-9]*\) .*/\1/')
		[ -d "$dir/$try" ] || try=$(ls "$dir" | grep '^[0-9]$' | tail -n 1)
		echo "$try" > "$out/try"
		: > "$out/watched"
		;;
	*kill-probe-stop*)
		try=$(cat "$out/try")
		rm "$out/watched"
		if [ -e "$dir/$try/report" ]; then
			cat "$dir/$try/report"
		else
			. "$dir/$try/facts"
			echo watching
			for l in $letters; do [ "$l" != K ] || echo "landed 71 of 61 slot a"; done
			echo "ended: done"
		fi
		[ ! -e "$dir/$try/left" ] || { echo "left running"; return 1; }
		;;
	*"guard-daemon.sh install"*)
		if [ ! -e "$out/watched" ]; then
			rm "$out/kept"
			echo plain >> "$out/plain"
			return "$(cat "$dir/plain-code" 2> /dev/null || echo 0)"
		fi
		try=$(cat "$out/try")
		. "$dir/$try/facts"
		. "$lib"
		cp "$dir/$try/now" "$out/now"
		[ ! -e "$dir/$try/keeps" ] || : > "$out/kept"
		return "$code"
		;;
	*guard_slot*) printf %s "$slot" ;;
	*"launchctl print"*) printf 'x = {\n\tpid = %s\n}\n' "$pid" ;;
	*"status --daemon"*) echo "Handover: $role, seeded." ;;
	*"upgrade.sh state"*) echo "manifest $manifest" ;;
	*"guard self-test"*) cat "$dir/self-test" ;;
	esac
}
[ "$kept" = no ] || : > "$out/kept"
. "$body"
eval "$(cat "$dir/case")"
echo "status $status"
EOF2
took="Guard N is installed and running as pid 43"
could_not="Guard N did not take over: whether it enforces could not be shown, so Guard P is the one running, as pid 42"
after_words="Guard N is installed and running as pid 43, but whether it enforces could not be shown"
new="slot=a pid=43 role=primary manifest=new"
old="slot=b pid=42 role=primary manifest=earlier"
# begin KEPT [every]: a fresh case, a version kept aside before it or not (yes or
# no), of 5e's first case or of the one named.
begin() {
	C=$(mktemp -d "$T/5e.XXXXXX")
	echo "$1" > "$C/kept"
	grep "^kp_case ${2:-once} " "$T/5e-cases" > "$C/case"
	echo "All 20 file opens denied." > "$C/self-test"
}
# says N LINE...: what the watcher of the Nth try said.
says() {
	said_of=$1
	shift
	printf '%s\n' watching "$@" > "$C/$said_of/report"
}
# a_try N LETTERS THEN HOW CODE NOW WORDS: the case's Nth try.
a_try() {
	mkdir "$C/$1"
	{
		echo "letters='$2' then='$3' how=$4 code=$5"
		echo "words='$7'"
	} > "$C/$1/facts"
	echo "$6" > "$C/$1/now"
}
# seen NAME STATUS WORDS [NOT]: the case gives that status and says WORDS, and
# does not say NOT.
seen() {
	O=$(mktemp -d "$T/out.XXXXXX")
	sh "$T/harness-5e.sh" "$C" "$T/5e.sh" "$O" "$T/install.sh" > "$T/said" 2>&1
	[ "$(tail -n 1 "$T/said")" = "status $2" ] && grep -q -e "$3" "$T/said" && { [ -z "${4:-}" ] || ! grep -q -e "$4" "$T/said"; } \
		&& pass "$1" || fail "$1: $(cat "$T/said")"
}
# What a line that claims something of the killed probe starts with.
passes_none="^killed probe"
begin no; a_try 1 "K A" A took 0 "$new" "$took"
seen "one run killed, the next whole: passes, and says that is what was seen" 0 "^killed probe, run again: this was seen: .*(KA|A)" "FAILED\|every run"
[ "$(grep -c '^killed probe' "$T/said")" = 9 ] && pass "with nine lines" || fail "not nine lines: $(cat "$T/said")"
[ "$(cat "$O/asked")" = "once-1 1" ] && pass "with a watcher for one self-test" || fail "the watcher asked for: $(cat "$O/asked")"
begin no every; a_try 1 "K K K" A stopped 6 "$old" "$could_not"
seen "all three killed: passes, and says that is what was seen" 0 "^killed probe, every run: this was seen: .*(KKK|A)" "FAILED\|, run again"
[ "$(grep -c '^killed probe' "$T/said")" = 8 ] && pass "with eight lines" || fail "not eight lines: $(cat "$T/said")"
[ "$(cat "$O/asked")" = "every-1 3" ] && pass "with a watcher for three self-tests" || fail "the watcher asked for: $(cat "$O/asked")"
begin no every; a_try 1 "K K K" K stopped 6 "$old" "$could_not, and whether that one enforces could not be shown either"
seen "all three killed and the earlier version's too, which the watcher leaves alone: fails" 1 "FAILED .*self-tests KKK|K, exit 6"
for then in "O A" "O O A" "T A"; do
	begin no every; a_try 1 "K K K" "$then" stopped 6 "$old" "$could_not"
	seen "all three killed and the earlier version shown whole after $then: passes" 0 "^killed probe, every run: this was seen: .*(KKK|UU*A)" "FAILED\|, run again"
done
for then in "O O O" "N A" "F A" "K A" "A A" "O K A" "O O O A"; do
	begin no every; a_try 1 "K K K" "$then" stopped 6 "$old" "$could_not"
	seen "all three killed and $then of the earlier version: fails" 1 "FAILED .*NOT what a right build does" "every run"
done
begin no every; a_try 1 "K K K" "O A" stopped 6 "$old" "$could_not"; echo "unsaid=yes" >> "$C/1/facts"
seen "the earlier version's self-test run again and not said: fails" 1 "FAILED .*NOT what a right build does" "every run"
begin no every; a_try 1 "K K A" A took 0 "$new" "$took"; a_try 2 "K K K" A stopped 6 "slot=a pid=43 role=primary manifest=new" "$could_not"
seen "two of three killed: judged as it was, then tried again until all three are" 0 "^killed probe, every run: this was seen: .*(KKK|A)" "FAILED\|NOT SHOWN"
grep -q "^killed probe, run again: this was seen: .*(KKA|A)" "$T/said" && pass "with the first try's own lines" || fail "the first try is not judged: $(cat "$T/said")"
begin no every; a_try 1 "K K A" A took 5 "$new" "$took"; a_try 2 "K K K" A stopped 6 "$old" "$could_not"
seen "two of three killed and exit 5, then all three: the first still fails" 1 "FAILED killed probe, run again: the installer exited 5, not 0"

begin no; a_try 1 A A took 0 "$new" "$took"; says 1 "late 71 of 61 slot a" "ended: out of time"
seen "no kill landed: said as not shown after five tries, and nothing passed" 0 "NOTE: killed probe, once: NOT SHOWN" "$passes_none"
grep -q "^NOTE: killed probe, once: NOT SHOWN" "$O/results" && pass "in the results too" || fail "the results do not hold the note"
grep -q "try 5, once: the watcher: late 71 of 61 slot a;ended: out of time;" "$T/said" && pass "with the late signal told apart" || fail "a late signal is not told: $(cat "$T/said")"
begin no; a_try 1 A A took 0 "$new" "$took"; says 1 "refused 71 of 61 slot a" "ended: out of time"
seen "a signal refused: said as not shown, with that" 0 "try 5, once: the watcher: refused 71 of 61 slot a;" "$passes_none"
begin no; a_try 1 A A took 0 "$new" "$took"; says 1 "unseen 71 of 61 slot a" "ended: out of time"
seen "a signal whose effect was not seen and a whole run: not shown" 0 "NOT SHOWN" "$passes_none"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; says 1 "unseen 71 of 61 slot a" "ended: out of time"
seen "a signal whose effect was not seen and a run the install shows killed: passes" 0 "(KA|A)" FAILED
begin no; a_try 1 A A took 0 "$old" "$took"; : > "$C/1/keeps"; a_try 2 "K A" A took 0 "$new" "$took"
seen "a miss, then a kill that landed: the second try is judged" 0 "(try 2 of 5)" FAILED
[ "$(cat "$O/plain")" = plain ] && pass "with a plain install before it, no watcher there, since the first left a version kept aside" || fail "the plain installs: $(cat "$O/plain")"

begin no; a_try 1 A A took 0 "$new" "$took"; says 1 "landed 71 of 61 slot a" "ended: done"
seen "the watcher says it ended a probe and no run is shown killed: fails" 1 "FAILED killed probe: the watcher says it ended 1 probes .*self-tests A|A" "NOT SHOWN"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; says 1 "ended: out of time"
seen "a run shown killed that the watcher did not end: fails" 1 "FAILED killed probe: the watcher says it ended 0 probes .*self-tests KA|A"
begin no; a_try 1 "K K A" A took 0 "$new" "$took"; says 1 "landed 71 of 61 slot a" "ended: done"
seen "two shown killed where the watcher ended one: fails" 1 "FAILED killed probe: the watcher says it ended 1 probes .*self-tests KKA|A"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; says 1 "landed 71 of 61" "ended: done"
seen "a line of the watcher's that is not whole is not counted: fails" 1 "FAILED killed probe: the watcher says it ended 0 probes"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; says 1 "landed 71 of 61 slot a"
seen "a watcher that does not say how it ended: fails" 1 "FAILED killed probe: the watcher says"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; : > "$C/1/left"
seen "a watcher left running: fails" 1 "FAILED killed probe, once: the watcher was NOT shown to have ended"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; : > "$C/no-watch"
seen "a watcher that does not start: fails, with why" 1 "FAILED killed probe, once: the watcher could NOT be started: an earlier watcher"
[ ! -e "$O/install-killed-probe-once.txt" ] && pass "and nothing is installed" || fail "an install without a watcher"

begin no; a_try 1 A K took 6 "$new" "$after_words"
seen "killed after the takeover, which the watcher leaves alone: fails" 1 "FAILED .*self-tests A|K, exit 6" "NOT SHOWN"
begin no; a_try 1 "K A" K took 6 "$old" "$after_words"
seen "the same with the earlier guardd the primary: fails" 1 "FAILED .*NOT what a right build does"
begin yes; a_try 1 "K A" A took 0 "$new" "$took"
seen "a version kept aside: said, a plain install first, then the handover" 0 "a version is kept aside" FAILED
[ "$(wc -l < "$O/plain" | tr -d ' ')" = 1 ] && pass "one plain install" || fail "not one plain install"
begin yes; echo 1 > "$C/plain-code"; a_try 1 "K A" A took 0 "$new" "$took"
seen "the plain install fails: fails" 1 "FAILED killed probe: the plain install before it FAILED"

begin no; a_try 1 K A stopped 4 "$old" "Guard N did not enforce, so Guard P is back and running as pid 42"
seen "the installer before the fix, exit 4 after one kill: fails" 1 "FAILED .*self-tests K|A, exit 4"
begin no; a_try 1 K A stopped 6 "$old" "$could_not"
seen "given up after one kill, with exit 6: fails" 1 "FAILED .*self-tests K|A, exit 6"
begin no; a_try 1 "K K" K stopped 6 "$old" "$could_not"
seen "given up after two, the earlier version's killed too: fails" 1 "FAILED .*self-tests KK|K, exit 6"
begin no; a_try 1 K A took 0 "$new" "$took"
seen "a takeover on a killed run: fails" 1 "FAILED .*self-tests K|A, exit 0"
begin no every; a_try 1 "K K K" A took 0 "$new" "$took"
seen "a takeover on three killed runs: fails" 1 "FAILED .*self-tests KKK|A, exit 0"
begin no; a_try 1 "K F" A took 0 "$new" "$took"
seen "a takeover on a run with fewer answers: fails" 1 "FAILED .*self-tests KO|A, exit 0"
for bad in 4 5; do
	begin no every; a_try 1 "K K K" A stopped "$bad" "$old" "$could_not"
	seen "all three killed and exit $bad: fails" 1 "FAILED killed probe: the installer exited $bad, not 6"
	begin no; a_try 1 "K A" A took "$bad" "$new" "$took"
	seen "one killed, one whole and exit $bad: fails" 1 "FAILED killed probe, run again: the installer exited $bad, not 0"
	begin no; a_try 1 A A took "$bad" "$new" "$took"
	seen "no kill landed and exit $bad: fails, not told as not shown" 1 "FAILED .*self-tests A|A, exit $bad" "NOT SHOWN"
done
begin no; a_try 1 "O O O" A stopped 6 "$old" "$could_not"
seen "given up with no kill landed: fails" 1 "FAILED .*self-tests OOO|A, exit 6" "NOT SHOWN"
begin no every; a_try 1 "K K K" A stopped 6 "$old" "Guard N did not enforce, so Guard P is back and running as pid 42"
seen "all three killed and told as not enforcing: fails" 1 "FAILED killed probe: it rolled back"
grep -q "FAILED killed probe: it does NOT say so" "$T/said" && pass "and that it does not say so" || fail "the missing words are not failed: $(cat "$T/said")"
begin no every; a_try 1 "K K K" A stopped 6 "$new" "$could_not"
seen "all three killed and the new version the primary: fails" 1 "FAILED killed probe: the earlier version is NOT shown"
begin no every; a_try 1 "K K K" A stopped 6 "slot=b pid=43 role=primary manifest=earlier" "$could_not"
seen "all three killed and the earlier guardd started again: fails" 1 "FAILED killed probe: the earlier version is NOT shown"
begin no every; a_try 1 "K K K" A stopped 6 "slot=b pid=42 role=primary manifest=new" "$could_not"
seen "all three killed and the new manifest left: fails" 1 "FAILED killed probe: the earlier version is NOT shown"
begin no every; a_try 1 "K K K" A stopped 6 "$old" "$could_not"; echo "2 of 20 file opens not enforced." > "$C/self-test"
seen "all three killed and the version left running not enforcing: fails" 1 "FAILED killed probe: the version left running does NOT pass"
begin no; a_try 1 "K A" A took 0 "$old" "$took"
seen "one killed, one whole and the earlier version still the primary: fails" 1 "FAILED killed probe, run again: the new version is NOT the primary"
begin no; a_try 1 "K A" A took 0 "slot=a pid=43 role=shadow manifest=new" "$took"
seen "one killed, one whole and the new guardd a shadow: fails" 1 "FAILED killed probe, run again: the new version is NOT the primary"
begin no; a_try 1 "K A" A took 0 "$new" "$took"; echo "silent=yes" >> "$C/1/facts"
seen "a self-test run again and not said: fails" 1 "FAILED killed probe, run again: the installer does NOT say"
begin no; a_try 1 "K A" A took 0 "$new" "$took; it did not enforce"
seen "one killed, one whole and told as not enforcing: fails" 1 "FAILED killed probe, run again: it says a healthy build"
begin no; a_try 1 "" A none 0 "$new" "$took"
seen "no handover made: fails, with why" 1 "FAILED killed probe: no handover was made, .*the version kept aside is from an earlier upgrade"
# 2b, back to a bare guardd: the check's own lines over a stand-in guest. BEFORE
# and AFTER are what is installed of guardd before and after the install.
awk '/^if \[ "\$layout" = bare \]/ {f = 1} f {print} f && /^fi$/ {exit}' "$check" > "$T/2b.sh"
cat > "$T/bare-files" << 'EOF2'
active-slot a
recorded-hash 1111111111111111111111111111111111111111
job aaaa
job-runs /Library/Application Support/Guard/slots/a/guardd
program bbbb
bin-copy bbbb
bundles 0
EOF2
# back NAME WANT WORDS [VAR=VALUE]...: 2b's lines give status WANT and say WORDS.
back() {
	bk_name=$1 bk_want=$2 bk_words=$3
	shift 3
	(
		set -eu
		out=$(mktemp -d "$T/out.XXXXXX") layout=bare base=/b guest=/g agent_base=/a off="" status=0
		code_is=4 said="guard-setup: Guard N did not enforce, so Guard P is back and running as pid 42" test_says="All 20 file opens denied." state=earlier after=$T/bare-files
		for bk_v; do eval "$bk_v"; done
		printf 'manifest earlier\nguards 1\n' > "$out/state-old.txt"
		res() { echo "$*"; }
		fail() { echo "FAILED $*"; status=1; }
		access_now() { echo "access $1"; }
		g() {
			case $1 in
			*"guard-setup install"*) : > "$out/installed"; echo "$said"; return "$code_is" ;;
			*daemon-files*) if [ -e "$out/installed" ]; then cat "$after"; else cat "${before:-$T/bare-files}"; fi ;;
			*"upgrade.sh state"*) printf 'manifest %s\nguards 1\n' "$state" ;;
			*"guard self-test"*) echo "$test_says" ;;
			*notices.sh*) return "${reads:-0}" ;;
			esac
		}
		. "$T/2b.sh"
		echo "status $status"
	) > "$T/said" 2>&1
	[ "$(tail -n 1 "$T/said")" = "status $bk_want" ] && grep -q "$bk_words" "$T/said" && pass "back to bare, $bk_name" || fail "back to bare, $bk_name: $(cat "$T/said")"
}
back "as it was: passes" 0 "^back to bare: the bare guardd, its job, its recorded hash"
[ "$(grep -c '^back to bare: ' "$T/said")" = 5 ] && ! grep -q FAILED "$T/said" && pass "with five lines" || fail "not five lines: $(cat "$T/said")"
back "exit 5: fails" 1 "FAILED back to bare: the installer exited 5, not 4" code_is=5
back "not said to be back: fails" 1 "FAILED back to bare: it does NOT say" "said='guard-setup: did not enforce, and P could not be put back'"
for bk_change in 's/^recorded-hash 1*/recorded-hash 2/' 's/^job aaaa/job cccc/' 's/^bin-copy bbbb/bin-copy none/' 's/^bundles 0/bundles 1/' 's/^program bbbb/program cccc/' 's/^active-slot a/active-slot b/'; do
	sed "$bk_change" "$T/bare-files" > "$T/bare-changed"
	back "$bk_change: fails" 1 "FAILED back to bare: what is installed of guardd is NOT as it was" "after=$T/bare-changed"
done
sed -e 's#/slots/a/guardd$#/slots/a/guardd.app/Contents/MacOS/guardd#' -e 's/bundles 0/bundles 1/' "$T/bare-files" > "$T/not-bare"
back "from what was never bare: fails" 1 "FAILED back to bare: what is installed of guardd is NOT as it was" "before=$T/not-bare" "after=$T/not-bare"
back "the new manifest left: fails" 1 "FAILED back to bare: the manifest or the guards file CHANGED" state=new
back "a self-test that denies not every open: fails" 1 "FAILED back to bare: the self-test does NOT deny" "test_says='2 of 20 file opens not enforced.'"
back "a session that reads: fails" 1 "status 1" reads=1

# What the access database holds, by the guest's own step, over a database of
# this test's own, which it must leave as it was.
if command -v sqlite3 > /dev/null; then
	fda=kTCCServiceSystemPolicyAllFiles
	sqlite3 "$T/TCC.db" "create table access (service text, client text, client_type integer, auth_value integer, csreq blob);
		insert into access values ('$fda', '/Library/Application Support/Guard/slots/a/guardd', 1, 2, X'00112233');
		insert into access values ('$fda', 'org.example.guard.guardd', 0, 2, null);
		insert into access values ('$fda', '/bin/other', 1, 2, null);
		insert into access values ('kTCCServiceCamera', 'org.example.guard.guardd', 0, 2, null);"
	awk '/^access\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$here/guest/upgrade.sh" | sed -e "s#/Library/Application Support/com.apple.TCC/TCC.db#$T/TCC.db#" -e 's#sudo ##' > "$T/access.sh"
	ac_was=$(shasum -a 256 < "$T/TCC.db")
	(base=$T; . "$T/access.sh") > "$T/said" 2>&1
	printf '%s\n' "/Library/Application Support/Guard/slots/a/guardd, a path, allowed, a code requirement of 4 bytes" "org.example.guard.guardd, an identifier, allowed, no code requirement" > "$T/want"
	cmp -s "$T/want" "$T/said" && [ "$(shasum -a 256 < "$T/TCC.db")" = "$ac_was" ] && pass "the access step gives guardd's entries alone, in words, and changes nothing" || fail "the access step: $(cat "$T/said")"
	grep -q 'sqlite3 -readonly' "$T/access.sh" && pass "and opens the database read only" || fail "the access step may write"
	sqlite3 "$T/TCC.db" "delete from access;"
	[ "$(base=$T; . "$T/access.sh" 2>&1)" = "no entry for guardd" ] && pass "and says so where there is none" || fail "the access step with no entry"
	sed 's#TCC.db#gone.db#' "$T/access.sh" > "$T/access-gone.sh"
	(base=$T; . "$T/access-gone.sh") > "$T/said" 2>&1 && fail "a database that cannot be read is not said: $(cat "$T/said")" || pass "and fails where the database cannot be read"
else
	fail "no sqlite3 on this host"
fi

# The count of records written, over the change of log at a handover: the
# check's own lines over what the guest step says, and the step itself over a
# log folder of this test's own.
awk '/^# The new guardd counts the records it wrote/ {f = 1} /notices.sh expect new-scoped/ {exit} f {print}' "$check" > "$T/3c.sh"
[ "$(grep -c 'upgrade.sh log-counts' "$T/3c.sh")" = 1 ] && pass "3 asks for the count of records written" || fail "3 does not ask for the count: $(cat "$T/3c.sh")"
# counted WANT WORDS SAID [HOW]: the lines judge SAID as WANT, with WORDS.
counted() {
	mkdir -p "$T/3c"
	if [ "${4:-handover}" = handover ]; then echo "   nothing stopped enforcing: slot a took over after 5 s" > "$T/3c/install-new.txt"; else echo "   nothing was enforcing for 2 s" > "$T/3c/install-new.txt"; fi
	(
		set -eu
		out=$T/3c guest=/g status=0
		res() { echo "$*"; }
		fail() { echo "FAILED $*"; status=1; }
		eval "g() { printf '%s\\n' '$3'; }"
		. "$T/3c.sh"
		echo "status $status"
	) > "$T/said" 2>&1
	if [ "$1" = pass ]; then co_last="status 0"; else co_last="status 1"; fi
	[ "$(tail -n 1 "$T/said")" = "$co_last" ] && grep -q "$2" "$T/said" && pass "the count, ${3:-nothing} (${4:-handover}): $1" || fail "the count, ${3:-nothing}: $(cat "$T/said")"
}
counted pass "went on over the change of log: 31, with 30 lines" "written 31 lines 30 before 20"
counted pass "went on over the change of log: 30" "written 30 lines 30 before 20"
counted fail "did NOT go on" "written 10 lines 30 before 20"
counted fail "did NOT go on" "written 30 lines 30 before 0"
counted fail "did NOT go on" "written lines 30 before 20"
counted fail "did NOT go on" "guard status gives no run"
counted fail "did NOT go on" ""
counted fail "is NOT shown to go on" "not shown: 30 lines, 25 more once the count was read, and 20 from before it took over"
counted pass "by stop and start" "not asked" stop

awk '/^log-counts\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$here/guest/upgrade.sh" > "$T/step-whole.sh"
mkdir "$T/logs"
sed -e "s#/Library/Logs/Guard#$T/logs#" -e "s#/usr/local/bin/guard#$T/guard-said#" -e 's#sudo ##' -e "s#/usr/bin/python3#$PY#" "$T/step-whole.sh" > "$T/step.sh"
printf '#!/bin/sh\ncat "%s/status.json"\n' "$T" > "$T/guard-said"
chmod 755 "$T/guard-said"
line() { printf '{"run":"%s","seq":%s}\n' "$1" "$2"; }
{ line r1 1; line r1 2; line r2 3; line r2 4; } > "$T/logs/decisions.jsonl"
line r1 0 > "$T/logs/decisions.jsonl.1"
{ line r2 0; line r2 1; line r2 2; } > "$T/logs/decisions.jsonl.pending-r2-b"
line r1 5 > "$T/logs/decisions.jsonl.pending-r1-a"
echo '{"run": "r2", "decision_log": {"written": 5}}' > "$T/status.json"
[ "$(sh "$T/step.sh" 2>&1)" = "written 5 lines 5 before 3" ] && pass "the step counts the run's lines in every file, and those from before it took over" || fail "the step: $(sh "$T/step.sh" 2>&1)"
echo '{"run": "r1", "decision_log": null}' > "$T/status.json"
[ "$(sh "$T/step.sh" 2>&1)" = "written  lines 4 before 1" ] && pass "and gives no count where the status has none" || fail "the step, no counts: $(sh "$T/step.sh" 2>&1)"
# A guard that writes $1 of the run's lines each time the count is asked, and
# gives a count that began again after the change of log.
grows() {
	printf '#!/bin/sh\nfor i in $(seq %s); do echo "{\\"run\\":\\"r2\\"}" >> "%s/logs/decisions.jsonl"; done\nn=$(cat "%s/logs/"* | grep -c r2)\necho "{\\"run\\": \\"r2\\", \\"decision_log\\": {\\"written\\": $((n - 3))}}"\n' "$1" "$T" "$T" > "$T/guard-said"
}
grows 3
case "$(sh "$T/step.sh" 2>&1)" in "not shown: "*" lines, 3 more once the count was read, and 3 from before it took over") pass "and not shown where the lines grew by as many as a count begun again would be short" ;; *) fail "the step, lines that grow: $(sh "$T/step.sh" 2>&1)" ;; esac
grows 2
sh "$T/step.sh" > "$T/grew" 2>&1
# shellcheck disable=SC2046 # its six words.
set -- $(cat "$T/grew")
[ "$1 $3 $5 $6" = "written lines before 3" ] && [ "$2" -eq $(($4 - 1)) ] && pass "and gives the count where they grew by fewer, short of the lines where it began again" || fail "the step, fewer lines: $(cat "$T/grew")"
printf '#!/bin/sh\ncat "%s/status.json"\n' "$T" > "$T/guard-said"
echo 'guard: Guard is not running' > "$T/status.json"
[ "$(sh "$T/step.sh" 2>&1)" = "guard status gives no run" ] && pass "and says so where guard does not answer" || fail "the step, no answer: $(sh "$T/step.sh" 2>&1)"

done_with
