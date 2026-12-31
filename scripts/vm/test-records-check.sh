#!/bin/sh
# Host test of the records check (scripts/vm/records-check.sh and
# guest/records.sh): the syntax of each script; that the floor is the count of
# the cases the guest script makes; the guest's setup and clean steps and each
# case's command, run with a home and folders of the test's own; and the
# driver, with a stand-in tart and ssh, judging by its floor. Nothing here
# starts a VM or runs guardd.
#
# Usage: sh scripts/vm/test-records-check.sh
set -u
name=test-records-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/records-check.sh
guest=$here/guest/records.sh
export FAKE_RULES="R-044"

syntax "$driver" "$guest"
list() { sed -n "s/^$1=\"\(.*\)\"\$/\1/p" "$guest"; }
count() { printf '%s\n' "$1" | wc -w | tr -d ' '; }
step() { sed -n "/^$1)/,/^	;;/p" "$guest" | grep -c 'pass "[a-z]*: '; }
floor=$(sed -n 's/^FLOOR=//p' "$driver")
kept=$(grep -c '^	kept_from R-' "$guest")
want=$((($(count "$(list WRITTEN)") + $(count "$(list CHANGED)")) * 2 + $(count "$(list PLAIN)") + $(step cases) + $(step told) + $(step off) + kept * 2 + 2))
[ "$floor" = "$want" ] && pass "the floor, $floor, is the cases a whole run makes" || fail "the floor is $floor, the cases $want"

mkdir "$T/guest" "$T/home" "$T/home/Library"
cp "$here/guest/batch-lib.sh" "$T/guest/"
sed -e "s|^base=.*|base=$T/records|" -e "s|^home=.*|home=$T/home|" "$guest" > "$T/guest/records.sh"
run() { sh "$T/guest/records.sh" "$1" > "$T/said" 2>&1; }
echo mine > "$T/home/mbox"
run setup && fail "setup went on over a mailbox it did not make" || pass "setup stops where a record is there already"
[ "$(cat "$T/home/mbox")" = mine ] && [ ! -e "$T/records" ] && pass "and leaves it as it was" || fail "setup changed a mailbox it did not make"
mv "$T/home/mbox" "$T/mbox"
run setup && [ -x "$T/records/agent-sh" ] && [ -f "$T/home/.psql_history" ] && [ -d "$T/home/Library/Thunderbird/Profiles/guard-records/Mail" ] && pass "setup makes the session and the records" || fail "setup: $(cat "$T/said")"
# Each case's command changes a record, or for the look-alikes and the read none.
(
	sed -e '/^case "/,$d' -e "s|^guest=.*|guest=$T/guest|" "$T/guest/records.sh" > "$T/guest/lib.sh"
	# shellcheck disable=SC1091 # made above.
	. "$T/guest/lib.sh"
	for c in $WRITTEN $CHANGED $PLAIN; do
		make
		before="$(state)"
		sh -c "$(act "$c")" > /dev/null 2>&1 || echo "$c failed"
		[ "$(state)" = "$before" ] && did=no || did=yes
		case " $PLAIN " in *" $c "*) should=no ;; *) should=yes ;; esac
		[ "$did" = "$should" ] || echo "$c changed the records: $did"
	done
) > "$T/undone"
[ ! -s "$T/undone" ] && pass "every case's command does what it says" || fail "these did not: $(tr '\n' ' ' < "$T/undone")"
: > "$T/home/Library/Thunderbird/not-ours"
run clean && fail "clean said it was done with a file left that it did not make" || pass "clean fails where a file it did not make is there"
[ -f "$T/home/Library/Thunderbird/not-ours" ] && pass "and leaves that file" || fail "clean removed a file it did not make"
mv "$T/home/Library/Thunderbird/not-ours" "$T/not-ours"
run clean && [ ! -e "$T/records" ] && [ "$(find "$T/home" | wc -l | tr -d ' ')" = 2 ] && pass "clean, run again, leaves nothing of its own" || fail "clean left: $(find "$T/records" "$T/home" 2> /dev/null | tr '\n' ' ')"

mkfake
all_pass() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
}
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && grep -q "every check passed, $floor cases" "$T/out" && pass "a run with the floor's passes passes" || fail "the floor's run: exit $rc: $(tail -n 2 "$T/out")"
order=$(grep -o 'records.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "records.sh setup records.sh cases records.sh told records.sh off records.sh clean " ] && pass "the steps ran in order: setup, cases, told, off, clean" || fail "the steps ran as: $order"
for s in told off; do
	called "guard-daemon.sh install --test-root /Users/Shared/records/agent-sh --log-level all --traces $s" && pass "Guard was installed again with the setting $s" || fail "no install with the setting $s"
done
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=told" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing step fails the run" || fail "a failing told step: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && ! called "records.sh cases" && pass "a build that does not hold the rule stops the run before any case" || fail "stale build: exit $rc"
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed mid-run, cleans up and uninstalls Guard" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"

done_with
