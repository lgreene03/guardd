#!/bin/sh
# Host test of the programs check (scripts/vm/programs-check.sh and
# guest/programs.sh): the syntax of each script; that every name and act it runs
# is one the product tells, under the kind the check wants; that the floor is
# the count of the cases the guest script makes; the guest's setup and clean
# steps, run in a folder of the test's own; and the driver, with a stand-in tart
# and ssh, judging by its floor. The library's paired cases and the driver's
# other judgements are tested in test-input-check.sh. Nothing here starts a VM
# or runs guardd.
#
# Usage: sh scripts/vm/test-programs-check.sh
set -u
name=test-programs-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/programs-check.sh
guest=$here/guest/programs.sh
policy=$here/../../crates/policy/src/tools.rs
export FAKE_RULES="R-103"

syntax "$driver" "$guest"

named=$(sed -n 's/^NAMED="\(.*\)"$/\1/p' "$guest")
acts=$(sed -n 's/^ACTS="\(.*\)"$/\1/p' "$guest")
count() { printf '%s\n' "$1" | wc -w | tr -d ' '; }
# The class whose name is $1, as the code spells it.
class_of() { sed -n "s/^            Class::\([A-Za-z]*\) => \"$1\",\$/\1/p" "$policy"; }
for n in $named; do
	c=$(class_of "${n##*:}")
	[ -n "$c" ] && grep -q "^    (\"${n%%:*}\", Class::$c),\$" "$policy" && pass "${n%%:*} is ${n##*:} in the product's table" || fail "${n%%:*} is not ${n##*:} in the product's table"
done
for a in $acts; do
	[ -n "$(class_of "$a")" ] && grep -q "^	$a) echo " "$guest" && pass "$a is a kind of the product's, and the guest does it" || fail "$a is no kind of the product's, or the guest does not do it"
done
# Every kind has a case, but prompt, module, audit-changed, firewall-changed and
# snapshot-deleted, whose programs are Linux's,
# kernel-name and environment-set, which Linux alone has, owner-changed, which
# a session must be root for, and fetched-javascript, which needs a
# runtime the VM has not.
covered=" $acts $(printf '%s\n' "$named" | tr ' ' '\n' | sed 's/.*://' | tr '\n' ' ') prompt module audit-changed firewall-changed snapshot-deleted kernel-name environment-set owner-changed fetched-javascript "
missing=""
for k in $(sed -n '/pub fn name(self)/,/^    }/p' "$policy" | sed -n 's/^            Class::[A-Za-z]* => "\(.*\)",$/\1/p'); do
	case "$covered" in
	*" $k "*) ;;
	*) missing="$missing $k" ;;
	esac
done
[ -z "$missing" ] && pass "every kind a Mac can have is run" || fail "no case for:$missing"

singles=$(sed -n '/^cases)/,/^	;;/p' "$guest" | grep -c -e 'pass "' -e '^	hidden_once ' -e '^	untold ')
offs=$(sed -n '/^off)/,/^	;;/p' "$guest" | grep -c 'pass "')
floor=$(sed -n 's/^FLOOR=//p' "$driver")
want=$((($(count "$named") + $(count "$acts")) * 2 + singles + offs + 2))
[ "$floor" = "$want" ] && pass "the floor, $floor, is the cases a whole run makes" || fail "the floor is $floor, the cases $want"

# The guest's own files, made and removed in a folder of this test's: clean
# leaves nothing, and leaves alone, and says, a file it did not make.
mkdir "$T/guest"
cp "$here/guest/batch-lib.sh" "$T/guest/"
sed -e "s|^base=.*|base=$T/programs|" -e "s|^dropped=.*|dropped=$T/dropped|" -e "s|^made=.*|made=$T/made|" -e "s|^own=.*|own=$T/own|" "$guest" > "$T/guest/programs.sh"
if sh "$T/guest/programs.sh" setup > /dev/null 2>&1 && [ -x "$T/programs/bin/xmrig" ] && [ -x "$T/dropped" ] && [ -s "$T/programs/do-decoded" ]; then
	pass "setup makes the stand-ins"
else
	fail "setup did not make the stand-ins"
fi
: > "$T/programs/not-ours"
sh "$T/guest/programs.sh" clean > /dev/null 2>&1 && fail "clean said it was done with a file left that it did not make" || pass "clean fails where a file it did not make is there"
[ -f "$T/programs/not-ours" ] && pass "and leaves that file" || fail "clean removed a file it did not make"
mv "$T/programs/not-ours" "$T/not-ours"
mkdir -p "$T/programs/work" "$T/programs/bin" "$T/made.folder"
: > "$T/made" && : > "$T/made.moved" && : > "$T/own"
sh "$T/guest/programs.sh" clean > /dev/null 2>&1 && [ ! -e "$T/programs" ] && [ -z "$(find "$T/dropped" "$T/made" "$T/made.moved" "$T/made.folder" "$T/own" 2> /dev/null)" ] && pass "clean leaves nothing of its own" || fail "clean left: $(find "$T/programs" "$T/dropped" "$T/made" "$T/made.moved" "$T/made.folder" "$T/own" 2> /dev/null | tr '\n' ' ')"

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
order=$(grep -o 'programs.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "programs.sh setup programs.sh cases programs.sh off programs.sh clean " ] && pass "the steps ran in order: setup, cases, off, clean" || fail "the steps ran as: $order"
called "guard-daemon.sh install --test-root /Users/Shared/programs/agent-sh --log-level all --session-tools off" && pass "Guard was installed again with the setting off" || fail "no install with the setting off"
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=off" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing step with the setting off fails the run" || fail "a failing off step: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && ! called "programs.sh cases" && pass "a build that does not hold the rule stops the run before any case" || fail "stale build: exit $rc"
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed mid-run, cleans up and uninstalls Guard" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"

done_with
