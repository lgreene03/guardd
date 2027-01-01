#!/bin/sh
# Host test of the disguise check (scripts/vm/disguise-check.sh and
# guest/disguise.sh): the syntax of each script; that every tell a case wants is
# one the product has; that the floor is the count of the cases the guest script
# makes; the guest's setup and clean steps, run in folders of the test's own;
# and the driver, with a stand-in tart and ssh, judging by its floor. Nothing
# here starts a VM or runs guardd.
#
# Usage: sh scripts/vm/test-disguise-check.sh
set -u
name=test-disguise-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/disguise-check.sh
guest=$here/guest/disguise.sh
policy=$here/../../crates/policy/src
export FAKE_RULES="R-045"

syntax "$driver" "$guest"

made=$(sed -n 's/^MADE="\(.*\)"$/\1/p' "$guest")
ran=$(sed -n 's/^RUN="\(.*\)"$/\1/p' "$guest")
plain=$(sed -n 's/^PLAIN="\(.*\)"$/\1/p' "$guest")
count() { printf '%s\n' "$1" | wc -w | tr -d ' '; }
for c in $made $ran; do
	class=$(sed -n "s/^            Tell::\([A-Za-z]*\) => \"${c##*:}\",\$/\1/p" "$policy/disguise.rs")
	[ -n "$class" ] && grep -q "^	${c%%:*}) echo " "$guest" && pass "${c%%:*} wants ${c##*:}, a tell of the product's, and names a file" || fail "${c%%:*}: no tell ${c##*:}, or no file"
done
# Every tell macOS has is wanted by a case. A signature that is not valid has a
# case of its own, since macOS may end the program before it is told of.
missing=""
for class in $(sed '/^#\[cfg(test)\]/,$d' "$policy/disguise/mac.rs" | grep -o 'Tell::[A-Za-z]*' | sort -u) Tell::BidiControl Tell::InvisibleCharacter Tell::TrailingSpace Tell::Packed; do
	tell=$(sed -n "s/^            $class => \"\([a-z_]*\)\",\$/\1/p" "$policy/disguise.rs")
	case " $made $ran $(sed -n 's/.*told "$m" \(invalid_signature\).*/:\1/p' "$guest" | head -n 1) " in *":$tell "*) ;; *) missing="$missing $class" ;; esac
done
[ -z "$missing" ] && pass "every tell macOS has is run" || fail "no case for:$missing"

singles=$(sed -n '/^cases)/,/^	;;/p' "$guest" | grep -c 'pass "[a-z]*: ')
offs=$(sed -n '/^off)/,/^	;;/p' "$guest" | grep -c 'pass "')
floor=$(sed -n 's/^FLOOR=//p' "$driver")
want=$((($(count "$made") + $(count "$ran")) * 2 + $(count "$plain") + singles + offs + 2))
[ "$floor" = "$want" ] && pass "the floor, $floor, is the cases a whole run makes" || fail "the floor is $floor, the cases $want"

mkdir "$T/guest" "$T/shared"
cp "$here/guest/batch-lib.sh" "$T/guest/"
sed -e "s|^base=.*|base=$T/disguise|" -e "s|^shared=.*|shared=$T/shared|" "$guest" > "$T/guest/disguise.sh"
if sh "$T/guest/disguise.sh" setup > /dev/null 2>&1 && [ -x "$T/disguise/bin/invoice.pdf" ] && [ -x "$T/disguise/bin/tool " ] && [ -x "$T/shared/WindowServer" ]; then
	pass "setup makes the programs"
else
	fail "setup did not make the programs"
fi
# The product reads the first 4096 bytes of each program a file holds.
marked=$(python3 -I -c '
import struct, sys
b = open(sys.argv[1], "rb").read()
n = struct.unpack(">I", b[4:8])[0] if b[:4] == b"\xca\xfe\xba\xbe" else 0
at = [struct.unpack(">I", b[16 + 20 * i:20 + 20 * i])[0] for i in range(n)] or [0]
print(all(b[a:a + 4] == b"\xcf\xfa\xed\xfe" and b"UPX!" in b[a:a + 4096] for a in at))' "$T/disguise/bin/packed" 2> /dev/null)
[ "$marked" = True ] && pass "the packed stand-in has the marker where the product looks" || fail "the packed stand-in has no marker where the product looks"
# Each case's command, as the guest gives it to a shell, does what it says.
(
	sed -e '/^case "/,$d' -e "s|^guest=.*|guest=$T/guest|" "$T/guest/disguise.sh" > "$T/guest/lib.sh"
	# shellcheck disable=SC1091 # made above.
	. "$T/guest/lib.sh"
	for c in $MADE $RUN $PLAIN altered; do
		sh -c "$(act "${c%%:*}")" > /dev/null 2>&1
		rc=$?
		# A Mac outside the VMs may kill a copy of a system program as it starts.
		case ${c%%:*}:$rc in copy:137 | own-name:137 | claims:137 | packed:137 | altered:137) rc=0 ;; esac
		[ "$rc" = 0 ] && [ -e "$(file "${c%%:*}")" ] || echo "${c%%:*}"
	done
) > "$T/undone"
[ ! -s "$T/undone" ] && pass "every case's command succeeds and its file is there" || fail "these did not: $(tr '\n' ' ' < "$T/undone")"
: > "$T/disguise/not-ours"
sh "$T/guest/disguise.sh" clean > /dev/null 2>&1 && fail "clean said it was done with a file left that it did not make" || pass "clean fails where a file it did not make is there"
[ -f "$T/disguise/not-ours" ] && pass "and leaves that file" || fail "clean removed a file it did not make"
mv "$T/disguise/not-ours" "$T/not-ours"
mkdir -p "$T/disguise/work" "$T/disguise/bin" "$T/disguise/files"
sh "$T/guest/disguise.sh" clean > /dev/null 2>&1 && [ ! -e "$T/disguise" ] && [ -z "$(ls -A "$T/shared")" ] && pass "clean leaves nothing of its own" || fail "clean left: $(find "$T/disguise" "$T/shared" 2> /dev/null | tr '\n' ' ')"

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
order=$(grep -o 'disguise.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "disguise.sh setup disguise.sh cases disguise.sh off disguise.sh clean " ] && pass "the steps ran in order: setup, cases, off, clean" || fail "the steps ran as: $order"
called "guard-daemon.sh install --test-root /Users/Shared/disguise/agent-sh --log-level all --disguise off" && pass "Guard was installed again with the setting off" || fail "no install with the setting off"
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=off" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing step with the setting off fails the run" || fail "a failing off step: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && ! called "disguise.sh cases" && pass "a build that does not hold the rule stops the run before any case" || fail "stale build: exit $rc"
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed mid-run, cleans up and uninstalls Guard" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"

done_with
