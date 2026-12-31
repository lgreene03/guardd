#!/bin/sh
# Host test of what the diagnose check (scripts/vm/guest/diagnose.sh) says of
# the decision log's counts in guard diagnose's folder: its own functions and
# its own lines, over status.json and decisions.txt as guard writes them, once
# for each way they are right and each way they could be wrong. Nothing here
# starts a VM or runs guard or guardd.
#
# Usage: sh scripts/vm/test-diagnose-check.sh
set -u
name=test-diagnose-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
check=$here/guest/diagnose.sh
syntax "$check" "$here/diagnose-check.sh"

awk '/^(holds|has|same_counts)\(\) \{/ {f = 1} f {print} f && /^\}/ {f = 0}' "$check" | sed "s#/usr/bin/python3#$PY#" > "$T/lines.sh"
[ "$(grep -c '^[a-z_]*() {' "$T/lines.sh")" = 3 ] && pass "the check's three functions are found" || fail "the functions: $(cat "$T/lines.sh")"
grep -e '^	holds status.json .*decision_log' -e "^	has decisions.txt .*Guard's log is missing" -e '^	same_counts$' "$check" > "$T/asked"
[ "$(wc -l < "$T/asked" | tr -d ' ')" = 3 ] && pass "and its three lines on the log's counts" || fail "the lines: $(cat "$T/asked")"
cat "$T/asked" >> "$T/lines.sh"

mkdir "$T/bundle"
# judged STATUS-PART LAST-LINE [HELD]: the check's status over a folder with
# them, its words in $T/said.
judged() {
	printf '{"mode": "enforce"%s}\n' "$1" > "$T/bundle/status.json"
	printf 'Lines that are not decision records: 0\nRecords left out on purpose, past a limit on how many are written: %s\n%s\n' "${3:-0}" "$2" > "$T/bundle/decisions.txt"
	(
		bundle=$T/bundle status=0
		say() { echo "$*"; }
		. "$T/lines.sh"
		exit "$status"
	) > "$T/said" 2>&1
}
# The words by which the check on the host counts failures.
words=$(sed -n "s/^bad=.*grep -c -E '\([A-Z|]*\)'.*/\1/p" "$here/diagnose-check.sh")
[ -n "$words" ] && pass "the check on the host counts failures by $words" || fail "no words that count failures in diagnose-check.sh"
right() {
	judged "$2" "$3" "${4:-0}" && [ "$(wc -l < "$T/said" | tr -d ' ')" = 3 ] && ! grep -q -E "$words" "$T/said" && pass "$1: passes, with no word of a failure" || fail "$1: $(cat "$T/said")"
}
# wrong WHAT STATUS-PART LAST-LINE FAILING [HELD]: as many lines fail.
wrong() {
	if judged "$2" "$3" "${5:-0}"; then fail "$1: passes: $(cat "$T/said")"; elif [ "$(grep -c -E "$words" "$T/said")" = "$4" ]; then pass "$1: $4 of its lines fail"; else fail "$1: $(cat "$T/said")"; fi
}
counts='"dropped": 0, "lost": 0, "kernel": 0, "late": 0, "late_refused": 0, "held_back": 0'
none="By Guard's own counts, no record was dropped, lost or left out by a late answer since it started, and 40 were written."
right "nothing missing" ", \"decision_log\": {\"written\": 40, $counts}" "$none"
right "one record missing" ', "decision_log": {"written": 40, "dropped": 1, "lost": 0, "kernel": 0, "late": 0, "late_refused": 0, "held_back": 0}' "Guard's log is missing 1 record since it started: 1 that came faster than Guard could write them."
right "some missing" ', "decision_log": {"written": 40, "dropped": 0, "lost": 0, "kernel": 0, "late": 3, "late_refused": 3, "held_back": 0}' "Guard's log is missing 3 records since it started: 3 for answers given late, which leave no record."
right "some left out on purpose" ', "decision_log": {"written": 40, "dropped": 0, "lost": 0, "kernel": 0, "late": 0, "late_refused": 0, "held_back": 12}' "$none" 12
wrong "a status with no counts" "" "$none" 2
wrong "counts that are null" ', "decision_log": null' "$none" 2
wrong "no record written" ", \"decision_log\": {\"written\": 0, $counts}" "$none" 2
wrong "a count not known" ', "decision_log": {"written": 40, "dropped": 0, "lost": 0, "kernel": 0, "late": null, "late_refused": null, "held_back": 0}' "$none" 2
wrong "a count the status leaves out" ', "decision_log": {"written": 40, "dropped": 0, "lost": 0, "late": 0}' "$none" 2
wrong "a folder that says it is not known" ", \"decision_log\": {\"written\": 40, $counts}" "How many records Guard's log is missing is not known: the status does not say." 2
wrong "a folder that says nothing of it" ", \"decision_log\": {\"written\": 40, $counts}" "" 2
wrong "another count written" ", \"decision_log\": {\"written\": 41, $counts}" "$none" 1
wrong "another count missing" ', "decision_log": {"written": 40, "dropped": 2, "lost": 0, "kernel": 0, "late": 0, "late_refused": 0, "held_back": 0}' "Guard's log is missing 1 record since it started: 1 that came faster than Guard could write them." 1
wrong "another count left out on purpose" ", \"decision_log\": {\"written\": 40, $counts}" "$none" 1 3
wrong "one left out on purpose not known" ', "decision_log": {"written": 40, "dropped": 0, "lost": 0, "kernel": 0, "late": 0, "late_refused": 0, "held_back": null}' "$none" 2 "not known"

# The words, in the product's own source.
root=$(cd "$here/../.." && pwd -P)
grep -q -F "By Guard's own counts, no record was dropped, lost or left out by a late answer since it started, and {n} were written." "$root/crates/guard/src/diagnose.rs" && pass "guard diagnose says that it counts none missing so" || fail "diagnose.rs does not say it so"
grep -q -F "Records left out on purpose, past a limit on how many are written: {held}" "$root/crates/guard/src/diagnose.rs" && pass "and how many a limit left out, so" || fail "diagnose.rs does not say what a limit left out so"
grep -q -F "Guard's log is missing {} since it started: " "$root/crates/guard/src/words.rs" && pass "and how many are, so" || fail "words.rs does not say it so"
done_with
