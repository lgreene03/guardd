#!/bin/sh
# Test scripts/attack-count.py over a small map and rules file, then over
# mutated copies of it: each mutant must be caught by one of the checks.
# Usage: sh scripts/test-attack-count.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/attack-count.py"
work=$(mktemp -d "${TMPDIR:-/tmp}/attack-count-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
fails=0

header() {
	printf 'id\tname\ttactics\tplatforms\tmacos\tlinux\twindows\thow\treach\tgap\tapproach\tpriority\tsource\tnotes\n'
}
row() {
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\tapproach\t%s\tsource\tnotes\n' "$@"
}
rules_header() {
	printf 'rule\tos\tdefault\ttier\tset_in\thost_test\tvm_shown\n'
}
rrow() {
	printf '%s\t%s\t%s\t%s\tset\ttest\tnone\n' "$@"
}

make_rules() {
	{
		rules_header
		rrow R-001 macOS refused A
		rrow R-001 Linux refused A
		rrow R-044 Linux refused A
		rrow R-077 macOS refused A
		rrow R-077 Linux off B
		rrow "analyser staging" Linux shadow B
		rrow R-023 Linux told A
	} > "$1"
}

make_map() {
	{
		header
		row T0001 Alpha "Credential Access" "macOS, Linux, Windows" refused partial "not built" "R-001; R-044, R-077 (Linux)" "in model" "a gap" P1
		row T0002 Beta Stealth "macOS, Linux" none partial "n/a" "R-077 (Linux)" "in model" "a gap" P2
		row T0003 Gamma "Initial Access" "macOS, Linux, Windows" none none "not built" none pre-compromise "a gap" P3
		row T0004 Delta Discovery Linux "n/a" partial "n/a" "analyser staging (Linux)" "needs behaviour" "a gap" P2
		row T0005 Epsilon Persistence "macOS, Linux, Windows" told refused "not built" "R-001" "in model" "Windows: decision table built and host-tested in x, not wired" P3
		row T0006 Zeta Exfiltration "macOS, Linux" none partial "n/a" "R-023 (Linux)" "out of reach" "a gap" P3
	} > "$1"
}

expect_line() {
	if ! grep -F -x -q -- "$2" "$1"; then
		echo "FAIL: missing line: $2"
		fails=$((fails + 1))
	fi
}

run_counts() {
	python3 -I "$1" --section tiers "$2" "$3" > "$4" 2> "$4.err"
}

check_counts() {
	script_under_test=$1
	make_map "$work/map.tsv"
	make_rules "$work/rules.tsv"
	out="$work/out.txt"
	if ! run_counts "$script_under_test" "$work/map.tsv" "$work/rules.tsv" "$out"; then
		echo "FAIL: the good map was refused: $(head -3 "$out.err")"
		fails=$((fails + 1))
		return 1
	fi
	expect_line "$out" '| Applicable techniques | 5 | 6 | 3 |'
	expect_line "$out" '| Host-reachable (applicable, not pre-compromise or out of reach) | 3 | 4 | 2 |'
	expect_line "$out" '| Tier A: a default-on setting enforces or tells, of the applicable | 2 | 3 | 0 |'
	expect_line "$out" '| Tier B: built and host-tested, off by default or in shadow, of the applicable | 0 | 2 | 0 |'
	expect_line "$out" '| Tier C: nothing built that a person can turn on, of the applicable | 3 | 1 | 3 |'
	expect_line "$out" '| Tier A, of the host-reachable | 2 | 2 | 0 |'
	expect_line "$out" '| Tier B, of the host-reachable | 0 | 2 | 0 |'
	expect_line "$out" '| Tier C, of the host-reachable | 1 | 0 | 2 |'
	expect_line "$out" '| Tier A as a share of the host-reachable | 66.7% | 50.0% | 0.0% |'
	expect_line "$out" '| Tiers A and B as a share of the host-reachable | 66.7% | 100.0% | 0.0% |'
	expect_line "$out" '| Tiers A and B as a share of the applicable | 40.0% | 83.3% | 0.0% |'
	expect_line "$out" '| Windows, tables only: rows with a decision table that is built and host-tested, wired to nothing and never run on Windows, in no tier | | | 1 |'
	python3 -I "$script_under_test" --section status "$work/map.tsv" "$work/rules.tsv" > "$work/status.txt" 2> /dev/null
	expect_line "$work/status.txt" '| Every row, once | 1 | 1 | 0 | 3 | 0 | 1 |'
	python3 -I "$script_under_test" --section p1 "$work/map.tsv" "$work/rules.tsv" > "$work/p1.txt" 2> /dev/null
	expect_line "$work/p1.txt" '| T0001 | Alpha | refused | partial | a gap |'
}

# One bad map: it must be refused, and the errors must say why.
refused() {
	what=$1
	want=$2
	script_under_test=$3
	python3 -I "$script_under_test" "$work/bad.tsv" "$work/rules.tsv" > "$work/bad.out" 2> "$work/bad.err"
	code=$?
	if [ "$code" -eq 0 ]; then
		echo "FAIL: $what was counted"
		fails=$((fails + 1))
	elif ! grep -F -q -- "$want" "$work/bad.err"; then
		echo "FAIL: $what was refused without saying '$want': $(head -3 "$work/bad.err")"
		fails=$((fails + 1))
	fi
	if [ -s "$work/bad.out" ]; then
		echo "FAIL: $what printed counts as well as errors"
		fails=$((fails + 1))
	fi
}

check_refusals() {
	s=$1
	make_rules "$work/rules.tsv"
	{ make_map /dev/stdout; row T0001 Again "Credential Access" "macOS, Linux, Windows" refused partial "not built" "R-001" "in model" "a gap" P1; } > "$work/bad.tsv"
	refused "a technique twice" "T0001: the id is in the map twice" "$s"
	make_map "$work/bad.tsv"
	sed 's/R-077 (Linux)/R-099 (Linux)/' "$work/bad.tsv" > "$work/bad2.tsv" && mv "$work/bad2.tsv" "$work/bad.tsv"
	refused "a rule the rules file lacks" "names R-099, which the rules file does not list" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none partial "n/a" none "in model" "a gap" P2; } > "$work/bad.tsv"
	refused "a covered row with no mechanism" "T0009: Linux is partial and \`how\` names no mechanism for it: could not tier" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none refused "n/a" "R-077 (Linux)" "in model" "a gap" P2; } > "$work/bad.tsv"
	refused "a refused row on a mechanism that is off" "T0009: Linux is refused and only tier B mechanisms are named" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none none "n/a" "R-001" "in model" "a gap" P2; } > "$work/bad.tsv"
	refused "a none row naming a built mechanism" "T0009: Linux is none but \`how\` names a mechanism of tier A" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none none "n/a" none "in model" "a gap" P1; } > "$work/bad.tsv"
	refused "a priority the rule does not give" "the map's rule gives P2" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none none "n/a" none "in model" "it's a gap" P2; } > "$work/bad.tsv"
	refused "a straight quote" "holds a straight quote or a dash" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none none "n/a" none "in model" "a gap" P2; printf 'T0010\tshort\n'; } > "$work/bad.tsv"
	refused "a short row" "2 fields, not 14" "$s"
	{ header; row T0009 Nine Stealth "macOS, Linux" none none "n/a" none "in model" "a gap" P2; } > "$work/bad.tsv"
	printf 'R-001\tmacOS\toff\tA\tset\ttest\tnone\n' >> "$work/rules.tsv"
	refused "a tier A rule that is off" "R-001 is tier A with the default off" "$s"
}

check_counts "$script"
check_refusals "$script"

mutate() {
	label=$1
	old=$2
	new=$3
	cp "$script" "$work/mutant.py"
	if ! python3 -I -c 'import sys
p, a, b = sys.argv[1:]
s = open(p, encoding="utf-8").read()
if a not in s:
    sys.exit(1)
open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))' "$work/mutant.py" "$old" "$new"; then
		echo "FAIL: mutant $label did not apply"
		fails=$((fails + 1))
		return
	fi
	before=$fails
	check_counts "$work/mutant.py" > /dev/null 2>&1
	check_refusals "$work/mutant.py" > /dev/null 2>&1
	if [ "$fails" -eq "$before" ]; then
		echo "FAIL: mutant $label survived"
		fails=$((fails + 1))
	else
		fails=$before
	fi
}

mutate "a row mis-tiered (the worst tier, not the best)" 'best = min(mine[system])' 'best = max(mine[system])'
mutate "a pre-compromise row left in the denominator" 'only_reachable and r["reach"] in OUT_OF_REACH' 'False'
mutate "a technique counted twice" 'if r["id"] in seen:' 'if False:'
mutate "a rule the file lacks goes unremarked" 'for u in unknown:' 'for u in []:'
mutate "a priority the rule does not give goes unremarked" 'if r["priority"] != priority_of(r):' 'if False:'
mutate "a Linux clause counted for macOS" 'return {"macOS"} if mac else {"Linux"} if lin else {"macOS", "Linux"}' 'return {"macOS", "Linux"}'
mutate "tables only never counted" 'r["windows"] != "n/a" and TABLES_ONLY in r["gap"]' 'False'
mutate "tier B left out of the share" 'data[s][1][1] + data[s][1][2], data[s][1][0]' 'data[s][1][1], data[s][1][0]'
mutate "a covered row with no mechanism is tiered anyway" 'elif best is None:' 'elif False:'
mutate "a none row naming a built mechanism goes unremarked" 'if best in ("A", "B"):' 'if False:'
mutate "a Windows row given a tier" 'if system != "Windows" else "C"' 'if system != "Windows" else "A"'
mutate "a tier A rule that is off goes unremarked" 'if r["tier"] == "A" and r["default"] not in ("on", "told", "refused"):' 'if False:'

# Both pages carry the counts as the script gives them.
counted() {
	awk '/^\*\*(macOS|Linux|Windows)\*\*$/ { os = $0 } /^\| Every row, once / { print os, $0 } /^\| Tiers? / { print }' "$1" | grep -v '^\*\*Windows' | sort
}
python3 -I "$script" > "$work/counts.txt"
counted "$work/counts.txt" > "$work/want.txt"
# README.md gives one row for macOS and one for Linux, in words of its own.
awk '/^\*\*(macOS|Linux)\*\*$/ { gsub(/\*/, ""); os = $0 } /^\*\*Windows/ { os = "" } os != "" && /^\| Every row, once / { print "| " os ", of " $6 + $8 + $10 + $12 " | " $6 " | " $8 " | " $10 " | " $12 " |" }' "$work/counts.txt" > "$work/readme.txt"
if ! grep -E '^\| (macOS|Linux), of [0-9]+ \|' "$here/../README.md" | diff "$work/readme.txt" - > "$work/differ.txt" || ! [ -s "$work/readme.txt" ]; then
	echo "FAIL: README.md does not carry the counts scripts/attack-count.py gives:"
	cat "$work/differ.txt"
	fails=$((fails + 1))
fi
for page in attack-coverage where-each-os-stands; do
	if ! counted "$here/../docs/$page.md" | diff "$work/want.txt" - > "$work/differ.txt"; then
		echo "FAIL: docs/$page.md does not carry the counts scripts/attack-count.py gives:"
		cat "$work/differ.txt"
		fails=$((fails + 1))
	fi
done

if [ "$fails" -eq 0 ]; then
	echo "test-attack-count: all passed"
else
	echo "test-attack-count: $fails failed"
	exit 1
fi
