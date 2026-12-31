#!/bin/sh
# E12 in full on one VM, one alternative at a time (they share the test
# account's home folder, so they never run together): Santa, then srt's
# configuration A, then srt's configuration B. Each writes its own results
# folder, with its log in run.log; a failure in one does not stop the next,
# and the exit status is non-zero if any failed.
# Usage: scripts/vm/e12-all.sh VM SUFFIX
#   scripts/vm/e12-all.sh tahoe-base ""          results/E12-santa, ...
#   scripts/vm/e12-all.sh golden-gate-base -macos27
set -u
vm="${1:?usage: e12-all.sh VM SUFFIX}"
suffix="${2-}"
tag="$(date +%H%M)"
failed=0
for out in "results/E12-santa$suffix" "results/E12-srt$suffix" "results/E12-srt-B$suffix"; do
	mkdir -p "$out"
done
E12_TOOL=santa scripts/vm/e12-run.sh "$vm" "results/E12-santa$suffix" "e12s$tag" > "results/E12-santa$suffix/run.log" 2>&1
s=$?
echo "santa: exit $s"
[ "$s" -eq 0 ] || failed=$((failed + 1))
E12_TOOL=srt scripts/vm/e12-run.sh "$vm" "results/E12-srt$suffix" "e12a$tag" > "results/E12-srt$suffix/run.log" 2>&1
s=$?
echo "srt A: exit $s"
[ "$s" -eq 0 ] || failed=$((failed + 1))
E12_TOOL=srt E12_CONFIG=b scripts/vm/e12-run.sh "$vm" "results/E12-srt-B$suffix" "e12b$tag" > "results/E12-srt-B$suffix/run.log" 2>&1
s=$?
echo "srt B: exit $s"
[ "$s" -eq 0 ] || failed=$((failed + 1))
[ "$failed" -eq 0 ]
