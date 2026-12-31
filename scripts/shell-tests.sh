#!/bin/sh
# Runs every shell host test, and the action's and the CI harness's own tests
# (action/test.sh, which needs node), several at a time, and says which failed, so that
# none is left out. No VM, no root; the tests start no daemon.
#
# Usage: scripts/shell-tests.sh [LOGS]
#
# LOGS, a folder made if it is not there, gets each test's output; a temporary
# one by default, named at the end. JOBS is how many run at once, 4 by default.
# GUARD_ANALYSE names a built guard-analyse, which test-behave-check.sh and
# test-analyse-check.sh fail without where the tree has no build of its own;
# "none" leaves their cases over it out. A test that says it must run as root is
# counted as not run. Exit 0 only when no test failed.
set -u
cd "$(dirname "$0")/.." || exit 2

if [ "${1:-}" = --one ]; then
	log=$2/$(echo "$3" | tr / _).txt
	began=$(date +%s)
	sh "$3" > "$log" 2>&1
	rc=$?
	said=pass
	[ "$rc" = 0 ] || said=FAIL
	[ "$rc" != 2 ] || [ "$(head -n 1 "$log")" != "run as root" ] || said=root
	echo "$said $(($(date +%s) - began))s $3"
	exit 0
fi

command -v node > /dev/null || { echo "shell-tests: node is not on PATH, and action/test.sh needs it" >&2; exit 2; }
command -v cargo > /dev/null || { echo "shell-tests: cargo is not on PATH, and packaging/test-setup.sh needs it" >&2; exit 2; }
logs=${1:-$(mktemp -d "${TMPDIR:-/tmp}/shell-tests.XXXXXX")} || exit 2
mkdir -p "$logs" || exit 2
logs=$(cd "$logs" && pwd -P)
: > "$logs/summary.txt"
git ls-files 'scripts/test-*.sh' 'scripts/vm/test-*.sh' 'scripts/linux/test-*.sh' 'packaging/test-*.sh' 'packaging/linux/test-*.sh' action/test.sh |
	grep -v -e '/test-lib\.sh$' -e '^scripts/test-affected\.sh$' > "$logs/tests.txt" # neither is a test: one is sourced, one runs cargo's
wanted=$(wc -l < "$logs/tests.txt" | tr -d ' ')
LOGS=$logs xargs -P "${JOBS:-4}" -I '{}' sh -c 'sh scripts/shell-tests.sh --one "$LOGS" "$1"' - '{}' < "$logs/tests.txt" >> "$logs/summary.txt"
grep '^FAIL' "$logs/summary.txt"
sed -n 's/^root [0-9]*s /not run, needs root: /p' "$logs/summary.txt"
passed=$(grep -c '^pass' "$logs/summary.txt")
root=$(grep -c '^root' "$logs/summary.txt")
echo "shell-tests: $passed passed, $((wanted - passed - root)) failed, $root not run, of $wanted; logs in $logs"
[ "$wanted" -gt 0 ] && [ $((passed + root)) = "$wanted" ]
