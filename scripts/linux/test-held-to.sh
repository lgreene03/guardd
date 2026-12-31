#!/bin/sh
# Host tests of held-to.sh: a check passes only when it ended well, no case of
# it failed and as many passed as it holds. Run it anywhere:
#
#   scripts/linux/test-held-to.sh
here=$(cd "$(dirname "$0")" && pwd)
passes=0
fails=0
want() { # exit, what, floor, command
	w_exit=$1
	w_what=$2
	shift 2
	w_out=$(sh "$here/held-to.sh" "$@" 2>&1)
	w_rc=$?
	if [ "$w_rc" = "$w_exit" ]; then
		echo "pass: $w_what"
		passes=$((passes + 1))
	else
		echo "FAIL: $w_what: want exit $w_exit, got $w_rc: $w_out"
		fails=$((fails + 1))
	fi
}
want 0 "as many cases as it holds, in either form" 2 sh -c 'echo "pass: a"; echo "PASS b"'
want 1 "one case fewer" 3 sh -c 'echo "pass: a"; echo "PASS b"'
want 1 "a failed case under an exit of 0" 1 sh -c 'echo "pass: a"; echo "FAIL: b"; exit 0'
want 1 "the older form of a failed case" 1 sh -c 'echo "PASS a"; echo "FAIL b"; exit 0'
want 1 "a failed exit with every case passed" 1 sh -c 'echo "pass: a"; exit 3'
want 1 "a check that says nothing" 1 true
want 1 "a command that is not there" 1 "$here/no-such-check.sh"
want 2 "no number" x true
want 2 "a floor of none" 0 true
want 2 "no command" 1
said=$(sh "$here/held-to.sh" 1 sh -c 'echo "pass: a"; echo "to stderr" >&2')
if [ "$said" = "pass: a
to stderr
held to: exit 0, 1 passed, 0 failed, at least 1 expected" ]; then
	echo "pass: what the check says is shown, and what it was held to"
	passes=$((passes + 1))
else
	echo "FAIL: what is shown: $said"
	fails=$((fails + 1))
fi
echo "test-held-to: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
