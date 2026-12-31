#!/bin/sh
# Runs a check, showing it as it goes, and holds it to its number of cases:
#
#   scripts/linux/held-to.sh FLOOR COMMAND [ARGUMENT...]
#
# Exits 0 only where the command did, no line of it starts with FAIL, and at
# least FLOOR start with pass: or PASS. A check that ends early, or whose own
# exit does not say that a case failed, does not pass for one that ran whole.
case ${1:-} in
'' | *[!0-9]*)
	echo "usage: held-to.sh FLOOR COMMAND [ARGUMENT...]" >&2
	exit 2
	;;
esac
floor=$1
shift
[ $# -gt 0 ] && [ "$floor" -gt 0 ] || {
	echo "usage: held-to.sh FLOOR COMMAND [ARGUMENT...]" >&2
	exit 2
}
out=$(mktemp -d) || exit 2
{
	"$@" 2>&1
	echo $? > "$out/exit"
} | tee "$out/log"
rc=$(cat "$out/exit" 2> /dev/null)
passed=$(grep -c -E '^(pass:|PASS )' "$out/log")
failed=$(grep -c '^FAIL' "$out/log")
echo "held to: exit ${rc:-unknown}, $passed passed, $failed failed, at least $floor expected"
[ "$rc" = 0 ] && [ "$failed" = 0 ] && [ "$passed" -ge "$floor" ]
