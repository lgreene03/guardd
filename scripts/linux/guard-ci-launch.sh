#!/bin/sh
# A stand-in for Guard's launcher on CI, for the spike's third question:
# starts PROGRAM with the job's secret variables
# removed. It removes every variable GUARD_SECRET_VARS names, the ones the
# workflow mapped from its secrets, then hands over to guard-launch, which
# removes every name that looks like a secret's and every URL with a
# password in it, as it does for agents on macOS.
# Usage: GUARD_LAUNCH=path/to/guard-launch guard-ci-launch.sh PROGRAM [ARG]...
set -eu
launch=${GUARD_LAUNCH:?set GUARD_LAUNCH to the guard-launch program}
names=${GUARD_SECRET_VARS:-}
set -- "$launch" "$@"
for name in $names; do
	set -- -u "$name" "$@"
done
exec env -u GUARD_SECRET_VARS "$@"
