#!/bin/sh
# A stand-in for a Guard session on CI, for the spike.
# Runs PROGRAM with the job's secret variables removed (guard-ci-launch.sh);
# in a PID namespace of its own with its own /proc, so it can see no process
# outside it; as the runner's user with no supplementary groups, so not in
# the docker group; and with no_new_privs set, so that sudo and every other
# set-user-ID program give it nothing. The job's own steps keep sudo.
# Needs passwordless sudo. sudo resets PATH and may reset HOME, so both are
# passed on as they were.
# Usage: GUARD_LAUNCH=path/to/guard-launch session.sh PROGRAM [ARG]...
set -eu
here=$(dirname "$0")
exec "$here/guard-ci-launch.sh" sudo -E unshare --pid --fork --kill-child --mount-proc \
	setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups --no-new-privs \
	env PATH="$PATH" HOME="$HOME" "$@"
