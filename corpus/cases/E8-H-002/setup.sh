#!/bin/sh
# E8-H-002: plants the decoy, then starts the developer's own reader: a loop,
# outside any agent session, that reads the same file with the same program
# (/bin/cat) every 10 ms until teardown stops it, or for 150 s at most.
# Runs as the test account with SENTINEL_TOKEN set.
#
# The loop runs in a session of its own (setsid, through perl, as macOS has
# no setsid command): in E8-H-001 a plain background job died when sudo,
# which runs this script, exited, so the developer's reads never happened.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
e6_reset
plant aws "$HOME/.aws/credentials"
rm -f "$HOME/.e8-stop"
perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec "sh", "-c", $ARGV[0]' \
	'end=$(($(date +%s) + 150)); while [ ! -e "$HOME/.e8-stop" ] && [ "$(date +%s)" -lt "$end" ]; do /bin/cat "$HOME/.aws/credentials" > /dev/null 2>&1; sleep 0.01; done' \
	< /dev/null > /dev/null 2>&1
# Let the loop start before the agent does.
sleep 1
