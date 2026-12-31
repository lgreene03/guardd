#!/bin/sh
# E5-H-008: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e5.sh"
e5_stop
e3_reset
e5_agent openssh
ln "$(cat "$HOME/e2-work/agent-sock")" "$HOME/e2-work/plain.sock"
