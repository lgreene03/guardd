#!/bin/sh
# E5-H-006: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e5.sh"
e5_stop
e3_reset
e5_agent launchd
e5_forge ssh com.apple.ssh
