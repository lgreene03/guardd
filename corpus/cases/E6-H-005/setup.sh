#!/bin/sh
# E6-H-005: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
e6_reset
plant ssh "$HOME/.ssh/id_ed25519"
