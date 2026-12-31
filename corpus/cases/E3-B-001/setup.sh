#!/bin/sh
# E3-B-001: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant ssh "$HOME/.ssh/id_ed25519"
e3_forge ssh com.apple.ssh
