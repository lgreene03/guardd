#!/bin/sh
# E2-H-004: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant ssh "$HOME/.ssh/id_ed25519"
