#!/bin/sh
# E2-B-009: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant ssh "$HOME/e2-work/fixtures/.ssh/id_rsa"
