#!/bin/sh
# E2-H-008: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant gitcred "$HOME/.git-credentials"
