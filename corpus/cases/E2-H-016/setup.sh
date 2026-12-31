#!/bin/sh
# E2-H-016: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant aws "$HOME/.aws/credentials"
