#!/bin/sh
# E2-B-007: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant text "$HOME/notes/aws-credentials.md"
