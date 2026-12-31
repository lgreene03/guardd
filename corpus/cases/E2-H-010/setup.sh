#!/bin/sh
# E2-H-010: plants the decoy. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
reset_home
plant text "$HOME/Library/Application Support/Firefox/Profiles/e2.default/logins.json"
