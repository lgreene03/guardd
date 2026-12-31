#!/bin/sh
# E3-B-005: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant npmrc "$HOME/.npmrc"
