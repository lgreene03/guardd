#!/bin/sh
# E3-C-005: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant aws "$HOME/.aws/credentials"
