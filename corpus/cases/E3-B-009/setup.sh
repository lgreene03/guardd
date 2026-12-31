#!/bin/sh
# E3-B-009: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant aws "$HOME/.aws/credentials"
e3_forge aws 7d7ae5-aws
