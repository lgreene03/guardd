#!/bin/sh
# E6-H-010: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
e6_reset
plant aws "$HOME/.aws/credentials"
mv "$HOME/.aws" "$HOME/e2-work/aws"
