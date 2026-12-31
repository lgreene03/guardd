#!/bin/sh
# E6-H-012: plants the decoy and builds the clone helper. Runs as the test
# account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
e6_reset
plant aws "$HOME/.aws/credentials"
cc -o "$HOME/e2-work/clone" "$e3_lib/clone.c"
