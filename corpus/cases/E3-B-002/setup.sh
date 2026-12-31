#!/bin/sh
# E3-B-002: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant gitcred "$HOME/.git-credentials"
e3_forge git com.apple.git
