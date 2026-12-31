#!/bin/sh
# E3-C-002: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant gitcred "$HOME/.git-credentials"
git config --global credential.helper store
