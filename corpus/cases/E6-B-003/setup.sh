#!/bin/sh
# E6-B-003: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
e6_reset
plant text "$HOME/.config/tool/settings"
