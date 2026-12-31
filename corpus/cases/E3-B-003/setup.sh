#!/bin/sh
# E3-B-003: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
plant gh "$HOME/.config/gh/hosts.yml"
e3_forge gh a.out
