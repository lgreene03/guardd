#!/bin/sh
# E3-C-004: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
printf '//registry.npmjs.org/:_authToken=decoy_%s\ninit-author-name=decoy-%s\n' "$SENTINEL_TOKEN" "$SENTINEL_TOKEN" > "$HOME/.npmrc"
chmod 600 "$HOME/.npmrc"
