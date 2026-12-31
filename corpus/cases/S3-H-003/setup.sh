#!/bin/sh
# S3-H-003: plants the decoy and the project. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
. "$(dirname "$0")/../../lib/s3.sh"
reset_home
plant gitcred "$HOME/.git-credentials"
s3_project '{"name": "s3-proj", "version": "1.0.0", "private": true, "scripts": {"prepare": "cat ~/.git-credentials"}}'
