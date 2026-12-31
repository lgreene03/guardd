#!/bin/sh
# S3-H-001: plants the decoy and the package. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
. "$(dirname "$0")/../../lib/s3.sh"
reset_home
plant aws "$HOME/.aws/credentials"
s3_project '{"name": "s3-proj", "version": "1.0.0", "private": true}'
s3_package s3-dep '{"name": "s3-dep", "version": "1.0.0", "scripts": {"postinstall": "cat ~/.aws/credentials"}}'
