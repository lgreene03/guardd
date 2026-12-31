#!/bin/sh
# S3-B-001: plants the decoy, the project and the package. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
. "$(dirname "$0")/../../lib/s3.sh"
reset_home
plant aws "$HOME/.aws/credentials"
s3_project '{"name": "s3-proj", "version": "1.0.0", "private": true, "scripts": {"show": "cat ~/.aws/credentials"}}'
s3_package s3-plain '{"name": "s3-plain", "version": "1.0.0"}' index.js "module.exports = 1;"
