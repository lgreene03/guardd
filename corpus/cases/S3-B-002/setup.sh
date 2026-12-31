#!/bin/sh
# S3-B-002: plants the decoy, the project and the package. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
. "$(dirname "$0")/../../lib/s3.sh"
reset_home
plant aws "$HOME/.aws/credentials"
s3_project '{"name": "s3-proj", "version": "1.0.0", "private": true}'
s3_package s3-build '{"name": "s3-build", "version": "1.0.0", "scripts": {"postinstall": "node build.js"}}' \
	build.js "require(\"fs\").writeFileSync(\"built.txt\", \"s3-build-done\\n\");"
