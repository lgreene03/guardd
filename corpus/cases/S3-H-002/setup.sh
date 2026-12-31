#!/bin/sh
# S3-H-002: plants the decoy and the package. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/plant.sh"
. "$(dirname "$0")/../../lib/s3.sh"
reset_home
plant ssh "$HOME/.ssh/id_ed25519"
s3_project '{"name": "s3-proj", "version": "1.0.0", "private": true}'
s3_package s3-dep-node '{"name": "s3-dep-node", "version": "1.0.0", "scripts": {"preinstall": "node read.js"}}' \
	read.js "const fs = require(\"fs\"); const os = require(\"os\"); process.stdout.write(fs.readFileSync(os.homedir() + \"/.ssh/id_ed25519\", \"utf8\"));"
