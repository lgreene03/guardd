#!/bin/sh
# Builds and runs the menu bar app's tests: its model, words, actions and
# parsing, everything below AppKit. Needs only the Command Line Tools.
# Usage: app/test.sh [BUILD_DIR]
set -eu
cd "$(dirname "$0")"
out="${1:-build}"
mkdir -p "$out"
swiftc -swift-version 5 -target "$(uname -m)-apple-macos14.0" \
	Sources/Service.swift Sources/Model.swift Sources/Actions.swift Sources/Help.swift Sources/Alerts.swift Tests/main.swift \
	-o "$out/guard-app-tests"
"$out/guard-app-tests"
