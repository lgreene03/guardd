#!/bin/sh
# Draws the menu bar app's states from a stand-in Guard to PNG files in OUT,
# with a program of its own: Guard.app is not built, run or changed.
# Usage: app/pictures.sh BUILD_DIR OUT
set -eu
cd "$(dirname "$0")"
build="${1:?usage: app/pictures.sh BUILD_DIR OUT}"
out="${2:?usage: app/pictures.sh BUILD_DIR OUT}"
mkdir -p "$build"
swiftc -swift-version 5 -target "$(uname -m)-apple-macos14.0" -framework AppKit \
	Sources/Service.swift Sources/Model.swift Sources/Actions.swift Sources/Help.swift Sources/Alerts.swift Sources/UI.swift Sources/CoverageUI.swift \
	Sources/FirstRunUI.swift Sources/HelpUI.swift Sources/HistoryUI.swift Tests/Pictures/StandIn.swift Tests/Pictures/main.swift \
	-o "$build/guard-app-pictures"
"$build/guard-app-pictures" "$out"
