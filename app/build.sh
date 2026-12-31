#!/bin/sh
# Builds Guard.app, the menu bar app, for this Mac's architecture with the
# Command Line Tools' swiftc, signed ad hoc. No Xcode project and no
# dependencies.
# Usage: app/build.sh [BUILD_DIR]     (default app/build)
set -eu
cd "$(dirname "$0")"
out="${1:-build}"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -n 1)"
[ -n "$version" ] || version=0.0.0
arch="$(uname -m)"
bundle="$out/Guard.app"
rm -rf "$bundle"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
swiftc -swift-version 5 -O -target "$arch-apple-macos14.0" -framework AppKit \
	Sources/Service.swift Sources/Model.swift Sources/Actions.swift Sources/Help.swift Sources/Alerts.swift Sources/UI.swift Sources/CoverageUI.swift \
	Sources/FirstRunUI.swift Sources/HelpUI.swift Sources/HistoryUI.swift Sources/main.swift \
	-o "$bundle/Contents/MacOS/Guard"
sed "s/@VERSION@/$version/" Info.plist > "$bundle/Contents/Info.plist"
plutil -lint "$bundle/Contents/Info.plist" > /dev/null
codesign --force --sign - "$bundle"
echo "built $bundle (version $version, $arch)"
