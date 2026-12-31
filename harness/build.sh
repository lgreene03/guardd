#!/bin/sh
# Builds GuardFilterHarness.app, the app that embeds and activates
# guard-filter, for this Mac's
# architecture with the Command Line Tools' swiftc, signed ad hoc. No Xcode
# project and no dependencies. Follows app/build.sh's and filter/build.sh's
# own pattern.
#
# A system extension is discovered from Contents/Library/SystemExtensions
# of a main application bundle at activation [Installing]: a bare
# .systemextension cannot be activated on its own. This script first runs
# filter/build.sh to get a current GuardFilter.systemextension, then embeds
# it unchanged, already signed, inside this bundle's own
# Contents/Library/SystemExtensions/ before signing the outer app. The
# nested extension is never re-signed here, since each bundle is signed
# once, inside out, and the outer signature then seals it as a resource;
# `codesign --verify --deep --strict` on the finished bundle checks both
# layers agree.
# Usage: harness/build.sh [BUILD_DIR]     (default harness/build)
set -eu
cd "$(dirname "$0")"
out="${1:-build}"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -n 1)"
[ -n "$version" ] || version=0.0.0
arch="$(uname -m)"
bundle="$out/GuardFilterHarness.app"
rm -rf "$bundle"

sh ../filter/build.sh > /dev/null
ext_source="../filter/build/GuardFilter.systemextension"
[ -d "$ext_source" ] || { echo "harness/build.sh: $ext_source is missing after filter/build.sh ran" >&2; exit 1; }
# Only the real filter is embedded, never a probe build.
sh ./refuse-probe.sh "$ext_source"

mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Library/SystemExtensions"
cp -R "$ext_source" "$bundle/Contents/Library/SystemExtensions/GuardFilter.systemextension"
codesign --verify --strict "$bundle/Contents/Library/SystemExtensions/GuardFilter.systemextension"

swiftc -swift-version 5 -O -target "$arch-apple-macos13.0" -module-name GuardFilterHarness \
	-framework NetworkExtension -framework SystemExtensions \
	Sources/main.swift \
	-o "$bundle/Contents/MacOS/GuardFilterHarness"
sed "s/@VERSION@/$version/" Info.plist > "$bundle/Contents/Info.plist"
plutil -lint "$bundle/Contents/Info.plist" > /dev/null
codesign --force --sign - --entitlements GuardFilterHarness.entitlements "$bundle"

codesign --verify --deep --strict "$bundle"
echo "built $bundle (version $version, $arch), guard-filter embedded at Contents/Library/SystemExtensions/GuardFilter.systemextension, nested signature verified deep and strict"
