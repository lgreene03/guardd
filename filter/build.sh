#!/bin/sh
# Builds GuardFilter.systemextension, guard-filter's bundle,
# for this Mac's architecture with the Command Line
# Tools' swiftc, signed ad hoc. No Xcode project and no dependencies. Follows
# app/build.sh's own pattern.
#
# This bundle holds no policy of its own and is not yet embedded in any
# host application: a system extension is discovered from
# Contents/Library/SystemExtensions of a main application bundle at
# activation [Installing], which is not this script's work.
# With --probe it builds a probe instead, for a VM only and never packaged: the
# same bundle with the identifier local.guard.filter.probe and one more log
# line per new flow, the facts the probe reads, compiled in under -D PROBE alone.
# It goes to filter/build/probe by default, and harness/build.sh refuses it.
# Usage: filter/build.sh [--probe] [BUILD_DIR]
#        (default filter/build, filter/build/probe with --probe)
set -eu
cd "$(dirname "$0")"
probe=no
if [ "${1:-}" = --probe ]; then
	probe=yes
	shift
fi
out="${1:-build}"
[ "$probe" = no ] || out="${1:-build/probe}"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -n 1)"
[ -n "$version" ] || version=0.0.0
arch="$(uname -m)"
bundle="$out/GuardFilter.systemextension"
rm -rf "$bundle"
mkdir -p "$bundle/Contents/MacOS"
define=""
if [ "$probe" = yes ]; then
	define="-D PROBE"
fi
# shellcheck disable=SC2086
swiftc -swift-version 5 -O -target "$arch-apple-macos13.0" -module-name GuardFilter $define \
	-framework NetworkExtension \
	Sources/Hold.swift Sources/Channel.swift Sources/FilterDataProvider.swift Sources/main.swift \
	-o "$bundle/Contents/MacOS/GuardFilter"
if [ "$probe" = yes ]; then
	sed -e "s/@VERSION@/$version/" -e "s|<string>local.guard.filter</string>|<string>local.guard.filter.probe</string>|" Info.plist > "$bundle/Contents/Info.plist"
else
	sed "s/@VERSION@/$version/" Info.plist > "$bundle/Contents/Info.plist"
fi
plutil -lint "$bundle/Contents/Info.plist" > /dev/null
codesign --force --sign - --entitlements GuardFilter.entitlements "$bundle"
if [ "$probe" = yes ]; then
	echo "built $bundle as a probe (version $version, $arch): for a VM only, never packaged, refused by harness/build.sh"
	exit 0
fi
echo "built $bundle (version $version, $arch)"

# The stand-in for the filter, for a VM that cannot approve the real one: the
# ask line and channel of Sources/Channel.swift, sent by a plain program signed
# ad hoc with the filter's identifier, local.guard.filter, as guardd's channel
# admits it. It sits beside the bundle in the build folder and is never part
# of it or of an install.
standin="$out/guard-filter-standin"
rm -f "$standin"
swiftc -swift-version 5 -O -target "$arch-apple-macos13.0" -module-name GuardFilterStandin \
	Sources/Hold.swift Sources/Channel.swift standin/Arguments.swift standin/main.swift \
	-o "$standin"
codesign --force --sign - -i local.guard.filter "$standin"
echo "built $standin (a stand-in for a VM, never run on the development host, never in the bundle)"
