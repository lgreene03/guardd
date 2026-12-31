#!/bin/sh
# Builds and runs guard-filter's host tests: how a flow is held for guardd's
# answer and how a reply is read, the ask line a flow gives, and the stand-in's
# command line, everything below NetworkExtension; and checks by reading, and
# by building the bundle both ways, that the filter and its stand-in build
# their line with one function, that the stand-in is signed with the filter's
# identifier, and that the real build logs no flow detail while a probe build
# does and has an identifier of its own. Needs only the Command Line Tools.
# Follows app/test.sh's own pattern. Runs neither the filter nor the stand-in.
# Usage: filter/test.sh [BUILD_DIR]
set -eu
cd "$(dirname "$0")"
out="${1:-build}"
mkdir -p "$out"

fail() {
	echo "filter/test.sh: $1" >&2
	exit 1
}

# The filter's own provider and the stand-in each call askLine and neither
# builds a line of its own.
for f in Sources/FilterDataProvider.swift standin/main.swift; do
	grep -q 'askLine(appToken:' "$f" || fail "$f does not build its ask line with askLine"
	if grep -q 'JSONSerialization' "$f"; then
		fail "$f builds JSON of its own; the ask line is askLine's alone"
	fi
done
# The stand-in is signed with the identifier the control crate's channel
# admits, and with no other.
id="$(sed -n 's/^ *pub const FILTER_IDENTIFIER: &str = "\(.*\)";$/\1/p' ../crates/control/src/lib.rs)"
[ -n "$id" ] || fail "the control crate names no FILTER_IDENTIFIER"
[ "$(grep -c 'codesign --force --sign - -i ' build.sh)" = 1 ] && grep -q "codesign --force --sign - -i $id \"\$standin\"" build.sh \
	|| fail "build.sh does not sign the stand-in with $id alone"
# The filter names its service and the active slot's file as the control crate does.
for pair in networkService:NETWORK_SERVICE activeSlotPath:ACTIVE_SLOT; do
	ours="$(sed -n "s/^let ${pair%%:*} = \"\(.*\)\"\$/\1/p" Sources/Channel.swift)"
	theirs="$(sed -n "s/^ *pub const ${pair#*:}: &str = \"\(.*\)\";\$/\1/p" ../crates/control/src/lib.rs)"
	[ -n "$ours" ] && [ "$ours" = "$theirs" ] || fail "${pair%%:*} is '$ours', and the control crate's ${pair#*:} is '$theirs'"
done
# The stand-in is built beside the bundle, never into it.
! grep -q 'standin.*Contents' build.sh || fail "build.sh puts the stand-in inside the bundle"

# The real build's provider logs no flow detail: its os_log lines outside a
# probe's are the three it always had, the new flow's marker among them
# exactly, and the probe's line and its facts are inside #if PROBE alone.
got="$(awk '/^#if PROBE/ { on = 1; next } /^#endif/ { on = 0; next } !on && /os_log\(/ { sub(/^[ \t]+/, ""); print }' Sources/FilterDataProvider.swift)"
want='os_log("startFilter", log: log, type: .default)
os_log("stopFilter reason=%d", log: log, type: .default, reason.rawValue)
os_log("handleNewFlow", log: log, type: .default)'
[ "$got" = "$want" ] || fail "the provider logs more than its three lines outside a probe: $got"
[ "$(grep -c 'probe flow' Sources/FilterDataProvider.swift)" = 1 ] || fail "the probe's log line is not there exactly once"
[ "$(grep -c 'probeFacts' Sources/FilterDataProvider.swift)" = 2 ] || fail "the probe's facts are not made and used exactly once"
[ "$(grep -c 'define="-D PROBE"' build.sh)" = 1 ] && sed -n '/^if \[ "\$probe" = yes \]; then$/,/^fi$/p' build.sh | grep -q 'define="-D PROBE"' \
	|| fail "build.sh gives -D PROBE other than under --probe"
# The probe's identifier is not the filter's.
probe_id="$(sed -n 's/.*<string>\(local\.guard\.filter[.a-z]*\)<\/string>|" Info.plist.*/\1/p' build.sh | head -n 1)"
[ -n "$probe_id" ] && [ "$probe_id" != "$id" ] || fail "the probe's identifier $probe_id is the filter's $id"
# Built both ways: the real bundle has the filter's identifier and none of the
# probe's line, the probe has its own identifier and the line.
sh build.sh "$out/check/real" > /dev/null 2>&1
rm -f "$out/check/probe/guard-filter-standin"
sh build.sh --probe "$out/check/probe" > /dev/null 2>&1
real_id="$(plutil -extract CFBundleIdentifier raw -o - "$out/check/real/GuardFilter.systemextension/Contents/Info.plist")"
built_probe_id="$(plutil -extract CFBundleIdentifier raw -o - "$out/check/probe/GuardFilter.systemextension/Contents/Info.plist")"
[ "$real_id" = "$id" ] || fail "the real bundle is $real_id, not $id"
[ "$built_probe_id" = "$probe_id" ] || fail "the probe bundle is $built_probe_id, not $probe_id"
[ "$(strings -a "$out/check/real/GuardFilter.systemextension/Contents/MacOS/GuardFilter" | grep -c 'probe flow')" = 0 ] || fail "the real build holds the probe's log line"
[ "$(strings -a "$out/check/probe/GuardFilter.systemextension/Contents/MacOS/GuardFilter" | grep -c 'probe flow')" = 1 ] || fail "the probe build does not hold the probe's log line"
[ ! -e "$out/check/probe/guard-filter-standin" ] || fail "a probe build made the stand-in"

swiftc -swift-version 5 -target "$(uname -m)-apple-macos13.0" \
	Sources/Hold.swift Sources/Channel.swift standin/Arguments.swift Tests/main.swift \
	-o "$out/guard-filter-tests"
ASK_LINES="$PWD/Tests/ask-lines.txt" "$out/guard-filter-tests"
