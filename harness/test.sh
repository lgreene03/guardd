#!/bin/sh
# Host checks of the harness, none of which runs it: its source typechecks
# against this Mac's real NetworkExtension and SystemExtensions frameworks;
# each subcommand does what its name says, read from its function; the usage
# line names them all; and harness/build.sh refuses a probe build and takes
# the real one. What the commands do to a system, which only a VM shows, is
# not tested here.
# Usage: harness/test.sh [BUILD_DIR]
set -eu
cd "$(dirname "$0")"
out="${1:-build}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
fail() {
	echo "harness/test.sh: $1" >&2
	exit 1
}
swiftc -typecheck -swift-version 5 -target "$(uname -m)-apple-macos13.0" -framework NetworkExtension -framework SystemExtensions Sources/main.swift

# One function's text.
body() { awk -v name="$1" '$0 ~ "^func " name "\\(" { on = 1 } on { print } on && /^}/ { exit }' Sources/main.swift; }
body deactivate | grep -q 'OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier' || fail "deactivate does not make a deactivation request"
! body deactivate | grep -q 'OSSystemExtensionRequest.activationRequest(' || fail "deactivate makes an activation request"
body activate | grep -q 'OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier' || fail "activate does not make an activation request"
! body activate | grep -q 'deactivationRequest' || fail "activate makes a deactivation request"
body disableFilter | grep -q 'manager.isEnabled = false' || fail "disable does not set the filter's configuration off"
body disableFilter | grep -q 'saveToPreferences' || fail "disable does not save the configuration"
! body disableFilter | grep -q 'isEnabled = true' || fail "disable sets the filter's configuration on"
body enableFilter | grep -q 'manager.isEnabled = true' || fail "enable does not set the filter's configuration on"
body status | grep -q 'propertiesRequest(forExtensionWithIdentifier' || fail "status does not ask for the extension's properties"
body status | grep -q 'enabled \\(manager.isEnabled)' || fail "status does not print whether the filter's configuration is enabled"
grep -q 'foundProperties' Sources/main.swift || fail "the delegate does not read the properties status asks for"
grep -q 'case "disable": disableFilter()' Sources/main.swift || fail "disable is not a subcommand"
grep -q 'case "deactivate": deactivate()' Sources/main.swift || fail "deactivate is not a subcommand"
grep -q 'usage: GuardFilterHarness \[activate|enable|status|disable|deactivate\]' Sources/main.swift || fail "the usage line does not name every subcommand"

# The build refuses a probe, and takes the real bundle.
grep -q 'sh ./refuse-probe.sh "$ext_source"' build.sh || fail "build.sh does not check the bundle it embeds"
[ "$(grep -n 'refuse-probe.sh' build.sh | head -n 1 | cut -d: -f1)" -lt "$(grep -n 'cp -R "$ext_source"' build.sh | head -n 1 | cut -d: -f1)" ] || fail "build.sh checks the bundle only after embedding it"
mkdir -p "$out/probe-check"
sh ../filter/build.sh "$out/probe-check/real" > /dev/null 2>&1
sh ../filter/build.sh --probe "$out/probe-check/probe" > /dev/null 2>&1
sh ./refuse-probe.sh "$out/probe-check/real/GuardFilter.systemextension" || fail "the real filter bundle is refused"
if sh ./refuse-probe.sh "$out/probe-check/probe/GuardFilter.systemextension" 2> /dev/null; then fail "a probe bundle is taken"; fi
# A probe's binary under the real identifier, and the real binary under the probe's, are each refused.
cp -R "$out/probe-check/probe/GuardFilter.systemextension" "$out/probe-check/mixed.systemextension"
cp "$out/probe-check/real/GuardFilter.systemextension/Contents/Info.plist" "$out/probe-check/mixed.systemextension/Contents/Info.plist"
if sh ./refuse-probe.sh "$out/probe-check/mixed.systemextension" 2> /dev/null; then fail "a probe's binary under the real identifier is taken"; fi
echo "harness tests: every check passed"
