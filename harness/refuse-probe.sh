#!/bin/sh
# Refuses a filter bundle that is not the real one: harness/build.sh embeds
# only a bundle with the control crate's FILTER_IDENTIFIER, whose binary holds
# none of a probe's log line, so that a probe (filter/build.sh --probe), which
# is for a VM alone, is never carried into an app.
# Usage: harness/refuse-probe.sh BUNDLE     (exit 0 for the real one, 1 otherwise)
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
bundle="${1:?harness/refuse-probe.sh BUNDLE}"
real="$(sed -n 's/^ *pub const FILTER_IDENTIFIER: &str = "\(.*\)";$/\1/p' "$here/../crates/control/src/lib.rs")"
[ -n "$real" ] || { echo "harness/refuse-probe.sh: the control crate names no FILTER_IDENTIFIER" >&2; exit 2; }
found="$(plutil -extract CFBundleIdentifier raw -o - "$bundle/Contents/Info.plist" 2> /dev/null || true)"
if [ "$found" != "$real" ]; then
	echo "harness/refuse-probe.sh: $bundle is ${found:-of no identifier}, not $real; a probe or another bundle is never embedded" >&2
	exit 1
fi
if strings -a "$bundle/Contents/MacOS/GuardFilter" 2> /dev/null | grep -q 'probe flow'; then
	echo "harness/refuse-probe.sh: $bundle holds a probe's log line; a probe is never embedded" >&2
	exit 1
fi
