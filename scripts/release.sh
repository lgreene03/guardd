#!/bin/sh
# Prepares a release on the host: passes the gates of scripts/release-gate.sh
# (the working tree clean, HEAD tagged for the version, the changelog's
# section, the evidence of the full release checks of HEAD's tree, and with
# --sign the sequence above the ledger's), runs the host tests, builds the
# payload twice with scripts/repro-check.sh to show it is reproducible, and
# prints the payload folder and the SHA-256 of its SHA256SUMS, which
# guard-setup install --expect-sums takes. Given --sign, it passes every gate
# before it runs anything, and refuses, naming the gate, signing nothing, if
# one refuses; the evidence gate then also reads the x86_64 run from GitHub
# with gh, so a missing or unreachable gh refuses, and a trial reads nothing
# from GitHub. --sign refuses to run at all while GATE_LEDGER,
# GATE_EVIDENCE_DIR, GATE_EVIDENCE_CHECK or RELEASE_EVIDENCE_AFFECTED is set,
# since each is a test seam that changes what a gate reads. After the other
# checks it reserves the sequence in results/release-ledger.txt, archives the
# payload and writes and signs its release manifest with
# scripts/sign-manifest.sh, then replaces the reserved line with the
# release's own and prints it, to be committed; a signing that fails leaves
# the reserved line, so the sequence is never used again.
# A trial, with no --sign, is never signed. It uploads nothing.
# Usage: scripts/release.sh SCRATCH [--sign KEY --sequence N [--channel NAME]]
#                                     (run from the repository root)
#   SCRATCH is as scripts/repro-check.sh takes it: outside the repository,
#   and new, empty or one it made before. The payload is SCRATCH/out-a, and
#   with --sign the archive, manifest.json and manifest.json.sig are in
#   SCRATCH/release.
#   KEY is the release key, a P-256 private key in a PEM file; N is the
#   release's sequence, above every earlier one on any channel; NAME is the
#   channel, stable unless given. The key scheme is not decided yet,
#   so only TEST keys are used.
# Exit status: 0 for a release; 1 if a check failed, or --sign was given
# and a gate refused, so nothing was signed; 2 if every check passed but a
# gate would have refused, so the run was a trial, not a release.
set -eu
usage="usage: scripts/release.sh SCRATCH [--sign KEY --sequence N [--channel NAME]]"
scratch="${1:?$usage}"
shift
key="" sequence="" channel=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--sign | --sequence | --channel) [ "$#" -ge 2 ] || { echo "$usage" >&2; exit 1; } ;;
	*) echo "$usage" >&2; exit 1 ;;
	esac
	case "$1" in
	--sign) key="$2" ;;
	--sequence) sequence="$2" ;;
	--channel) channel="$2" ;;
	esac
	shift 2
done
if [ -n "$key" ]; then
	[ -n "$sequence" ] || { echo "release.sh: --sign needs --sequence" >&2; exit 1; }
	[ -f "$key" ] && [ -r "$key" ] || { echo "release.sh: $key is not a readable key file" >&2; exit 1; }
	command -v openssl > /dev/null || { echo "release.sh: --sign needs openssl on PATH" >&2; exit 1; }
	case "$key" in /*) ;; *) key="$(pwd)/$key" ;; esac
	channel="${channel:-stable}"
elif [ -n "$sequence$channel" ]; then
	echo "release.sh: --sequence and --channel go with --sign" >&2
	exit 1
fi
# A build with this set trusts a test root key for updates; a release never
# does (crates/guard/src/update/mod.rs).
[ -z "${GUARD_UPDATE_TEST_ROOT_KEY:-}" ] || { echo "release.sh: GUARD_UPDATE_TEST_ROOT_KEY is set; a release never carries a test root key" >&2; exit 1; }
# The seams of the gate's own tests: set, they would change what a gate reads.
if [ -n "$key" ]; then
	seams=""
	for seam in GATE_LEDGER GATE_EVIDENCE_DIR GATE_EVIDENCE_CHECK RELEASE_EVIDENCE_AFFECTED; do
		eval "seam_value=\"\${$seam:-}\""
		[ -z "$seam_value" ] || seams="${seams:+$seams, }$seam"
	done
	[ -z "$seams" ] || { echo "release.sh: --sign refuses to run with $seams set; each is a test variable that changes what a gate reads, and a release is signed with none" >&2; exit 1; }
fi
[ -f packaging/make-payload.sh ] || { echo "release.sh: run from the repository root" >&2; exit 1; }
gates="$(cd "$(dirname "$0")" && pwd)/release-gate.sh"
[ -f "$gates" ] || { echo "release.sh: $gates is not there" >&2; exit 1; }
. "$gates"
command -v cargo > /dev/null || { echo "release.sh: cargo is not on PATH; with Homebrew's rustup, put /opt/homebrew/opt/rustup/bin first" >&2; exit 1; }
src="$(pwd)"
case "$scratch" in /*) ;; *) scratch="$src/$scratch" ;; esac
case "$scratch" in "$src" | "$src"/*) echo "release.sh: SCRATCH must be outside the repository" >&2; exit 1 ;; esac
if [ -d "$scratch" ] && [ -n "$(ls -A "$scratch")" ] && [ ! -f "$scratch/.guard-repro-check" ]; then
	echo "release.sh: $scratch holds files scripts/repro-check.sh did not make; give a new or empty folder" >&2
	exit 1
fi
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
[ -n "$version" ] || { echo "release.sh: no version in Cargo.toml" >&2; exit 1; }
tag="v$version"

step() {
	"$@" || { echo "release.sh: failed: $*" >&2; exit 1; }
}

# replace_line OLD NEW: the first line of the ledger that is OLD becomes NEW.
replace_line() {
	awk -v old="$1" -v new="$2" '$0 == old && !done { print new; done = 1; next } { print }' "$GATE_LEDGER" > "$GATE_LEDGER.new" && grep -q -x -F "$2" "$GATE_LEDGER.new" && mv "$GATE_LEDGER.new" "$GATE_LEDGER" && return 0
	rm -f "$GATE_LEDGER.new"
	return 1
}

echo "1. The gates: the working tree, the tag, the changelog, the evidence and the ledger"
why=""
head="$(git rev-parse HEAD)"
if [ -n "$key" ]; then
	# Before anything is run, and every gate: no test or build is worth
	# running for a release that may not be signed.
	gate_all "$version" "$sequence" "$channel" || {
		echo "release.sh: --sign was given and a gate refused; nothing was signed" >&2
		exit 1
	}
	echo "   clean, on $tag, in the changelog, with its evidence, and sequence $sequence above the ledger's"
else
	why="$(gate_trial "$version")"
	if [ -z "$why" ]; then
		echo "   clean, on $tag, in the changelog, with its evidence"
	else
		echo "   not a release: $why; carrying on as a trial"
	fi
fi

echo "2. The host tests"
# This repository's crates only: never the tests of a dependency, since the
# endpoint-sec crate's own tests create an Endpoint Security client.
step cargo test --workspace --locked --quiet
step cargo clippy --workspace --all-targets --locked --quiet -- -D warnings
step app/test.sh
step packaging/test-setup.sh
step sh packaging/test-make-payload.sh

echo "3. The payload, built twice"
step sh scripts/repro-check.sh "$scratch"

payload="$scratch/out-a"
sums="$(shasum -a 256 "$payload/SHA256SUMS" | cut -c 1-64)"
echo "Payload $(cat "$payload/VERSION") in $payload"
echo "SHA-256 of SHA256SUMS: $sums"
echo "guard-setup install --expect-sums takes it; publish it some other way than beside the payload."
signed=""
if [ -n "$key" ]; then
	echo "4. The signed manifest"
	# Checked again: what is signed must be the commit tested and built, with
	# nothing changed since.
	if [ -n "$(git status --porcelain)" ] || [ "$(git rev-parse HEAD)" != "$head" ]; then
		echo "release.sh: the working tree changed during the run; nothing was signed" >&2
		exit 1
	fi
	# The sequence is taken before it is signed, so that a signing that fails
	# anywhere after this still burns it, and no second release is signed from
	# this tree until the line is committed.
	reserved="$(gate_reserve_line "$channel" "$sequence" "$version" "$head")"
	printf '%s\n' "$reserved" >> "$GATE_LEDGER" || { echo "release.sh: could not reserve the sequence $sequence in $GATE_LEDGER; nothing was signed" >&2; exit 1; }
	echo "   sequence $sequence is reserved in $GATE_LEDGER"
	sh scripts/sign-manifest.sh "$payload" "$key" "$sequence" "$channel" "$scratch/release" || {
		echo "release.sh: failed: sh scripts/sign-manifest.sh; the sequence $sequence stays reserved in $GATE_LEDGER, so that no other archive is signed as it; commit that line, and use a higher sequence next" >&2
		exit 1
	}
	signed="yes"
	line="$(gate_line "$channel" "$sequence" "$version" "$scratch/release/manifest.json" "$head")" || { echo "release.sh: the manifest has no archive hash or signing time to put in the ledger; the sequence $sequence stays reserved there: $reserved" >&2; exit 1; }
	replace_line "$reserved" "$line" || { echo "release.sh: could not put the release's line in $GATE_LEDGER in place of the reserved one; the manifest is signed, so put this line there: $line" >&2; exit 1; }
	echo "5. The ledger: this line is in $GATE_LEDGER in place of the reserved one and is to be committed"
	echo "   $line"
fi
if [ -n "$why" ]; then
	echo "A trial, not a release: $why."
	exit 2
fi
if [ -n "$signed" ]; then
	echo "Release $tag is ready, its manifest signed. Nothing was uploaded."
else
	echo "Release $tag is ready. Nothing was signed or uploaded."
fi
