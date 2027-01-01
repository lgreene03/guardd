#!/bin/sh
# Build Guard and put what guard-setup installs into OUT:
#   OUT/guardd.app        the daemon, in a bundle that can hold a provisioning
#                         profile, signed ad hoc with the Endpoint Security
#                         entitlement
#   OUT/bin/guard         the developer's command, notifier and hook
#   OUT/bin/guard-probe   the self-test's probe
#   OUT/bin/guard-launch  starts an agent with credential variables removed
#   OUT/bin/guard-setup   the installer and uninstaller
#   OUT/bin/guard-ssh-agent  Guard's SSH agent proxy, built as
#                         guard-ssh-agent-mac, since linux-client's proxy
#                         has the name in the workspace
#   OUT/bin/guard-analyse  the analyser, guard-setup's --analyse
#   OUT/bin/guard-broker  the credential broker's daemon, guard-setup's --broker
#   OUT/bin/guard-cred    the helper git and AWS tools run, with it
#   OUT/Guard.app        the menu bar app, signed ad hoc (app/build.sh)
#   OUT/THIRD-PARTY-NOTICES, OUT/LICENSE-MIT, OUT/LICENSE-APACHE
#                         the notices and licences of what is above
#   OUT/VERSION           the workspace version and a hash of the programs
#   OUT/TOOLCHAIN         the Rust, Swift, linker and SDK versions used
#   OUT/SHA256SUMS        every other file's SHA-256; guard-setup refuses a
#                         payload that does not match it. Its own SHA-256,
#                         printed last, is what guard-setup --expect-sums takes
# Run from the repository root on a Mac with Rust and the Command Line Tools.
# Until Apple grants the entitlement, a payload runs only where System
# Integrity Protection is off.
#
# The build is reproducible: built from any folder by anyone with the same
# TOOLCHAIN, every file matches SHA256SUMS (scripts/repro-check.sh shows it).
# rustc writes the absolute path of each crates.io dependency's source into
# the program for its panic messages, which would name the builder's home
# folder, so the Cargo home is mapped to /cargo.
#
# Its checks refuse what would change the programs through the environment,
# Cargo's configuration or rustup's choice. PATH is set to /usr/bin:/bin, so
# a folder first on it cannot supply the linker rustc runs, nm or any other
# tool. They do not see edited crate sources in the Cargo home, a target
# folder an earlier build left, the toolchain's files under RUSTUP_HOME, or
# DEVELOPER_DIR and SDKROOT, which the compiler driver honours: a second
# builder on another machine, whose payload must match SHA256SUMS, is what
# catches those.
# Usage: packaging/make-payload.sh OUT

# The system's own tools, by name, for everything below, the linker rustc
# runs and the nm that looks for debugging symbols among them. Set here, so
# that a test reading this script as a library has it too.
PATH=/usr/bin:/bin
export PATH

# payload_toolchain: from the folder the build runs in, refuses whatever
# would change the programs unseen, and sets toolchain to the folder of the
# toolchain rust-toolchain.toml pins and cargo_home to the Cargo home.
payload_toolchain() {
	# Refused, as the Linux build refuses them: flags, the compiler, a
	# wrapper, the linker, a profile, a toolchain other than the pinned one.
	for v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER RUSTUP_TOOLCHAIN; do
		eval "v_set=\${$v+set}"
		[ -z "$v_set" ] || { echo "make-payload.sh: $v is set in the environment, which would change the programs unseen; unset it" >&2; exit 1; }
	done
	set_vars="$(env | sed -n -E 's/^(RUSTC[A-Za-z0-9_]*|CARGO_PROFILE_RELEASE_[A-Za-z0-9_]*|CARGO_TARGET_[A-Za-z0-9_]+_(LINKER|RUSTFLAGS))=.*/\1/p' | tr '\n' ' ')"
	[ -z "$set_vars" ] || { echo "make-payload.sh: ${set_vars}set in the environment, which would change the programs unseen; unset it" >&2; exit 1; }
	cargo_home="${CARGO_HOME:-$HOME/.cargo}"
	# No Cargo configuration file at all, in the tree, any folder above it
	# or the Cargo home: one can change the build in more ways than any
	# reading of it would catch.
	tree="$(pwd -P)"
	cc_dir="$tree"
	while :; do
		no_config "$cc_dir/.cargo/config.toml"
		no_config "$cc_dir/.cargo/config"
		[ "$cc_dir" != / ] || break
		cc_dir="$(dirname "$cc_dir")"
	done
	no_config "$cargo_home/config.toml"
	no_config "$cargo_home/config"
	# The toolchain rust-toolchain.toml pins, run by its own path in
	# rustup's toolchains folder, so that no rustup override picks another,
	# and no rustup override for the tree or a folder above it. RUSTUP_HOME
	# still says where that folder is.
	channel="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)"
	case "$(uname -m)" in arm64 | aarch64) arch=aarch64 ;; *) arch="$(uname -m)" ;; esac
	rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
	toolchain="$rustup_home/toolchains/$channel-$arch-apple-darwin"
	[ -n "$channel" ] && [ -x "$toolchain/bin/cargo" ] && [ -x "$toolchain/bin/rustc" ] \
		|| { echo "make-payload.sh: the toolchain rust-toolchain.toml pins, ${channel:-none}, is not at $toolchain" >&2; exit 1; }
	if [ -f "$rustup_home/settings.toml" ]; then
		sed -n '/^\[overrides\]/,/^\[/p' "$rustup_home/settings.toml" | sed -n 's/^"\(.*\)" *=.*/\1/p' | while IFS= read -r o; do
			case "$tree/" in
			"${o%/}"/*) echo "make-payload.sh: rustup overrides the toolchain for $o; remove it with rustup override unset --path '$o'" >&2; exit 1 ;;
			esac
		done || exit 1
	fi
}

no_config() {
	[ ! -e "$1" ] && [ ! -L "$1" ] || { echo "make-payload.sh: Cargo would read $1; a release is built with no Cargo configuration, so move it aside" >&2; exit 1; }
}

# payload_cargo ARGS...: the pinned toolchain's cargo, run with ARGS as the
# payload is built: with that toolchain's rustc, the Cargo home mapped to
# /cargo (one flag, so a path with a space survives), and the toolchain's
# own lib folder searched first for every library the build's programs
# load. Run by path, nothing else puts it there, and rustc's strip tool
# then looks for libLLVM.dylib in the target folder, ~/lib and
# /usr/local/lib, where anything there is loaded into it, and, with none
# there, leaves the program unstripped with only a warning; that warning
# fails the build.
payload_cargo() {
	pc_err="$(mktemp "${TMPDIR:-/tmp}/guard-payload-cargo.XXXXXX")" || return 1
	pc_rc=0
	DYLD_LIBRARY_PATH="$toolchain/lib" CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo" RUSTC="$toolchain/bin/rustc" \
		"$toolchain/bin/cargo" "$@" 2> "$pc_err" || pc_rc=$?
	cat "$pc_err" >&2
	if grep -q "stripping debug info" "$pc_err"; then
		echo "make-payload.sh: rustc could not strip a program, in this build or an earlier one whose warning cargo repeats, so it would ship with its debugging information; nothing was made (for an earlier build's, build into a new target folder)" >&2
		pc_rc=1
	fi
	rm -f "$pc_err"
	return "$pc_rc"
}

# payload_stripped PROGRAM: whether PROGRAM carries no debugging symbols, as
# rustc leaves a release program it has stripped.
payload_stripped() {
	ps_syms="$(/usr/bin/nm -a "$1")" || return 1
	[ -z "$(printf '%s\n' "$ps_syms" | awk '$2 == "-" { print; exit }')" ]
}

# payload_daemon PROGRAM OUT VERSION: PROGRAM as OUT/guardd.app, signed ad hoc
# with the Endpoint Security entitlement, under the identifier in its
# Info.plist, which is the same in both of an install's slots. Run from the
# repository root.
payload_daemon() {
	pd_app="$2/guardd.app"
	mkdir -p "$pd_app/Contents/MacOS" || return 1
	sed "s/@VERSION@/$3/" crates/es-client/guardd-Info.plist > "$pd_app/Contents/Info.plist" || return 1
	plutil -lint "$pd_app/Contents/Info.plist" > /dev/null || return 1
	cp "$1" "$pd_app/Contents/MacOS/guardd" || return 1
	chmod 755 "$pd_app/Contents/MacOS/guardd" || return 1
	codesign --force --sign - --entitlements crates/es-client/guardd.entitlements "$pd_app" || return 1
	codesign --verify --strict "$pd_app"
}

# The licences and notices a payload carries, beside its programs.
LICENCES="THIRD-PARTY-NOTICES LICENSE-MIT LICENSE-APACHE"

# payload_out_ok OUT: OUT is emptied first, so it must be new, empty or an
# earlier payload. Leaves the shell if it is anything else.
payload_out_ok() {
	[ -e "$1" ] || [ -L "$1" ] || return 0
	[ -d "$1" ] && [ ! -L "$1" ] || { echo "make-payload.sh: $1 is not a folder" >&2; exit 1; }
	for po_f in "$1"/* "$1"/.[!.]*; do
		[ -e "$po_f" ] || [ -L "$po_f" ] || continue
		case " bin guardd.app Guard.app VERSION TOOLCHAIN SHA256SUMS .DS_Store $LICENCES " in
		*" ${po_f##*/} "*) ;;
		*) echo "make-payload.sh: $1 holds ${po_f##*/}, so it is not a payload; give a new or empty folder" >&2; exit 1 ;;
		esac
	done
}

# payload_sums OUT: a line for every file of OUT but SHA256SUMS itself, sorted
# bytewise, so the same files always give the same list.
payload_sums() {
	(cd "$1" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
		shasum -a 256 "$f"
	done)
}

# Read as a library by packaging/test-make-payload.sh, with
# GUARD_PAYLOAD_LIB=1: nothing is run. Run as a program under its own name,
# or with any other value, it stops and fails, saying so.
if [ -n "${GUARD_PAYLOAD_LIB:-}" ]; then
	if [ "${0##*/}" != make-payload.sh ] && [ "$GUARD_PAYLOAD_LIB" = 1 ]; then
		return 0 2> /dev/null
	fi
	echo "make-payload.sh: GUARD_PAYLOAD_LIB is set, which is only for its host test's reading of this script as a library, so nothing was done; unset it" >&2
	exit 1
fi

set -eu
out="${1:?usage: make-payload.sh OUT}"
[ -f packaging/make-payload.sh ] || { echo "make-payload.sh: run from the repository root" >&2; exit 1; }
# With this set, guard would trust a test root key for updates
# (crates/guard/src/update/mod.rs); no payload carries one.
[ -z "${GUARD_UPDATE_TEST_ROOT_KEY:-}" ] || { echo "make-payload.sh: GUARD_UPDATE_TEST_ROOT_KEY is set; a payload never carries a test root key" >&2; exit 1; }
payload_out_ok "$out"
payload_toolchain
# Built from Cargo.lock as committed, into the folder the programs are
# copied from, whatever CARGO_TARGET_DIR or Cargo's configuration says.
target="${CARGO_TARGET_DIR:-target}"
json="$(mktemp "${TMPDIR:-/tmp}/guard-payload-build.XXXXXX")"
trap 'rm -f "$json"' EXIT
payload_cargo build --locked --release -q --target-dir "$target" --message-format=json-render-diagnostics \
	-p es-client -p guard -p launcher -p ssh-agent -p analyse -p broker -p guard-cred > "$json"
# Each program is the one cargo's own output names, which must be
# TARGET/release/NAME: a build target set in Cargo's configuration or
# environment puts the build elsewhere, where an earlier one's copy would
# be taken unseen. And it is stripped: one an earlier build could not
# strip, which cargo keeps as built, is refused.
for p in guardd guard guard-probe guard-launch guard-analyse guard-broker guard-cred guard-ssh-agent-mac; do
	b="$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"'"$p"'"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$json" | tail -n 1)"
	if [ -z "$b" ] || [ ! -x "$b" ] || [ ! "$b" -ef "$target/release/$p" ]; then
		echo "make-payload.sh: cargo's output names $p at ${b:-no path}, not $target/release/$p" >&2
		exit 1
	fi
	payload_stripped "$b" || { echo "make-payload.sh: $b carries debugging information, so an earlier build could not strip it; build into a new target folder" >&2; exit 1; }
done
rm -rf "$out"
mkdir -p "$out/bin"
for p in guard guard-probe guard-launch guard-analyse guard-broker guard-cred; do
	cp "$target/release/$p" "$out/bin/$p"
done
cp "$target/release/guard-ssh-agent-mac" "$out/bin/guard-ssh-agent"
cp packaging/guard-setup.sh "$out/bin/guard-setup"
chmod 755 "$out/bin/"*
# shellcheck disable=SC2086
cp $LICENCES "$out/"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
payload_daemon "$target/release/guardd" "$out" "$version"
# The hardened runtime, so the kernel refuses DYLD_INSERT_LIBRARIES and the
# rest of dyld's own loading variables against this one process, even ad
# hoc signed: a session that runs guard-probe itself cannot load its own
# code into it this way (the probing tripwire's own exemption also checks
# for a DYLD_ variable, defence in depth, never relying on this alone).
codesign --force --sign - --options runtime "$out/bin/guard-probe"
# guard itself needs the same: without it, a session could inject code into
# its own copy of guard, then have that injected guard exec the probe as
# one of guard's own children, satisfying the probing tripwire's own check
# that the probe's root was exec'd by Guard's CLI image, since the kernel's
# own loader only ever refuses DYLD_ variables against a hardened-runtime
# process, never a plain ad hoc one.
codesign --force --sign - --options runtime "$out/bin/guard"
# The same for the broker's two: guard-broker, a root daemon, reads the
# sealed store and its key, and it answers guard-cred by a code directory
# hash that code loaded into it would not change. guard-setup reads each
# one's hash from these signatures.
codesign --force --sign - --options runtime "$out/bin/guard-broker"
codesign --force --sign - --options runtime "$out/bin/guard-cred"
sh app/build.sh "$(cd "$out" && pwd)" > /dev/null
hash="$(cd "$out" && shasum -a 256 guardd.app/Contents/MacOS/guardd bin/guard bin/guard-probe bin/guard-launch bin/guard-setup bin/guard-ssh-agent bin/guard-analyse bin/guard-broker bin/guard-cred Guard.app/Contents/MacOS/Guard | shasum -a 256 | cut -c 1-12)"
echo "$version+$hash" > "$out/VERSION"
{
	"$toolchain/bin/rustc" --version
	"$toolchain/bin/cargo" --version
	swiftc --version 2>&1 | head -n 1
	ld -v 2>&1 | head -n 1
	echo "macOS SDK $(xcrun --show-sdk-version)"
} > "$out/TOOLCHAIN"
# Last, so it covers VERSION and TOOLCHAIN too.
payload_sums "$out" > "$out/SHA256SUMS"
echo "payload $(cat "$out/VERSION") in $out"
# Given to guard-setup install --expect-sums through some other channel than
# the payload folder, it checks where the payload came from.
echo "SHA-256 of SHA256SUMS: $(shasum -a 256 "$out/SHA256SUMS" | cut -c 1-64)"
