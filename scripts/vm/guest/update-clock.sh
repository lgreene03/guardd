#!/bin/sh
# Runs inside the guest as admin. Helpers for upgrade-check.sh's check of the
# clock record. Benign: nothing is installed, and the keys are TEST keys made
# here.
#
#   fixture DIR       in DIR, a guard built with a TEST root key (crates/guard
#                     /src/update/mod.rs), a key list signed by a TEST root key,
#                     and a release of a stand-in payload signed by a TEST
#                     release key, due to expire 14 days on. Prints "expires
#                     UNIX".
#   verify DIR MARK   guard update verify over that release, as root, with the
#                     clock record at MARK; with --no-record after MARK, with
#                     none, so that the system clock alone judges. The words go
#                     to standard error, the outcome as JSON to standard output.
#
# GUARD_VM_REPO names the checkout to build from (the guest's own by default)
# and GUARD_VM_SUDO what runs verify as root: empty to try the parts that need
# no root on another machine.
set -eu
new="${GUARD_VM_REPO:-/Users/admin/guard}"
run_as_root="${GUARD_VM_SUDO-sudo}"

case "${1:?fixture or verify}" in
fixture)
	dir="${2:?fixture DIR}"
	[ ! -f "$HOME/.cargo/env" ] || . "$HOME/.cargo/env"
	rm -rf "$dir"
	mkdir -p "$dir"
	cd "$dir"
	hex() { od -An -v -tx1 | tr -d ' \n'; }
	point() { openssl pkey -in "$1" -pubout -outform DER | tail -c 65 | hex; }
	key_id() { openssl pkey -in "$1" -pubout -outform DER | tail -c 65 | shasum -a 256 | cut -c 1-64; }
	for k in root release; do
		openssl ecparam -name prime256v1 -genkey -noout -out "$k.pem"
	done
	root_point="$(point root.pem)"
	(cd "$new" && GUARD_UPDATE_TEST_ROOT_KEY="$root_point" cargo build -q -p guard --target-dir "$dir/target")
	cp "$dir/target/debug/guard" "$dir/guard"
	now="$(date +%s)"
	printf '{\n  "type": "guard-key-list",\n  "format": 1,\n  "product": "guard",\n  "sequence": 1,\n  "root": "%s",\n  "release_keys": ["%s"],\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
		"$root_point" "$(point release.pem)" "$now" "$((now + 400 * 86400))" > keys.json
	openssl dgst -sha256 -sign root.pem -out keys.der keys.json
	printf '{"signatures": [{"key": "%s", "sig": "%s"}]}\n' "$(key_id root.pem)" "$(hex < keys.der)" > keys.json.sig
	# A stand-in payload, laid out as make-payload.sh lays one out.
	mkdir -p payload/bin payload/Guard.app/Contents
	echo "a stand-in program" > payload/bin/guard
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>LSMinimumSystemVersion</key><string>14.0</string></dict></plist>\n' > payload/Guard.app/Contents/Info.plist
	echo "0.0.1+clock" > payload/VERSION
	(cd payload && find . -type f | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done) > payload/SHA256SUMS
	sh "$new/scripts/sign-manifest.sh" payload release.pem 1 stable release | sed -n 's/^It expires at unix time \([0-9]*\)\.$/expires \1/p'
	;;
verify)
	dir="${2:?verify DIR MARK}"
	mark="${3:?verify DIR MARK}"
	no_record="${4:-}"
	set -- --keys "$dir/keys.json" --manifest "$dir/release/manifest.json" --archive "$(ls "$dir"/release/*.tar.gz)" \
		--channel stable --installed-release 0 --installed-keys 0 --json
	[ "$no_record" = --no-record ] || set -- "$@" --clock-mark "$mark"
	# shellcheck disable=SC2086
	$run_as_root "$dir/guard" update verify "$@"
	;;
*)
	echo "fixture or verify" >&2
	exit 2
	;;
esac
