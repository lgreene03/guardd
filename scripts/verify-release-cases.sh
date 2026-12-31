#!/bin/sh
# Releases, whole and tampered, for the host tests of the two verifiers of a
# release: scripts/verify-release.sh, in shell, and `guard update verify`,
# in Rust. Sourced by scripts/test-verify-release.sh and scripts/update-check.sh
# (which shows both give one answer where their checks overlap), and made
# with TEST keys only, in a folder of the caller's own. It needs openssl,
# bsdtar, plutil and shasum, as scripts/sign-manifest.sh does, so it runs on
# a Mac.
#
#   vr_cases OUT REPO RELEASE-KEY STRANGER-KEY
#
# makes OUT/payload, a stand-in payload, OUT/release.pub.pem, the release
# key's public key, and OUT/cases/NAME for each case: manifest.json,
# manifest.json.sig, guard-0.0.1+test.tar.gz and meta, whose lines say
#
#   shell=accept|refuse    what verify-release.sh is to say
#   rust=accept|refuse     what `guard update verify` is to say; a case the
#                          shell verifier alone refuses changes what only it
#                          judges, a member of the archive, a file's hash,
#                          VERSION or the least macOS, and the Rust one
#                          takes it
#   floor=N                the release sequence already installed
#   sums=FILE              the SHA256SUMS to hand to guard update verify
#   why=WORDS              words the shell verifier's refusal has

vr_hex() { od -An -v -tx1 | tr -d ' \n'; }
vr_sha() { shasum -a 256 | cut -c 1-64; }
vr_key_id() { openssl pkey -in "$1" -pubout -outform DER | tail -c 65 | vr_sha; }

# vr_sign FILE KEY: FILE.sig, a signature by KEY over FILE's exact bytes.
vr_sign() {
	openssl dgst -sha256 -sign "$2" -out "$VR_OUT/sig.der" "$1"
	printf '{"signatures": [{"key": "%s", "sig": "%s"}]}\n' "$(vr_key_id "$2")" "$(vr_hex < "$VR_OUT/sig.der")" > "$1.sig"
}

# vr_meta NAME SHELL RUST FLOOR WHY: what a case is to give.
vr_meta() {
	printf 'shell=%s\nrust=%s\nfloor=%s\nsums=%s\nwhy=%s\n' "$2" "$3" "$4" "$VR_OUT/payload/SHA256SUMS" "$5" > "$VR_OUT/cases/$1/meta"
}

# vr_other CHAR: a hexadecimal digit that is not CHAR.
vr_other() { if [ "$1" = 0 ]; then echo 1; else echo 0; fi; }

# vr_release NAME PAYLOAD: PAYLOAD signed into cases/NAME by sign-manifest.sh.
vr_release() {
	sh "$VR_REPO/scripts/sign-manifest.sh" "$2" "$VR_KEY" 1 stable "$VR_OUT/cases/$1" > /dev/null || {
		echo "vr_release: sign-manifest.sh failed for $1" >&2
		return 1
	}
}

# vr_resign NAME SED...: the manifest of cases/NAME changed by sed, signed
# again by the release key.
vr_resign() {
	vr_case=$1
	shift
	sed "$@" "$VR_OUT/cases/$vr_case/manifest.json" > "$VR_OUT/manifest.new" || return 1
	mv "$VR_OUT/manifest.new" "$VR_OUT/cases/$vr_case/manifest.json"
	vr_sign "$VR_OUT/cases/$vr_case/manifest.json" "$VR_KEY"
}

# vr_field NAME KEY: the number or string a case's manifest has for KEY.
vr_field() { sed -n "s/^  \"$2\": \"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}\$/\1/p" "$VR_OUT/cases/$1/manifest.json"; }

# vr_rearchive NAME ARCHIVE: the case's manifest made to name ARCHIVE, a
# tar.gz, which takes the archive's place, and signed again.
vr_rearchive() {
	cp "$2" "$VR_OUT/cases/$1/guard-0.0.1+test.tar.gz"
	vr_resign "$1" -e "s/^  \"archive_sha256\": \"[0-9a-f]*\"/  \"archive_sha256\": \"$(vr_sha < "$2")\"/" -e "s/^  \"archive_bytes\": [0-9]*/  \"archive_bytes\": $(wc -c < "$2" | tr -d ' ')/"
}

# vr_archive_of PAYLOAD TO [TAR OPTION...]: the archive scripts/sign-manifest.sh
# makes of PAYLOAD, as bsdtar is told to rename a member.
vr_archive_of() {
	vr_payload=$1
	vr_to=$2
	shift 2
	vr_work=$VR_OUT/archive-work
	mkdir -p "$vr_work"
	(cd "$vr_payload" && find . | LC_ALL=C sort) > "$vr_work/list"
	COPYFILE_DISABLE=1 tar -c -f "$vr_work/archive.tar" -C "$vr_payload" -n -T "$vr_work/list" --format ustar \
		--uid 0 --gid 0 --uname root --gname wheel --no-xattrs --no-acls --no-fflags "$@" || return 1
	gzip -n -c "$vr_work/archive.tar" > "$vr_to"
}

vr_cases() {
	VR_OUT=$1
	VR_REPO=$2
	VR_KEY=$3
	vr_stranger=$4
	mkdir -p "$VR_OUT/cases"
	# A stand-in payload, laid out as make-payload.sh lays one out.
	p=$VR_OUT/payload
	mkdir -p "$p/bin" "$p/Guard.app/Contents" "$p/share/doc"
	echo "a stand-in program" > "$p/bin/guard"
	echo "a second program" > "$p/bin/guardd"
	echo "some words, in a name with spaces" > "$p/share/doc/read me.txt"
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n<key>LSMinimumSystemVersion</key>\n<string>14.0</string>\n</dict></plist>\n' > "$p/Guard.app/Contents/Info.plist"
	echo "0.0.1+test" > "$p/VERSION"
	printf 'rustc 1.99.1 (stand-in "test")\nhost: aarch64-apple-darwin\n' > "$p/TOOLCHAIN"
	(cd "$p" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done) > "$p/SHA256SUMS"
	openssl pkey -in "$VR_KEY" -pubout -out "$VR_OUT/release.pub.pem"
	openssl pkey -in "$vr_stranger" -pubout -out "$VR_OUT/stranger.pub.pem"
	archive_name=guard-0.0.1+test.tar.gz

	# The release as it was signed.
	vr_release whole "$p" || return 1
	vr_meta whole accept accept 0 ""

	# Changed after it was signed: the signature fails over its bytes, or the
	# archive is not the one it names.
	for c in manifest-byte signature-byte archive-byte truncated-archive; do
		vr_release "$c" "$p" || return 1
	done
	sed 's/"sequence": 1,/"sequence": 9,/' "$VR_OUT/cases/whole/manifest.json" > "$VR_OUT/cases/manifest-byte/manifest.json"
	sig=$(sed -n 's/.*"sig": "\([0-9a-f]*\)".*/\1/p' "$VR_OUT/cases/signature-byte/manifest.json.sig")
	last=${sig#"${sig%?}"}
	sed "s/$sig/${sig%?}$(vr_other "$last")/" "$VR_OUT/cases/signature-byte/manifest.json.sig" > "$VR_OUT/sig.new"
	mv "$VR_OUT/sig.new" "$VR_OUT/cases/signature-byte/manifest.json.sig"
	printf 'x' >> "$VR_OUT/cases/archive-byte/$archive_name"
	head -c 300 "$VR_OUT/cases/whole/$archive_name" > "$VR_OUT/cases/truncated-archive/$archive_name"
	vr_meta manifest-byte refuse refuse 0 "no signature by the key"
	vr_meta signature-byte refuse refuse 0 "no signature by the key"
	vr_meta archive-byte refuse refuse 0 "the archive is"
	vr_meta truncated-archive refuse refuse 0 "the archive is"

	# Signed again by the release key after a change: the signature is good and
	# what the manifest says is not.
	vr_release wrong-length "$p" || return 1
	len=$(vr_field wrong-length archive_bytes)
	vr_resign wrong-length "s/^  \"archive_bytes\": $len/  \"archive_bytes\": $((len + 1))/"
	vr_meta wrong-length refuse refuse 0 "the archive is"
	vr_release wrong-archive-hash "$p" || return 1
	h=$(vr_field wrong-archive-hash archive_sha256)
	vr_resign wrong-archive-hash "s/$h/$(vr_other "${h%"${h#?}"}")${h#?}/"
	vr_meta wrong-archive-hash refuse refuse 0 "the archive's SHA-256 is not the manifest's"
	vr_release wrong-sums-hash "$p" || return 1
	h=$(vr_field wrong-sums-hash sums_sha256)
	vr_resign wrong-sums-hash "s/$h/$(vr_other "${h%"${h#?}"}")${h#?}/"
	vr_meta wrong-sums-hash refuse refuse 0 "not the manifest's sums_sha256"
	vr_release expired "$p" || return 1
	vr_resign expired 's/^  "signed_unix": [0-9]*/  "signed_unix": 1500000000/;s/^  "expires_unix": [0-9]*/  "expires_unix": 1501209600/'
	vr_meta expired refuse refuse 0 "the manifest expired at"
	vr_release other-channel "$p" || return 1
	vr_resign other-channel 's/"channel": "stable"/"channel": "beta"/'
	vr_meta other-channel refuse refuse 0 "for the channel beta, not stable"
	vr_release other-product "$p" || return 1
	vr_resign other-product 's/"product": "guard"/"product": "other"/'
	vr_meta other-product refuse refuse 0 "of the product other, not guard"
	vr_release unknown-field "$p" || return 1
	vr_resign unknown-field 's/^  "sequence": 1,$/  "sequence": 1,\
  "extra": 1,/'
	vr_meta unknown-field refuse refuse 0 "a field the format does not have"
	vr_release other-format "$p" || return 1
	vr_resign other-format 's/"format": 1,/"format": 2,/'
	vr_meta other-format refuse refuse 0 "is in format 2"
	# A release already installed: the same release, the floor at its sequence.
	vr_release installed "$p" || return 1
	vr_meta installed refuse refuse 1 "not above the floor"
	# Signed by a key that is not the release key.
	vr_release stranger "$p" || return 1
	vr_sign "$VR_OUT/cases/stranger/manifest.json" "$vr_stranger"
	vr_meta stranger refuse refuse 0 "not signed by the key"

	# What only the shell verifier judges: the archive's members, each file's
	# hash, VERSION and the least macOS.
	cp -R -p "$p" "$VR_OUT/p-extra"
	echo "a file nothing names" > "$VR_OUT/p-extra/extra.txt"
	vr_release extra-file "$VR_OUT/p-extra" || return 1
	vr_meta extra-file refuse accept 0 "does not name: extra.txt"
	cp -R -p "$p" "$VR_OUT/p-link"
	ln -s /etc/passwd "$VR_OUT/p-link/bin/link"
	vr_release link-member "$VR_OUT/p-link" || return 1
	vr_meta link-member refuse accept 0 "not a regular file or a folder"
	cp -R -p "$p" "$VR_OUT/p-hash"
	echo "a program changed after SHA256SUMS was made" > "$VR_OUT/p-hash/bin/guardd"
	vr_release file-changed "$VR_OUT/p-hash" || return 1
	vr_meta file-changed refuse accept 0 "the SHA-256 of bin/guardd"
	cp -R -p "$p" "$VR_OUT/p-gone"
	rm "$VR_OUT/p-gone/bin/guardd"
	vr_release file-missing "$VR_OUT/p-gone" || return 1
	vr_meta file-missing refuse accept 0 "names a file the archive does not hold"
	vr_release dotdot-member "$p" || return 1
	vr_archive_of "$p" "$VR_OUT/dotdot.tar.gz" -s '|^./bin/guardd$|../bin/guardd|' || return 1
	vr_rearchive dotdot-member "$VR_OUT/dotdot.tar.gz"
	vr_meta dotdot-member refuse accept 0 "with .. in its name"
	vr_release absolute-member "$p" || return 1
	vr_archive_of "$p" "$VR_OUT/absolute.tar.gz" -P -s '|^./bin/guardd$|/tmp/guardd|' || return 1
	vr_rearchive absolute-member "$VR_OUT/absolute.tar.gz"
	vr_meta absolute-member refuse accept 0 "absolute name"
	vr_release version-differs "$p" || return 1
	vr_resign version-differs 's/"version": "0.0.1+test"/"version": "0.0.9+test"/'
	cp "$VR_OUT/cases/version-differs/$archive_name" "$VR_OUT/cases/version-differs/guard-0.0.9+test.tar.gz"
	vr_meta version-differs refuse accept 0 "VERSION is not the manifest's version"
	vr_release macos-differs "$p" || return 1
	vr_resign macos-differs 's/"minimum_macos": "14.0"/"minimum_macos": "13.0"/'
	vr_meta macos-differs refuse accept 0 "LSMinimumSystemVersion"
}
