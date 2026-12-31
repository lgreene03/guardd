#!/bin/sh
# Writes and signs a release manifest, the format `guard update verify`
# checks (crates/guard/src/update/format.rs). It archives PAYLOAD, then
# writes into OUT:
#   guard-VERSION.tar.gz   the payload, as the archive to download
#   manifest.json          the product, channel, sequence, version, the
#                          archive's SHA-256 and length, SHA256SUMS's SHA-256,
#                          the lowest macOS, and when it was signed and
#                          expires (14 days on, a proposal)
#   manifest.json.sig      its signature by the release key in KEY
# KEY is a P-256 private key in a PEM file. openssl signs the manifest's
# exact bytes with ECDSA over SHA-256, in the DER form of X9.62, which the
# Security framework's kSecKeyAlgorithmECDSASignatureMessageX962SHA256
# takes; a host test in crates/guard/src/update/crypto.rs shows it. The key
# scheme is not decided yet, so only TEST keys are used.
# scripts/release.sh runs this after its other checks, and only on a clean
# tree; run alone, it checks nothing about the tree.
# Usage: scripts/sign-manifest.sh PAYLOAD KEY SEQUENCE CHANNEL OUT
#   SEQUENCE is the release's, above every earlier one on any channel.
#   OUT must be new or empty.
set -eu
usage="usage: scripts/sign-manifest.sh PAYLOAD KEY SEQUENCE CHANNEL OUT"
[ "$#" -eq 5 ] || { echo "$usage" >&2; exit 1; }
payload="$1" key="$2" sequence="$3" channel="$4" out="$5"
die() {
	echo "sign-manifest.sh: $*; nothing was signed" >&2
	exit 1
}
command -v openssl > /dev/null || die "openssl is not on PATH"
[ -f "$payload/SHA256SUMS" ] && [ -f "$payload/VERSION" ] || die "$payload is not a payload: it has no SHA256SUMS or VERSION"
[ -f "$key" ] && [ -r "$key" ] || die "$key is not a readable key file"
case "$sequence" in '' | 0* | *[!0-9]*) die "the sequence must be a whole number above 0, without leading zeros" ;; esac
[ "${#sequence}" -le 18 ] || die "the sequence is too long"
case "$channel" in '' | *[!a-z0-9-]*) die "a channel's name is lowercase letters, digits and hyphens" ;; esac
if [ -e "$out" ] || [ -L "$out" ]; then
	[ -d "$out" ] && [ ! -L "$out" ] && [ -z "$(ls -A "$out")" ] || die "$out must be new or empty"
fi

# A P-256 public key's DER form is this fixed prefix, then its 65-byte X9.63
# point; the key id is the SHA-256 of the point.
spki="$(openssl pkey -in "$key" -pubout -outform DER | od -An -v -tx1 | tr -d ' \n')" || die "openssl could not read $key"
case "$spki" in
3059301306072a8648ce3d020106082a8648ce3d03010703420004*) ;;
*) die "$key is not a P-256 private key" ;;
esac
[ "${#spki}" -eq 182 ] || die "$key is not a P-256 private key"
key_id="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 65 | shasum -a 256 | cut -c 1-64)"

version="$(cat "$payload/VERSION")"
case "$version" in '' | *[!0-9A-Za-z.+-]*) die "VERSION holds $version, not a version" ;; esac
plist="$payload/Guard.app/Contents/Info.plist"
minimum="$(plutil -extract LSMinimumSystemVersion raw -o - "$plist" 2> /dev/null)" || die "$plist names no LSMinimumSystemVersion"
case "$minimum" in '' | .* | *. | *..* | *[!0-9.]*) die "LSMinimumSystemVersion is $minimum, not a version" ;; esac

mkdir -p "$out"
archive="$out/guard-$version.tar.gz"
# One payload always gives one archive: its entries in byte order, each
# root's and dated 1 January 2000, with no extended attributes, ACLs, file
# flags or AppleDouble files, as ustar, compressed with no name or time in
# the gzip header. Archived from a copy, so PAYLOAD keeps its own times.
work="$(mktemp -d "${TMPDIR:-/tmp}/guard-archive.XXXXXX")" || die "could not make a folder to archive in"
trap 'rm -rf "$work"' EXIT
mkdir "$work/payload"
cp -R -p "$payload/." "$work/payload/" || die "could not copy $payload to archive it"
TZ=UTC0 find "$work/payload" -exec touch -h -t 200001010000 {} + || die "could not date the copy of $payload"
(cd "$work/payload" && find . | LC_ALL=C sort) > "$work/list" || die "could not list $payload"
COPYFILE_DISABLE=1 tar -c -f "$work/archive.tar" -C "$work/payload" -n -T "$work/list" --format ustar \
	--uid 0 --gid 0 --uname root --gname wheel --no-xattrs --no-acls --no-fflags || die "tar could not archive $payload"
gzip -n -c "$work/archive.tar" > "$archive" || die "gzip could not compress the archive of $payload"
archive_sha="$(shasum -a 256 "$archive" | cut -c 1-64)"
archive_bytes="$(wc -c < "$archive" | tr -d ' ')"
sums_sha="$(shasum -a 256 "$payload/SHA256SUMS" | cut -c 1-64)"
signed="$(date +%s)"
expires=$((signed + 14 * 86400))

manifest="$out/manifest.json"
printf '{\n  "type": "guard-release-manifest",\n  "format": 1,\n  "product": "guard",\n  "channel": "%s",\n  "sequence": %s,\n  "version": "%s",\n  "archive_sha256": "%s",\n  "archive_bytes": %s,\n  "sums_sha256": "%s",\n  "minimum_macos": "%s",\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$channel" "$sequence" "$version" "$archive_sha" "$archive_bytes" "$sums_sha" "$minimum" "$signed" "$expires" > "$manifest"

# Sign the exact bytes, then check the signature with the public key before
# it is written out.
der="$out/.manifest.der"
pub="$out/.release-key.pub.pem"
trap 'rm -rf "$work"; rm -f "$der" "$pub"' EXIT
openssl dgst -sha256 -sign "$key" -out "$der" "$manifest" || die "openssl could not sign"
openssl pkey -in "$key" -pubout -out "$pub"
openssl dgst -sha256 -verify "$pub" -signature "$der" "$manifest" > /dev/null || die "the signature openssl made does not verify"
sig="$(od -An -v -tx1 "$der" | tr -d ' \n')"
printf '{"signatures": [{"key": "%s", "sig": "%s"}]}\n' "$key_id" "$sig" > "$manifest.sig"
rm -f "$der" "$pub"

echo "Release $sequence, guard $version, on the $channel channel: signed by release key $key_id."
echo "  $manifest"
echo "  $manifest.sig"
echo "  $archive ($archive_bytes bytes, SHA-256 $archive_sha)"
echo "It expires at unix time $expires."
