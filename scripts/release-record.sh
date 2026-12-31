#!/bin/sh
# Writes a release's record beside its manifest, and signs it: what was built,
# from what. For the people who verify a release; `guard update` does not
# read it, since the manifest's format refuses a field it does not know, and a
# new field there is a change of the format and of the key scheme.
#
#   release-record.sh OUT PAYLOAD KEY EVIDENCE
#
# OUT holds the manifest scripts/sign-manifest.sh wrote; PAYLOAD is the folder
# it archived, for its TOOLCHAIN; KEY is the release key, the one that signed
# the manifest; EVIDENCE is the file scripts/release-evidence.sh wrote. Run it
# from the repository root, on the commit released. It writes
#
#   OUT/release-record.json       the commit and its tree, the SHA-256 of
#                                 Cargo.lock as that commit holds it, the
#                                 compiler's TOOLCHAIN text, the manifest's
#                                 version, sums_sha256 and archive_sha256, the
#                                 SHA-256 of the evidence file, and every
#                                 package of Cargo.lock, a software bill of
#                                 materials of name, version, source and
#                                 checksum, sorted, a path package with a
#                                 null source and checksum
#   OUT/release-record.json.sig   a signature by KEY over its exact bytes, in
#                                 the form manifest.json.sig has
#
# The same inputs give the same bytes: nothing in it is a time, a path or a
# machine. Cargo.lock is read with awk, so no tool is added to the build.
set -eu
usage="usage: scripts/release-record.sh OUT PAYLOAD KEY EVIDENCE"
[ "$#" -eq 4 ] || { echo "$usage" >&2; exit 1; }
out="$1" payload="$2" key="$3" evidence="$4"
die() {
	echo "release-record.sh: $*; nothing was signed" >&2
	exit 1
}
command -v openssl > /dev/null || die "openssl is not on PATH"
[ -f "$out/manifest.json" ] || die "$out holds no manifest.json"
[ -f "$payload/TOOLCHAIN" ] || die "$payload holds no TOOLCHAIN"
[ -f "$key" ] && [ -r "$key" ] || die "$key is not a readable key file"
[ -f "$evidence" ] || die "$evidence is not a file"
[ ! -e "$out/release-record.json" ] || die "$out holds a release-record.json already"
git rev-parse --verify HEAD > /dev/null 2>&1 || die "this is no git repository with a commit"
lock="$(git show HEAD:Cargo.lock 2> /dev/null)" || die "HEAD has no Cargo.lock"

sha256() { shasum -a 256 | cut -c 1-64; }
field() { sed -n "s/^  \"$1\": \"\\([^\"]*\\)\",*\$/\\1/p" "$out/manifest.json"; }
commit="$(git rev-parse HEAD)"
tree="$(git rev-parse 'HEAD^{tree}')"
lock_sha="$(printf '%s\n' "$lock" | sha256)"
version="$(field version)"
archive_sha="$(field archive_sha256)"
sums_sha="$(field sums_sha256)"
[ -n "$version" ] && [ -n "$archive_sha" ] && [ -n "$sums_sha" ] || die "the manifest names no version, archive hash or SHA256SUMS hash"
evidence_sha="$(sha256 < "$evidence")"

# The text of TOOLCHAIN as JSON holds it: a backslash, a quote, a tab and a
# line feed escaped, any other byte but a printable ASCII one refused.
if tr -d '\n\t' < "$payload/TOOLCHAIN" | LC_ALL=C grep -q '[^ -~]'; then
	die "TOOLCHAIN holds a byte that is not printable ASCII, a tab or a line feed"
fi
tab="$(printf '\t')"
toolchain="$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$tab/\\\\t/g" "$payload/TOOLCHAIN" | awk 'BEGIN { ORS = "" } { print $0 "\\n" }')"

# Every package of Cargo.lock: name, version, source and checksum.
packages="$(printf '%s\n' "$lock" | awk '
	function flush() { if (name != "") printf "%s\t%s\t%s\t%s\n", name, version, source, checksum; name = ""; version = ""; source = ""; checksum = "" }
	/^\[\[package\]\]/ { flush(); next }
	/^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/"$/, "", name); next }
	/^version = "/ { version = $0; sub(/^version = "/, "", version); sub(/"$/, "", version); next }
	/^source = "/ { source = $0; sub(/^source = "/, "", source); sub(/"$/, "", source); next }
	/^checksum = "/ { checksum = $0; sub(/^checksum = "/, "", checksum); sub(/"$/, "", checksum); next }
	END { flush() }
' | LC_ALL=C sort)" || die "Cargo.lock could not be read"
[ -n "$packages" ] || die "Cargo.lock names no package"
if printf '%s\n' "$packages" | LC_ALL=C grep -q '["\\]'; then
	die "Cargo.lock holds a quote or a backslash in a package's fields, which this does not write"
fi
deps="$(printf '%s\n' "$packages" | awk -F '\t' '
	function str(s) { return s == "" ? "null" : "\"" s "\"" }
	{ printf "%s    {\"name\": \"%s\", \"version\": \"%s\", \"source\": %s, \"checksum\": %s}", (NR > 1 ? ",\n" : ""), $1, $2, str($3), str($4) }
	END { printf "\n" }')"

record="$out/release-record.json"
{
	printf '{\n'
	printf '  "type": "guard-release-record",\n'
	printf '  "format": 1,\n'
	printf '  "version": "%s",\n' "$version"
	printf '  "commit": "%s",\n' "$commit"
	printf '  "tree": "%s",\n' "$tree"
	printf '  "cargo_lock_sha256": "%s",\n' "$lock_sha"
	printf '  "toolchain": "%s",\n' "$toolchain"
	printf '  "sums_sha256": "%s",\n' "$sums_sha"
	printf '  "archive_sha256": "%s",\n' "$archive_sha"
	printf '  "evidence_sha256": "%s",\n' "$evidence_sha"
	printf '  "dependencies": [\n%s\n  ]\n' "$deps"
	printf '}\n'
} > "$record"

# Signed as the manifest is, over the exact bytes, and checked before it is
# written out.
spki="$(openssl pkey -in "$key" -pubout -outform DER | od -An -v -tx1 | tr -d ' \n')" || die "openssl could not read $key"
case "$spki" in
3059301306072a8648ce3d020106082a8648ce3d03010703420004*) ;;
*) rm -f "$record"; die "$key is not a P-256 private key" ;;
esac
key_id="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 65 | sha256)"
der="$out/.record.der"
pub="$out/.record-key.pub.pem"
trap 'rm -f "$der" "$pub"' EXIT
openssl dgst -sha256 -sign "$key" -out "$der" "$record" || { rm -f "$record"; die "openssl could not sign"; }
openssl pkey -in "$key" -pubout -out "$pub"
openssl dgst -sha256 -verify "$pub" -signature "$der" "$record" > /dev/null || { rm -f "$record"; die "the signature openssl made does not verify"; }
printf '{"signatures": [{"key": "%s", "sig": "%s"}]}\n' "$key_id" "$(od -An -v -tx1 "$der" | tr -d ' \n')" > "$record.sig"
echo "Release record for guard $version, commit $commit: signed by release key $key_id."
echo "  $record"
echo "  $record.sig"
