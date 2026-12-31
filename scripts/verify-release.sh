#!/bin/sh
# A second verifier of a release, in shell, for someone with openssl and a
# shell and no Guard.
#
#   verify-release.sh DIR PUBKEY.pem [--floor N] [--channel NAME] [--now UNIX]
#
# DIR holds what scripts/sign-manifest.sh writes: manifest.json,
# manifest.json.sig and guard-VERSION.tar.gz. PUBKEY.pem is the release
# key's public key, a P-256 key. It checks, in this order and stopping at the
# first refusal:
#
#   1  the signature, by that key, over the manifest's exact bytes, before
#      the manifest is read as anything;
#   2  its fields: type, format 1, product, channel (NAME where given), a
#      sequence above the floor (0 where none is given), the version, the
#      expiry against now (the clock where none is given), and no field the
#      format does not have, none twice;
#   3  the archive's length and SHA-256, before it is unpacked;
#   4  its members, as ustar: only regular files and folders, no absolute
#      name, no .., no link, device or extension, each header's checksum
#      right, no name twice, and the files exactly SHA256SUMS and the files
#      it names;
#   5  the SHA-256 of the unpacked SHA256SUMS against the manifest's, and
#      every file's hash against it;
#   6  VERSION against the manifest's version, and Info.plist's
#      LSMinimumSystemVersion against minimum_macos;
#   7  where DIR holds a release-record.json, as scripts/release-record.sh
#      writes it, its signature by the same key, its form, its version, SHA256SUMS
#      and archive hashes against the manifest's, its packages in order and its
#      toolchain against the payload's TOOLCHAIN. It does not check the commit,
#      the lock's hash or the evidence's, which a record names and nothing here
#      can read.
#
# What it does not do: it does not check where PUBKEY.pem came from. `guard
# update verify` checks the release key against a key list signed by the
# root key built into guard, and the key list's own sequence and expiry; this
# trusts the key it is given. It does not check Developer ID, notarisation or
# any signature on a program inside the payload, none of which exist yet,
# nor that this Mac's macOS is new enough, nor the clock's record of the
# latest time seen. It reads the signature file and the manifest only in the
# form scripts/sign-manifest.sh writes them, a stricter reading than
# `guard update verify`'s, so a file in another layout is refused here and
# may be taken there. An archive is read by walking it a block at a time with
# od and awk, which is slow for a large one.
#
# Exit status: 0 for a release that passes, 1 for a refusal, 2 for a use that
# is not one of these. No file is changed; it works in a folder of its own,
# removed as it ends.
set -u

# The most the archive may unpack to, in bytes.
MAX_UNPACKED=${VERIFY_RELEASE_MAX_UNPACKED:-1073741824}
# The most a manifest or signature file may be, as the format says.
MAX_FILE=65536

usage() {
	echo "usage: verify-release.sh DIR PUBKEY.pem [--floor N] [--channel NAME] [--now UNIX]" >&2
	exit 2
}
refuse() {
	echo "verify-release: refused: $*" >&2
	exit 1
}

[ $# -ge 2 ] || usage
dir=$1
pub=$2
shift 2
floor=0
channel=""
now=""
while [ $# -gt 0 ]; do
	case $1 in
	--floor | --channel | --now)
		[ $# -ge 2 ] || usage
		case $1 in
		--floor) floor=$2 ;;
		--channel) channel=$2 ;;
		--now) now=$2 ;;
		esac
		shift 2
		;;
	*) usage ;;
	esac
done
case $floor in '' | *[!0-9]* | 0?*) usage ;; esac
[ "${#floor}" -le 18 ] || usage
case $now in *[!0-9]*) usage ;; esac
[ "${#now}" -le 18 ] || usage
[ -n "$now" ] || now=$(date +%s)
case $channel in *[!a-z0-9-]*) usage ;; esac
command -v openssl > /dev/null 2>&1 || refuse "openssl is not on PATH"

sha256_of() {
	if command -v sha256sum > /dev/null 2>&1; then
		sha256sum < "$1" | cut -d ' ' -f 1
	elif command -v shasum > /dev/null 2>&1; then
		shasum -a 256 < "$1" | cut -d ' ' -f 1
	else
		openssl dgst -sha256 < "$1" | sed 's/^.*= *//'
	fi
}
size_of() {
	wc -c < "$1" | tr -d ' '
}
# hex_to_file HEX FILE: the bytes HEX spells, whole, NULs among them.
hex_to_file() {
	hf_escapes=$(awk -v h="$1" 'BEGIN { d = "0123456789abcdef"; for (i = 1; i < length(h); i += 2) printf "\\%03o", (index(d, substr(h, i, 1)) - 1) * 16 + index(d, substr(h, i + 1, 1)) - 1 }')
	# shellcheck disable=SC2059
	printf "$hf_escapes" > "$2"
}

manifest=$dir/manifest.json
sigfile=$dir/manifest.json.sig
[ -f "$manifest" ] || refuse "$manifest is not there"
[ -f "$sigfile" ] || refuse "$sigfile is not there"
[ "$(size_of "$manifest")" -le "$MAX_FILE" ] || refuse "the manifest is larger than $MAX_FILE bytes"
[ "$(size_of "$sigfile")" -le "$MAX_FILE" ] || refuse "the signature file is larger than $MAX_FILE bytes"

work=$(mktemp -d "${TMPDIR:-/tmp}/guard-verify-release.XXXXXX") || refuse "no folder to work in"
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM

# ---- 1. the signature, over the manifest's exact bytes ----------------------

spki=$(openssl pkey -pubin -in "$pub" -outform DER 2> /dev/null | od -An -v -tx1 | tr -d ' \n')
case $spki in
3059301306072a8648ce3d020106082a8648ce3d03010703420004*) ;;
*) refuse "$pub is not a P-256 public key" ;;
esac
[ "${#spki}" -eq 182 ] || refuse "$pub is not a P-256 public key"
key_id=$(openssl pkey -pubin -in "$pub" -outform DER | tail -c 65 | { if command -v sha256sum > /dev/null 2>&1; then sha256sum; else shasum -a 256; fi; } | cut -c 1-64)
openssl pkey -pubin -in "$pub" -out "$work/pub.pem" 2> /dev/null || refuse "$pub could not be read"

# signed_by_key WHAT FILE SIGFILE: FILE is signed by the key given, as SIGFILE
# says, over its exact bytes; a refusal names WHAT.
signed_by_key() {
	sigtext=$(cat "$3")
	printf '%s\n' "$sigtext" | grep -E -q '^\{"signatures": \[(\{"key": "[0-9a-f]{64}", "sig": "[0-9a-f]+"\}(, )?)+\]\}$' || refuse "the signature file of $1 is not in the form scripts/sign-manifest.sh writes"
	mine=$(printf '%s\n' "$sigtext" | grep -o "\"key\": \"$key_id\", \"sig\": \"[0-9a-f]*\"" | sed 's/.*"sig": "\([0-9a-f]*\)"/\1/')
	[ -n "$mine" ] || refuse "$1 is not signed by the key $key_id, the key given"
	good=no
	for hex in $mine; do
		[ $(( ${#hex} % 2 )) -eq 0 ] && [ "${#hex}" -le 160 ] || continue
		hex_to_file "$hex" "$work/sig.der"
		if openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig.der" "$2" > /dev/null 2>&1; then
			good=yes
			break
		fi
	done
	[ "$good" = yes ] || refuse "no signature by the key $key_id verifies over $1's bytes"
}
signed_by_key "the manifest" "$manifest" "$sigfile"

# ---- 2. the manifest's fields -------------------------------------------------

parsed=$(awk '
	BEGIN { w["type"] = "s"; w["format"] = "n"; w["product"] = "s"; w["channel"] = "s"; w["sequence"] = "n"; w["version"] = "s"; w["archive_sha256"] = "s"; w["archive_bytes"] = "n"; w["sums_sha256"] = "s"; w["minimum_macos"] = "s"; w["signed_unix"] = "n"; w["expires_unix"] = "n" }
	function bad(m) { print "BAD " m; exit 1 }
	NR == 1 { if ($0 != "{") bad("the manifest does not begin with {"); next }
	closed { bad("something follows the closing brace") }
	$0 == "}" { closed = 1; if (prev) bad("a comma before the closing brace"); next }
	{
		line = $0
		if (line !~ /^  "[a-z_0-9]+": /) bad("a line that is not one field")
		name = line; sub(/^  "/, "", name); sub(/".*/, "", name)
		val = line; sub(/^  "[a-z_0-9]+": /, "", val)
		comma = (val ~ /,$/); sub(/,$/, "", val)
		if (!(name in w)) bad("a field the format does not have: " name)
		if (seen[name]++) bad("a field named twice: " name)
		if (count > 0 && !prev) bad("a missing comma")
		prev = comma; count++
		if (w[name] == "s") { if (val !~ /^"[^"\\]*"$/) bad(name " is not a plain string"); val = substr(val, 2, length(val) - 2) }
		else if (val !~ /^[0-9]+$/ || length(val) > 18) bad(name " is not a whole number")
		print "F " name " " val
	}
	END { if (!closed) bad("no closing brace"); for (n in w) if (!seen[n]) bad("no field " n) }
' "$manifest") || refuse "the manifest: $(printf '%s\n' "$parsed" | sed -n 's/^BAD //p' | head -n 1)"
field() { printf '%s\n' "$parsed" | sed -n "s/^F $1 //p"; }
m_type=$(field type)
m_format=$(field format)
m_product=$(field product)
m_channel=$(field channel)
m_sequence=$(field sequence)
m_version=$(field version)
m_archive=$(field archive_sha256)
m_bytes=$(field archive_bytes)
m_sums=$(field sums_sha256)
m_macos=$(field minimum_macos)
m_signed=$(field signed_unix)
m_expires=$(field expires_unix)
[ "$m_type" = guard-release-manifest ] || refuse "the manifest is not a guard-release-manifest"
[ "$m_format" = 1 ] || refuse "the manifest is in format $m_format, and this reads format 1"
[ "$m_product" = guard ] || refuse "the manifest is of the product $m_product, not guard"
case $m_channel in '' | *[!a-z0-9-]*) refuse "the manifest's channel is not a name" ;; esac
[ -z "$channel" ] || [ "$m_channel" = "$channel" ] || refuse "the manifest is for the channel $m_channel, not $channel"
case $m_sequence in 0* | '') refuse "the manifest's sequence is not a whole number above 0 without leading zeros" ;; esac
[ "$m_sequence" -gt "$floor" ] || refuse "the manifest's sequence $m_sequence is not above the floor $floor"
case $m_version in '' | *[!0-9A-Za-z.+-]*) refuse "the manifest's version is not a name of letters, digits, dots, plus and minus" ;; esac
[ "${#m_version}" -le 64 ] || refuse "the manifest's version is longer than 64"
case $m_archive in *[!0-9a-f]*) refuse "archive_sha256 is not lowercase hexadecimal" ;; esac
[ "${#m_archive}" -eq 64 ] || refuse "archive_sha256 is not a SHA-256"
case $m_sums in *[!0-9a-f]*) refuse "sums_sha256 is not lowercase hexadecimal" ;; esac
[ "${#m_sums}" -eq 64 ] || refuse "sums_sha256 is not a SHA-256"
printf '%s\n' "$m_macos" | grep -E -q '^[0-9]+(\.[0-9]+)*$' || refuse "minimum_macos is not a version such as 14.0"
[ "$m_expires" -gt "$m_signed" ] || refuse "the manifest expires before it was signed"
[ "$now" -lt "$m_expires" ] || refuse "the manifest expired at $m_expires, and it is $now"

# ---- 3. the archive's length and SHA-256, before it is unpacked ------------------

archive=$dir/guard-$m_version.tar.gz
[ -f "$archive" ] || refuse "$archive is not there"
[ "$(size_of "$archive")" -eq "$m_bytes" ] || refuse "the archive is $(size_of "$archive") bytes, and the manifest says $m_bytes"
[ "$(sha256_of "$archive")" = "$m_archive" ] || refuse "the archive's SHA-256 is not the manifest's"

# ---- 4. its members -----------------------------------------------------------------

gzip -t "$archive" 2> /dev/null || refuse "the archive is not whole gzip data"
gzip -dc "$archive" 2> /dev/null | head -c "$((MAX_UNPACKED + 1))" > "$work/archive.tar"
[ "$(size_of "$work/archive.tar")" -le "$MAX_UNPACKED" ] || refuse "the archive unpacks to more than $MAX_UNPACKED bytes"
od -An -v -tx1 "$work/archive.tar" | awk '
	BEGIN { for (i = 0; i < 256; i++) { h = sprintf("%02x", i); v[h] = i; c[h] = (i >= 32 && i < 127) ? sprintf("%c", i) : "" } zeros = 0; skip = 0; n = 0; blocks = 0 }
	function bad(m) { print "BAD " m; failed = 1; exit 1 }
	function octal(from, to,    s, k, r, d) {
		s = ""
		for (k = from; k <= to; k++) { if (b[k] == "00" || b[k] == "20") { if (s == "") continue; else break } d = c[b[k]]; if (d !~ /^[0-7]$/) return -1; s = s d }
		if (s == "") return 0
		r = 0
		for (k = 1; k <= length(s); k++) r = r * 8 + substr(s, k, 1)
		return r
	}
	function text(from, to,    s, k) {
		s = ""
		for (k = from; k <= to; k++) { if (b[k] == "00") break; if (c[b[k]] == "") return "\001"; s = s c[b[k]] }
		return s
	}
	function allzero(from, to,    k) { for (k = from; k <= to; k++) if (b[k] != "00") return 0; return 1 }
	function block(    sum, k, name, prefix, size, type, chk, nm, parts, np, j) {
		blocks++
		if (ended) { if (!allzero(0, 511)) bad("data after the end of the archive"); return }
		if (skip > 0) { skip--; return }
		if (allzero(0, 511)) { zeros++; if (zeros == 2) ended = 1; return }
		if (zeros > 0) bad("a header after a block of zeros")
		sum = 0
		for (k = 0; k < 512; k++) sum += (k >= 148 && k <= 155) ? 32 : v[b[k]]
		chk = octal(148, 155)
		if (chk < 0 || chk != sum) bad("a header whose checksum is not right")
		if (b[257] != "75" || b[258] != "73" || b[259] != "74" || b[260] != "61" || b[261] != "72" || b[262] != "00" || b[263] != "30" || b[264] != "30") bad("a member that is not in the ustar form")
		type = b[156]
		if (type != "30" && type != "00" && type != "35") bad("a member that is not a regular file or a folder (type " type ")")
		if (!allzero(157, 256)) bad("a member that names a link")
		name = text(0, 99); prefix = text(345, 499)
		if (name == "\001" || prefix == "\001") bad("a member whose name is not printable ASCII")
		if (prefix != "") name = prefix "/" name
		size = octal(124, 135)
		if (size < 0) bad("a member whose size is not octal")
		if (name ~ /^\//) bad("a member with an absolute name")
		np = split(name, parts, "/")
		for (j = 1; j <= np; j++) if (parts[j] == "..") bad("a member with .. in its name")
		sub(/^(\.\/)+/, "", name); sub(/\/+$/, "", name)
		if (name == "." ) name = ""
		if (type == "35") {
			if (size != 0) bad("a folder with a size")
			if (name != "") { if (seen[name]++) bad("a name twice"); print "D " name }
			return
		}
		if (name == "") bad("a file with no name")
		if (seen[name]++) bad("a name twice")
		print "F " name
		skip = int((size + 511) / 512)
	}
	{ for (i = 1; i <= NF; i++) { b[n++] = $i; if (n == 512) { block(); n = 0 } } }
	END { if (failed) exit 1; if (n != 0) { print "BAD an archive that is not whole blocks"; exit 1 } if (!ended) { print "BAD an archive with no end" ; exit 1 } if (skip > 0) { print "BAD an archive cut short in a file"; exit 1 } }
' > "$work/members" || refuse "the archive: $(sed -n 's/^BAD //p' "$work/members" | head -n 1)"

# ---- 5. SHA256SUMS and every file --------------------------------------------------------

mkdir "$work/payload"
tar -xzf "$archive" -C "$work/payload" 2> /dev/null || refuse "the archive could not be unpacked"
[ -f "$work/payload/SHA256SUMS" ] || refuse "the archive holds no SHA256SUMS"
[ "$(sha256_of "$work/payload/SHA256SUMS")" = "$m_sums" ] || refuse "the SHA-256 of SHA256SUMS in the archive is not the manifest's sums_sha256"
awk '
	length($0) > 66 && substr($0, 1, 64) ~ /^[0-9a-f]+$/ && substr($0, 65, 2) == "  " && substr($0, 67, 1) != " " && substr($0, 67, 1) != "/" {
		path = substr($0, 67)
		if (path == "SHA256SUMS" || path ~ /(^|\/)\.\.(\/|$)/ || seen[path]++) { print "BAD " NR; exit 1 }
		next
	}
	{ print "BAD " NR; exit 1 }
' "$work/payload/SHA256SUMS" > "$work/sums-ok" || refuse "SHA256SUMS has a line that is not a hash, two spaces and a relative name that is not itself or a repeat, at line $(sed -n 's/^BAD //p' "$work/sums-ok" | head -n 1)"
sed -n 's/^F //p' "$work/members" | LC_ALL=C sort > "$work/files-in-archive"
{ sed 's/^[0-9a-f]\{64\}  //' "$work/payload/SHA256SUMS"; echo SHA256SUMS; } | LC_ALL=C sort > "$work/files-named"
if ! cmp -s "$work/files-in-archive" "$work/files-named"; then
	extra=$(LC_ALL=C comm -23 "$work/files-in-archive" "$work/files-named" | head -n 1)
	missing=$(LC_ALL=C comm -13 "$work/files-in-archive" "$work/files-named" | head -n 1)
	[ -z "$extra" ] || refuse "the archive holds a file SHA256SUMS does not name: $extra"
	refuse "SHA256SUMS names a file the archive does not hold: $missing"
fi
while IFS= read -r line; do
	hash=${line%%  *}
	path=${line#*  }
	[ -f "$work/payload/$path" ] && [ ! -L "$work/payload/$path" ] || refuse "$path is not a file in the archive"
	[ "$(sha256_of "$work/payload/$path")" = "$hash" ] || refuse "the SHA-256 of $path is not the one SHA256SUMS names"
done < "$work/payload/SHA256SUMS"

# ---- 6. VERSION and the least macOS ------------------------------------------------------

[ -f "$work/payload/VERSION" ] || refuse "the archive holds no VERSION"
[ "$(head -n 1 "$work/payload/VERSION")" = "$m_version" ] || refuse "VERSION is not the manifest's version $m_version"
plist=$work/payload/Guard.app/Contents/Info.plist
[ -f "$plist" ] || refuse "the archive holds no Guard.app/Contents/Info.plist"
least=$(tr -d '\n' < "$plist" | sed -n 's/.*<key>LSMinimumSystemVersion<\/key> *<string>\([0-9.]*\)<\/string>.*/\1/p')
[ -n "$least" ] || refuse "Info.plist names no LSMinimumSystemVersion, in the XML form, which is all this reads"
[ "$least" = "$m_macos" ] || refuse "Info.plist's LSMinimumSystemVersion $least is not the manifest's minimum_macos $m_macos"

# ---- 7. the release record, when there is one ------------------------------------------

record=$dir/release-record.json
if [ -e "$record" ] || [ -e "$record.sig" ]; then
	[ -f "$record" ] && [ -f "$record.sig" ] || refuse "the release record and its signature are not both there"
	[ "$(size_of "$record")" -le 1048576 ] || refuse "the release record is larger than 1048576 bytes"
	[ "$(size_of "$record.sig")" -le "$MAX_FILE" ] || refuse "the release record's signature file is larger than $MAX_FILE bytes"
	signed_by_key "the release record" "$record" "$record.sig"
	# Its own form: each field in its place, then the packages, each on a line.
	recfields=$(awk '
		BEGIN { n = split("type format version commit tree cargo_lock_sha256 toolchain sums_sha256 archive_sha256 evidence_sha256", order, " ") }
		function bad(m) { print "BAD " m; exit 1 }
		function hexed(s, len) { return length(s) == len && s !~ /[^0-9a-f]/ }
		NR == 1 { if ($0 != "{") bad("it does not begin with {"); next }
		NR > 1 && NR <= n + 1 {
			k = order[NR - 1]
			if ($0 !~ ("^  \"" k "\": ")) bad("the field " k " is not where it belongs")
			v = $0; sub("^  \"" k "\": ", "", v); sub(/,$/, "", v)
			if (k == "format") { if (v != "1") bad("it is not in format 1"); next }
			if (v !~ /^".*"$/) bad(k " is not a string")
			v = substr(v, 2, length(v) - 2)
			if (k == "commit" || k == "tree") { if (!hexed(v, 40)) bad(k " is not a full commit") }
			else if (k ~ /sha256$/) { if (!hexed(v, 64)) bad(k " is not a SHA-256") }
			else if (k == "type" && v != "guard-release-record") bad("it is not a guard-release-record")
			print "F " k " " v
			next
		}
		NR == n + 2 { if ($0 != "  \"dependencies\": [") bad("the dependencies are not where they belong"); inside = 1; next }
		inside && $0 == "  ]" { inside = 0; closed = 1; next }
		inside {
			line = $0; sub(/,$/, "", line)
			if (line !~ /^    \{"name": "[^"\\]+", "version": "[^"\\]+", "source": (null|"[^"\\]*"), "checksum": (null|"[0-9a-f]+")\}$/) bad("a package line that is not one at line " NR)
			if (line ~ /,$/ ) bad("two commas at line " NR)
			count++
			next
		}
		closed && $0 == "}" { done = 1; next }
		{ bad("a line that is not in place at line " NR) }
		END { if (!done) bad("it does not end as it should"); if (count < 1) bad("it names no package") }
	' "$record") || refuse "the release record: $(printf '%s\n' "$recfields" | sed -n 's/^BAD //p' | head -n 1)"
	rfield() { printf '%s\n' "$recfields" | sed -n "s/^F $1 //p"; }
	[ "$(rfield version)" = "$m_version" ] || refuse "the release record is of the version $(rfield version), not $m_version"
	[ "$(rfield sums_sha256)" = "$m_sums" ] || refuse "the release record names another SHA256SUMS than the manifest's"
	[ "$(rfield archive_sha256)" = "$m_archive" ] || refuse "the release record names another archive than the manifest's"
	# The packages sorted as the record sorts them, and the compiler as the payload names it.
	awk '
		/^    \{"name": "/ {
			l = $0
			n = l; sub(/^    \{"name": "/, "", n); sub(/".*/, "", n)
			v = l; sub(/^.*"version": "/, "", v); sub(/".*/, "", v)
			if (l ~ /"source": null/) s = ""; else { s = l; sub(/^.*"source": "/, "", s); sub(/".*/, "", s) }
			if (l ~ /"checksum": null/) c = ""; else { c = l; sub(/^.*"checksum": "/, "", c); sub(/".*/, "", c) }
			print n "\t" v "\t" s "\t" c
		}
	' "$record" > "$work/packages"
	LC_ALL=C sort -c "$work/packages" 2> /dev/null || refuse "the release record's packages are not in order"
	if [ -f "$work/payload/TOOLCHAIN" ]; then
		tab=$(printf '\t')
		want=$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$tab/\\\\t/g" "$work/payload/TOOLCHAIN" | awk 'BEGIN { ORS = "" } { print $0 "\\n" }')
		[ "$(rfield toolchain)" = "$want" ] || refuse "the release record's toolchain is not the payload's TOOLCHAIN"
	fi
	recorded=" and its release record"
else
	recorded=""
fi

echo "verify-release: accepted guard $m_version, sequence $m_sequence, channel $m_channel, signed by the key $key_id, expiring at $m_expires$recorded"
echo "  this checks the key given, not where it came from: guard update verify checks it against the key list and the root"
