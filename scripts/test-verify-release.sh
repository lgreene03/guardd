#!/bin/sh
# Host test of scripts/verify-release.sh over releases made with TEST keys
# (scripts/verify-release-cases.sh): a whole one is accepted, each tampered
# one is refused for its own reason, and so are archives made to say what
# only a member-by-member reading finds. scripts/update-check.sh runs the
# same releases through `guard update verify` too. It needs a Mac's tools,
# openssl, bsdtar, plutil and shasum, and builds nothing.
#
# Usage: sh scripts/test-verify-release.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/.." && pwd -P)
script=$here/verify-release.sh
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
for f in verify-release.sh verify-release-cases.sh sign-manifest.sh; do
	[ -f "$here/$f" ] || {
		echo "test-verify-release: $f is not beside this test"
		exit 1
	}
done
for tool in openssl tar plutil shasum perl; do
	command -v "$tool" > /dev/null 2>&1 || {
		echo "test-verify-release: $tool is not on PATH"
		exit 1
	}
done
sh -n "$script" || {
	echo "test-verify-release: verify-release.sh does not parse"
	exit 1
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-verify-release.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-verify-release: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

openssl ecparam -name prime256v1 -genkey -noout -out "$T/release.pem"
openssl ecparam -name prime256v1 -genkey -noout -out "$T/stranger.pem"
openssl ecparam -name secp384r1 -genkey -noout -out "$T/p384.pem"
openssl pkey -in "$T/p384.pem" -pubout -out "$T/p384.pub.pem"
# shellcheck source=verify-release-cases.sh
. "$here/verify-release-cases.sh"
vr_cases "$T/w" "$repo" "$T/release.pem" "$T/stranger.pem" || {
	echo "test-verify-release: the releases could not be made"
	exit 1
}
W=$T/w
PUB=$W/release.pub.pem
now=$(date +%s)
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }

# verify DIR [ARG...]: the verifier on DIR with the release key; sets rc and err.
verify() {
	v_dir=$1
	shift
	(cd "$T" && sh "$script" "$v_dir" "$PUB" "$@") > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
}
refused() { [ "$rc" = 1 ] && grep -F -q -- "$1" "$T/err.txt"; }

# ---- the releases, each as it is to be judged -----------------------------

for dir in "$W"/cases/*; do
	name=${dir##*/}
	shell_wants=$(sed -n 's/^shell=//p' "$dir/meta")
	floor=$(sed -n 's/^floor=//p' "$dir/meta")
	why=$(sed -n 's/^why=//p' "$dir/meta")
	verify "$dir" --floor "$floor" --channel stable --now "$now"
	case $shell_wants in
	accept)
		if [ "$rc" = 0 ] && grep -q "^verify-release: accepted guard 0.0.1+test, sequence 1, channel stable" "$T/out.txt"; then
			pass "$name: accepted"
		else
			fail "$name: exit $rc: $(cat "$T/err.txt")"
		fi
		;;
	refuse)
		if refused "$why"; then
			pass "$name: refused, for \"$why\""
		else
			fail "$name: exit $rc, wanted \"$why\": $(cat "$T/err.txt")"
		fi
		;;
	esac
done
[ "$(ls "$W/cases" | wc -l | tr -d ' ')" -ge 21 ] && pass "at least 21 releases are judged: one whole and the tampered ones" || fail "cases: $(ls "$W/cases" | wc -l)"

# ---- the key, the channel, the clock and the floor ---------------------------

W_CASE=$W/cases/whole
(cd "$T" && sh "$script" "$W_CASE" "$W/stranger.pub.pem" --now "$now") > /dev/null 2> "$T/err.txt"
[ "$?" = 1 ] && grep -q "not signed by the key" "$T/err.txt" && pass "another key's public half: refused as not the signer" || fail "stranger key: $(cat "$T/err.txt")"
(cd "$T" && sh "$script" "$W_CASE" "$T/p384.pub.pem" --now "$now") > /dev/null 2> "$T/err.txt"
[ "$?" = 1 ] && grep -q "not a P-256 public key" "$T/err.txt" && pass "a P-384 key: refused as not a P-256 key" || fail "p384: $(cat "$T/err.txt")"
(cd "$T" && sh "$script" "$W_CASE" "$T/err.txt" --now "$now") > /dev/null 2> "$T/err2.txt"
[ "$?" = 1 ] && grep -q "not a P-256 public key" "$T/err2.txt" && pass "a file that is no key: refused" || fail "no key: $(cat "$T/err2.txt")"
verify "$W_CASE" --channel beta --now "$now"
refused "for the channel stable, not beta" && pass "a channel asked for that is not the manifest's: refused" || fail "channel: exit $rc: $(cat "$T/err.txt")"
verify "$W_CASE" --now "$now"
[ "$rc" = 0 ] && pass "no channel named: the manifest's own is taken" || fail "no channel: exit $rc: $(cat "$T/err.txt")"
expires=$(vr_field whole expires_unix)
verify "$W_CASE" --now "$((expires - 1))"
[ "$rc" = 0 ] && pass "the second before the expiry: accepted" || fail "before expiry: exit $rc: $(cat "$T/err.txt")"
verify "$W_CASE" --now "$expires"
refused "expired at $expires" && pass "the second of the expiry: refused as expired" || fail "at expiry: exit $rc: $(cat "$T/err.txt")"
verify "$W_CASE" --floor 0 --now "$now"
[ "$rc" = 0 ] && pass "a floor of 0: the first release is above it" || fail "floor 0: exit $rc"
verify "$W_CASE" --floor 1 --now "$now"
refused "not above the floor 1" && pass "a floor at the release's sequence: refused" || fail "floor 1: exit $rc: $(cat "$T/err.txt")"
verify "$W_CASE" --floor 2 --now "$now"
refused "not above the floor 2" && pass "a floor above the release's sequence: refused" || fail "floor 2: exit $rc: $(cat "$T/err.txt")"

# ---- the manifest's form, signed again so that only its form is wrong -----------

form() { # NAME WORDS SED...
	form_dir=$W/form-$(printf '%s' "$1" | tr ' ' '-')
	form_name=$1
	form_words=$2
	shift 2
	mkdir -p "$form_dir"
	cp "$W_CASE/manifest.json" "$W_CASE/guard-0.0.1+test.tar.gz" "$form_dir/"
	sed "$@" "$form_dir/manifest.json" > "$form_dir/manifest.new"
	mv "$form_dir/manifest.new" "$form_dir/manifest.json"
	VR_OUT=$W
	vr_sign "$form_dir/manifest.json" "$T/release.pem"
	verify "$form_dir" --now "$now"
	if refused "$form_words"; then pass "a manifest with $form_name: refused"; else fail "manifest with $form_name: exit $rc, wanted \"$form_words\": $(cat "$T/err.txt")"; fi
}
form "a field twice" "a field named twice" -e '/^  "channel": "stable",/p'
form "a comma missing" "a missing comma" 's/^  "product": "guard",/  "product": "guard"/'
form "a comma before the brace" "a comma before the closing brace" 's/^  "expires_unix": \([0-9]*\)$/  "expires_unix": \1,/'
form "a string with an escape" "not a plain string" 's/"version": "0.0.1+test"/"version": "0.0.1\\u002btest"/'
form "a sequence with a leading zero" "sequence is not a whole number" 's/"sequence": 1,/"sequence": 01,/'
form "a hash in capitals" "sums_sha256 is not lowercase" 's/"sums_sha256": ".*",/"sums_sha256": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",/'
form "a minimum macOS that is no version" "minimum_macos is not a version" 's/"minimum_macos": "14.0"/"minimum_macos": "fourteen"/'
form "a version with a slash" "version is not a name" 's/"version": "0.0.1+test"/"version": "..\/0.0.1"/'
form "an expiry before the signing" "expires before it was signed" 's/^  "expires_unix": [0-9]*/  "expires_unix": 5/'
form "a type that is another" "not a guard-release-manifest" 's/"guard-release-manifest"/"guard-key-list"/'
mkdir -p "$W/form-trailing"
cp "$W_CASE/manifest.json" "$W_CASE/guard-0.0.1+test.tar.gz" "$W/form-trailing/"
printf 'trailing\n' >> "$W/form-trailing/manifest.json"
VR_OUT=$W
vr_sign "$W/form-trailing/manifest.json" "$T/release.pem"
verify "$W/form-trailing" --now "$now"
refused "something follows the closing brace" && pass "a manifest with something after its closing brace: refused" || fail "trailing: exit $rc: $(cat "$T/err.txt")"

# ---- the archive, made to say what only its members show ---------------------------

archive_case() { # NAME WORDS TAR-OPTION... : the payload archived as told, named by a signed manifest
	ac_name=$1
	ac_why=$2
	shift 2
	mkdir -p "$W/cases-more"
	vr_release "../cases-more/$ac_name" "$W/payload" || return 1
	vr_archive_of "$W/payload" "$W/$ac_name.tar.gz" "$@" || return 1
	vr_rearchive "../cases-more/$ac_name" "$W/$ac_name.tar.gz"
	verify "$W/cases-more/$ac_name" --now "$now"
	if refused "$ac_why"; then pass "$ac_name: refused, for \"$ac_why\""; else fail "$ac_name: exit $rc, wanted \"$ac_why\": $(cat "$T/err.txt")"; fi
}
archive_case gnu-format "not in the ustar form" --format gnutar
archive_case same-names-twice "a name twice" -s '|^./bin/guardd$|./bin/guard|'
# A header with a byte changed has a checksum that is not its own.
cp "$W_CASE/guard-0.0.1+test.tar.gz" "$W/cut.tar.gz"
gzip -dc "$W_CASE/guard-0.0.1+test.tar.gz" > "$W/plain.tar"
printf 'Z' | dd of="$W/plain.tar" bs=1 seek=5 conv=notrunc 2> /dev/null
gzip -n -c "$W/plain.tar" > "$W/damaged.tar.gz"
vr_release damaged-header "$W/payload"
vr_rearchive damaged-header "$W/damaged.tar.gz"
verify "$W/cases/damaged-header" --now "$now"
refused "a header whose checksum is not right" && pass "a header with a byte changed: refused for its checksum" || fail "damaged header: exit $rc: $(cat "$T/err.txt")"
mkdir -p "$W/p-fifo"
cp -R -p "$W/payload/." "$W/p-fifo/"
mkfifo "$W/p-fifo/bin/pipe"
vr_release fifo-member "$W/p-fifo"
verify "$W/cases/fifo-member" --now "$now"
refused "not a regular file or a folder" && pass "a named pipe in the archive: refused" || fail "fifo: exit $rc: $(cat "$T/err.txt")"
# An archive cut short in its tar, then compressed whole.
head -c 2000 "$W/plain.tar" | gzip -n -c > "$W/cut-tar.tar.gz"
vr_release cut-tar "$W/payload"
vr_rearchive cut-tar "$W/cut-tar.tar.gz"
verify "$W/cases/cut-tar" --now "$now"
[ "$rc" = 1 ] && grep -q "the archive: " "$T/err.txt" && pass "a tar cut short and compressed whole: refused" || fail "cut tar: exit $rc: $(cat "$T/err.txt")"
# Not gzip at all, with the hash and length the manifest names.
echo "not gzip data" > "$W/garbage.tar.gz"
vr_release not-gzip "$W/payload"
vr_rearchive not-gzip "$W/garbage.tar.gz"
verify "$W/cases/not-gzip" --now "$now"
refused "not whole gzip data" && pass "bytes that are not gzip, with the right hash: refused" || fail "not gzip: exit $rc: $(cat "$T/err.txt")"
# Data after the end of the archive, inside the gzip stream.
{ cat "$W/plain.tar"; printf 'junk after the end'; } | gzip -n -c > "$W/junk.tar.gz"
vr_release data-after-end "$W/payload"
vr_rearchive data-after-end "$W/junk.tar.gz"
verify "$W/cases/data-after-end" --now "$now"
[ "$rc" = 1 ] && grep -q "the archive: " "$T/err.txt" && pass "data after the end of the tar: refused" || fail "after the end: exit $rc: $(cat "$T/err.txt")"
# The most the archive may unpack to.
(cd "$T" && VERIFY_RELEASE_MAX_UNPACKED=1000 sh "$script" "$W_CASE" "$PUB" --now "$now") > /dev/null 2> "$T/err.txt"
[ "$?" = 1 ] && grep -q "unpacks to more than 1000 bytes" "$T/err.txt" && pass "an archive that unpacks to more than the cap: refused" || fail "unpack cap: $(cat "$T/err.txt")"

# ---- files that are not there, usage, and hostile files ------------------------------

verify "$W/nowhere"
refused "is not there" && pass "a folder with no release: refused" || fail "nowhere: exit $rc: $(cat "$T/err.txt")"
mkdir -p "$W/only-manifest"
cp "$W_CASE/manifest.json" "$W/only-manifest/"
verify "$W/only-manifest"
refused "manifest.json.sig is not there" && pass "a release with no signature file: refused" || fail "no sig: exit $rc: $(cat "$T/err.txt")"
mkdir -p "$W/no-archive"
cp "$W_CASE/manifest.json" "$W_CASE/manifest.json.sig" "$W/no-archive/"
verify "$W/no-archive" --now "$now"
refused "guard-0.0.1+test.tar.gz is not there" && pass "a release with no archive: refused" || fail "no archive: exit $rc: $(cat "$T/err.txt")"
for args in "" "onlyone" "a b --floor" "a b --floor x" "a b --floor 01" "a b --now x" "a b --channel Bad" "a b --bogus 1"; do
	(cd "$T" && sh "$script" $args) > /dev/null 2> /dev/null
	[ "$?" = 2 ] && pass "usage: \"$args\" is exit 2" || fail "usage \"$args\": exit $?"
done
mkdir -p "$W/big"
awk 'BEGIN { for (i = 0; i < 1048576; i++) printf "x"; printf "\n" }' > "$W/big/manifest.json"
cp "$W_CASE/manifest.json.sig" "$W/big/"
before=$(now_ms)
verify "$W/big" --now "$now"
after=$(now_ms)
refused "the manifest is larger than" && [ $((after - before)) -lt 200 ] && pass "a manifest of one line of a megabyte: refused unread in $((after - before)) ms, under 200" || fail "big manifest: exit $rc, $((after - before)) ms: $(cat "$T/err.txt")"
mkdir -p "$W/big-sig"
cp "$W_CASE/manifest.json" "$W/big-sig/"
awk 'BEGIN { for (i = 0; i < 1000000; i++) print "" }' > "$W/big-sig/manifest.json.sig"
before=$(now_ms)
verify "$W/big-sig" --now "$now"
after=$(now_ms)
refused "the signature file is larger than" && [ $((after - before)) -lt 200 ] && pass "a signature file of a million lines: refused unread in $((after - before)) ms, under 200" || fail "big sig: exit $rc, $((after - before)) ms: $(cat "$T/err.txt")"
mkdir -p "$W/odd-sig"
cp "$W_CASE/manifest.json" "$W/odd-sig/"
printf '{"signatures": [{"key": "abc", "sig": "00"}]}\n' > "$W/odd-sig/manifest.json.sig"
verify "$W/odd-sig" --now "$now"
refused "not in the form scripts/sign-manifest.sh writes" && pass "a signature file in another form: refused" || fail "odd sig: exit $rc: $(cat "$T/err.txt")"
mkdir -p "$W/long-sig"
cp "$W_CASE/manifest.json" "$W/long-sig/"
printf '{"signatures": [{"key": "%s", "sig": "%s"}]}\n' "$(vr_key_id "$T/release.pem")" "$(awk 'BEGIN { for (i = 0; i < 400; i++) printf "ab" }')" > "$W/long-sig/manifest.json.sig"
verify "$W/long-sig" --now "$now"
refused "no signature by the key" && pass "a signature far longer than any can be: not taken as one" || fail "long sig: exit $rc: $(cat "$T/err.txt")"

echo "test-verify-release: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
