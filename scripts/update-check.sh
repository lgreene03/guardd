#!/bin/sh
# Host checks for `guard update verify`, the clock record and the signing of
# a release, with TEST keys only, made for this run in a temporary folder and removed with it.
# Builds guard with a test root key, signs a test key list with that key,
# signs a stand-in payload's manifest with scripts/sign-manifest.sh and a
# test release key, and shows that guard update verify accepts the result
# and refuses it changed. Then shows that a release's expiry is judged by the
# later of the system clock and the clock record: made from the clock at
# mode 600, never moved back, a clock set back leaving the release expired,
# and a record that cannot be used refusing it. Then shows that
# scripts/verify-release.sh, a second verifier in shell, and guard update
# verify give one answer on twenty-odd tampered releases where their checks
# overlap, and that the shell one alone refuses an archive's bad members, a
# file's changed hash, a VERSION and a least macOS that differ. Then shows that
# scripts/release.sh --sign on a
# tree that is not clean signs nothing, refused by the first of
# scripts/release-gate.sh's gates before any test runs, and that neither
# release.sh nor make-payload.sh builds with a test root key set. The full
# trial, release.sh --sign on a clean tree, passes every gate, runs every
# host test and builds the payload twice, so it is run by hand.
# Usage: scripts/update-check.sh      (from anywhere; cargo and openssl on PATH)
#   The test-root build goes to CARGO_TARGET_DIR/update-check, or
#   target/update-check, apart from every other build. Only its
#   dependencies stay there: guard's own build is removed as the run ends,
#   and the run uses a copy in its temporary folder, so no program that
#   trusts a test root is left on disk.
set -u
repo="$(cd "$(dirname "$0")/.." && pwd)"
here="$(mktemp -d "${TMPDIR:-$(getconf DARWIN_USER_TEMP_DIR 2> /dev/null || echo /tmp)}/guard-update-check.XXXXXX")"
trap 'rm -rf "$here"' EXIT
fails=0
ok() { echo "ok   $*"; }
bad() {
	echo "FAIL $*"
	fails=$((fails + 1))
}
command -v openssl > /dev/null || { echo "openssl is not on PATH"; exit 1; }
command -v cargo > /dev/null || { echo "cargo is not on PATH; with Homebrew's rustup, put /opt/homebrew/opt/rustup/bin first"; exit 1; }

hex() { od -An -v -tx1 | tr -d ' \n'; }
# A P-256 key's public X9.63 point, in hexadecimal, and its id.
point() { openssl pkey -in "$1" -pubout -outform DER | tail -c 65 | hex; }
key_id() { openssl pkey -in "$1" -pubout -outform DER | tail -c 65 | shasum -a 256 | cut -c 1-64; }
# sign FILE KEY...: FILE.sig, with a signature by each key.
sign() {
	file="$1"
	shift
	entries=""
	for k in "$@"; do
		openssl dgst -sha256 -sign "$k" -out "$here/sig.der" "$file"
		entries="${entries:+$entries, }{\"key\": \"$(key_id "$k")\", \"sig\": \"$(hex < "$here/sig.der")\"}"
	done
	printf '{"signatures": [%s]}\n' "$entries" > "$file.sig"
}

cd "$here" || exit 1
for k in TEST-root-key TEST-release-key TEST-stranger-key; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$k.pem"
done
openssl ecparam -name secp384r1 -genkey -noout -out TEST-p384-key.pem

echo "Building guard with a TEST root key"
target="${CARGO_TARGET_DIR:-$repo/target}/update-check"
root_point="$(point TEST-root-key.pem)"
trap 'rm -rf "$here"; (cd "$repo" && CARGO_TARGET_DIR="$target" cargo clean -q -p guard)' EXIT
(cd "$repo" && GUARD_UPDATE_TEST_ROOT_KEY="$root_point" CARGO_TARGET_DIR="$target" cargo build -q -p guard --bin guard) || {
	echo "the build failed"
	exit 1
}
guard="$here/guard"
cp "$target/debug/guard" "$guard" || exit 1

now="$(date +%s)"
printf '{\n  "type": "guard-key-list",\n  "format": 1,\n  "product": "guard",\n  "sequence": 1,\n  "root": "%s",\n  "release_keys": ["%s"],\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$root_point" "$(point TEST-release-key.pem)" "$now" "$((now + 30 * 86400))" > keys.json
sign keys.json TEST-root-key.pem

# A stand-in payload, laid out as make-payload.sh lays one out.
p="$here/payload"
mkdir -p "$p/bin" "$p/Guard.app/Contents"
echo "a stand-in program" > "$p/bin/guard"
printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>LSMinimumSystemVersion</key><string>14.0</string></dict></plist>\n' > "$p/Guard.app/Contents/Info.plist"
echo "0.0.1+test" > "$p/VERSION"
(cd "$p" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done) > "$p/SHA256SUMS"
archive_name="guard-0.0.1+test.tar.gz"

# verify OUT [FLAG VALUE]...: guard update verify's JSON for the release in
# OUT. A flag given again overrides.
verify() {
	out="$1"
	shift
	"$guard" update verify --keys keys.json --manifest "$out/manifest.json" --archive "$out/$archive_name" \
		--sums "$p/SHA256SUMS" --channel stable --installed-release 0 --installed-keys 0 --json "$@" 2> /dev/null
}
# refused CODE OUT [FLAG VALUE]...: whether verify refuses with CODE.
refused() {
	code="$1"
	shift
	verify "$@" | grep -q "\"refusal\":\"$code\""
}

echo "Signing with a TEST release key"
if sh "$repo/scripts/sign-manifest.sh" "$p" TEST-release-key.pem 1 stable signed > sign.txt; then
	ok "sign-manifest.sh signs a payload's manifest"
else
	bad "sign-manifest.sh failed"
fi
# The same payload, its files dated otherwise, gives the same archive.
cp -R "$p" "$here/payload-again"
touch -t 202001010000 "$here/payload-again/bin/guard" "$here/payload-again/VERSION"
if sh "$repo/scripts/sign-manifest.sh" "$here/payload-again" TEST-release-key.pem 1 stable again > /dev/null 2>&1 \
	&& cmp -s "signed/$archive_name" "again/$archive_name"; then
	ok "the same payload, dated otherwise, gives the same archive"
else
	bad "the same payload, dated otherwise, gives another archive"
fi
if verify signed | grep -q '"accepted":true'; then
	ok "guard update verify accepts the signed release"
else
	bad "guard update verify refuses the signed release: $(verify signed)"
fi
if "$guard" update verify --keys keys.json --manifest signed/manifest.json --archive "signed/$archive_name" \
	--channel stable --installed-release 0 --installed-keys 0 2>&1 | grep -q "TEST root key"; then
	ok "a test-root build says it trusts a test key"
else
	bad "a test-root build does not say it trusts a test key"
fi
refused old-sequence signed --installed-release 1 && ok "a sequence already installed is refused" || bad "an installed sequence is accepted"
refused wrong-channel signed --channel beta && ok "another channel is refused" || bad "another channel is accepted"
cp "signed/$archive_name" changed.tar.gz
printf 'x' >> changed.tar.gz
refused archive-mismatch signed --archive changed.tar.gz && ok "a changed archive is refused" || bad "a changed archive is accepted"
echo "other" > other-sums
refused sums-mismatch signed --sums other-sums && ok "another SHA256SUMS is refused" || bad "another SHA256SUMS is accepted"

sh "$repo/scripts/sign-manifest.sh" "$p" TEST-stranger-key.pem 2 stable stranger > /dev/null
refused key-not-in-list stranger && ok "a manifest signed by a key not in the list is refused" || bad "an unlisted key is accepted"
mkdir edited
cp "signed/$archive_name" signed/manifest.json.sig edited/
sed 's/"sequence": 1,/"sequence": 9,/' signed/manifest.json > edited/manifest.json
refused bad-signature edited && ok "a manifest changed after signing is refused" || bad "a changed manifest is accepted"
grep -q '"key": "'"$(key_id TEST-release-key.pem)"'"' signed/manifest.json.sig && ok "the signature names the release key's id" || bad "the signature names another id"

# signs_nothing NAME ARG...: sign-manifest.sh fails and writes no signature.
signs_nothing() {
	name="$1"
	shift
	if sh "$repo/scripts/sign-manifest.sh" "$@" > /dev/null 2>&1; then
		bad "$name: signed"
	elif ls "$here"/refused-*/manifest.json.sig > /dev/null 2>&1; then
		bad "$name: a signature was written"
	else
		ok "$name: refused, nothing signed"
	fi
}
signs_nothing "a P-384 key" "$p" TEST-p384-key.pem 1 stable refused-1
signs_nothing "a sequence of 0" "$p" TEST-release-key.pem 0 stable refused-2
signs_nothing "a sequence with a leading zero" "$p" TEST-release-key.pem 01 stable refused-3
signs_nothing "a sequence that is not a number" "$p" TEST-release-key.pem x stable refused-4
signs_nothing "a channel that is not a name" "$p" TEST-release-key.pem 1 Stable refused-5
signs_nothing "a folder that is not empty" "$p" TEST-release-key.pem 1 stable signed
signs_nothing "no payload" "$here/nowhere" TEST-release-key.pem 1 stable refused-6
signs_nothing "no key" "$p" "$here/nowhere.pem" 1 stable refused-7

echo "Judging expiry by the later of the system clock and the clock record"
# A test build reads the record as the user running it, not as root's
# (crates/guard/src/update/clock.rs), since no host check can be root; the
# folder above it must still be one only that user can write.
mkdir -m 700 clock
mark="$here/clock/update-clock.json"
clock_time() { sed -n 's/.*"latest_unix": \([0-9]*\).*/\1/p' "$1"; }
verify_mark() { verify signed --clock-mark "$mark" "$@"; }
verify_mark_words() {
	"$guard" update verify --keys keys.json --manifest signed/manifest.json --archive "signed/$archive_name" \
		--channel stable --installed-release 0 --installed-keys 0 --clock-mark "$mark" 2>&1
}
t0="$(date +%s)"
rm -f "$mark"
if verify_mark | grep -q '"accepted":true' && [ "$(stat -f %Lp "$mark")" = 600 ] && [ "$(clock_time "$mark")" -ge "$t0" ] \
	&& [ "$(clock_time "$mark")" -le "$(date +%s)" ]; then
	ok "a missing clock record is made from the clock, at mode 600"
else
	bad "a missing clock record: $(verify_mark) $(cat "$mark" 2> /dev/null)"
fi

# The clock set back: the manifest, signed to last 14 days, is in date by the
# system clock and expired by a record of a time 40 days on, which stays.
ahead=$((t0 + 40 * 86400))
printf '{"latest_unix": %s}\n' "$ahead" > "$mark"
chmod 600 "$mark"
if refused expired signed --clock-mark "$mark" && [ "$(clock_time "$mark")" = "$ahead" ]; then
	ok "a release in date by the system clock but expired by the clock record is refused, and the record is not moved back"
else
	bad "a clock set back: $(verify_mark)"
fi
if verify signed | grep -q '"accepted":true'; then
	ok "the same release is in date by the system clock alone, so the record is what expired it"
else
	bad "the release is not in date by the clock alone: $(verify signed)"
fi
if verify_mark_words | grep -q "earlier than $ahead, a time already seen; judging by $ahead"; then
	ok "a system clock behind the record is said so, with both times"
else
	bad "no word that the clock is behind the record: $(verify_mark_words)"
fi
if verify_mark_words | grep -q "reads the clock record as a file of the user running it, not as root's"; then
	ok "a test build says it reads the record as the user running it"
else
	bad "a test build does not say how it reads the record"
fi
before="$(cat "$mark")"
if refused expired signed --clock-mark "$mark" && [ "$(cat "$mark")" = "$before" ]; then
	ok "a check never moves the record back, however often it is made"
else
	bad "the record moved: $(cat "$mark")"
fi

# A record behind the clock is brought up to it, and replaced at mode 600.
printf '{"latest_unix": %s}\n' "$((t0 - 5000))" > "$mark"
chmod 644 "$mark"
if verify_mark | grep -q '"accepted":true' && [ "$(clock_time "$mark")" -ge "$t0" ] && [ "$(stat -f %Lp "$mark")" = 600 ]; then
	ok "a record behind the clock is brought up to it, and is then at mode 600"
else
	bad "a record behind the clock: $(cat "$mark"), mode $(stat -f %Lp "$mark")"
fi

# A record that cannot be used judges nothing: refused by name, left as it
# was, whatever the release; and without --clock-mark it is not read at all.
for kind in junk empty toolong folder link dangling fifo loose; do
	rm -rf "$mark"
	case "$kind" in
	junk) printf 'not a record' > "$mark" ;;
	empty) : > "$mark" ;;
	toolong) printf '{"latest_unix": 1%s}' "$(printf '%300s' '')" > "$mark" ;;
	folder) mkdir "$mark" ;;
	link) printf '{"latest_unix": 1}' > "$here/elsewhere"; ln -s "$here/elsewhere" "$mark" ;;
	dangling) ln -s "$here/nowhere" "$mark" ;;
	fifo) mkfifo "$mark" ;;
	loose) printf '{"latest_unix": 1}' > "$mark"; chmod 666 "$mark" ;;
	esac
	chmod_before="$(stat -f %Lp "$mark")"
	if refused clock-record signed --clock-mark "$mark" && [ "$(stat -f %Lp "$mark")" = "$chmod_before" ] \
		&& verify_mark_words | grep -q "refused (clock-record): the record of the latest time seen, $mark, cannot be used" \
		&& verify signed | grep -q '"accepted":true'; then
		ok "a clock record that is $kind is refused by name and left as it was, and is not read without --clock-mark"
	else
		bad "a clock record that is $kind: $(verify_mark)"
	fi
done
rm -rf "$mark"
printf 'not a record' > "$mark"
chmod 600 "$mark"
refused clock-record signed --clock-mark "$mark" || bad "a corrupt record is not refused"
rm -f "$mark"
if verify_mark | grep -q '"accepted":true' && [ "$(stat -f %Lp "$mark")" = 600 ]; then
	ok "with the record removed, root's repair, the release is judged again and a new record is made"
else
	bad "after the record is removed: $(verify_mark)"
fi
rm -f "$mark"

echo "Two verifiers of a release, one answer where their checks overlap"
# scripts/verify-release.sh, in shell, and guard update verify, in Rust, are
# given the releases scripts/verify-release-cases.sh makes: one whole and
# each tampered, signed with the TEST release key. Where the Rust verifier
# judges what a case changes, they must both refuse; a case that changes
# what only the shell one judges, an archive's members, a file's hash,
# VERSION or the least macOS, it alone must refuse.
. "$repo/scripts/verify-release-cases.sh"
if vr_cases "$here/vr" "$repo" "$here/TEST-release-key.pem" "$here/TEST-stranger-key.pem"; then
	tampered=0
	disagreed=0
	shell_alone=0
	for d in "$here"/vr/cases/*; do
		name="${d##*/}"
		shell_wants="$(sed -n 's/^shell=//p' "$d/meta")"
		rust_wants="$(sed -n 's/^rust=//p' "$d/meta")"
		floor="$(sed -n 's/^floor=//p' "$d/meta")"
		sums="$(sed -n 's/^sums=//p' "$d/meta")"
		if sh "$repo/scripts/verify-release.sh" "$d" "$here/vr/release.pub.pem" --floor "$floor" --channel stable > /dev/null 2>&1; then shell_got=accept; else shell_got=refuse; fi
		rust_out="$("$guard" update verify --keys keys.json --manifest "$d/manifest.json" --archive "$d/guard-0.0.1+test.tar.gz" \
			--sums "$sums" --channel stable --installed-release "$floor" --installed-keys 0 --json 2> /dev/null)"
		case "$rust_out" in *'"accepted":true'*) rust_got=accept ;; *) rust_got=refuse ;; esac
		[ "$name" = whole ] || tampered=$((tampered + 1))
		if [ "$shell_got" != "$shell_wants" ] || [ "$rust_got" != "$rust_wants" ]; then
			bad "$name: the shell verifier $shell_got (wanted $shell_wants), guard update verify $rust_got (wanted $rust_wants)"
			disagreed=$((disagreed + 1))
		elif [ "$rust_wants" = accept ] && [ "$shell_wants" = refuse ]; then
			shell_alone=$((shell_alone + 1))
			ok "$name: refused by the shell verifier alone, which judges what it changes; guard update verify takes it"
		else
			ok "$name: both $shell_got"
		fi
	done
	if [ "$tampered" -ge 15 ] && [ "$disagreed" -eq 0 ]; then
		ok "$tampered tampered releases, $shell_alone of them judged by the shell verifier alone, and the two give one answer on the rest"
	else
		bad "$tampered tampered releases, $disagreed disagreements"
	fi
else
	bad "the releases for the two verifiers could not be made"
fi

echo "release.sh and make-payload.sh in a copy of this tree"
clone="$here/clone"
if git clone -q "$repo" "$clone" 2> /dev/null; then
	# This tree's scripts, which may not be committed yet, and a file git
	# does not track: a tree that is not clean.
	cp "$repo/scripts/release.sh" "$repo/scripts/release-gate.sh" "$repo/scripts/sign-manifest.sh" "$clone/scripts/"
	cp "$repo/packaging/make-payload.sh" "$clone/packaging/"
	echo "not committed" > "$clone/untracked.txt"
	(cd "$clone" && sh scripts/release.sh "$here/scratch" --sign "$here/TEST-release-key.pem" --sequence 2 > "$here/release.txt" 2>&1)
	status=$?
	if [ "$status" -eq 1 ] && grep -q "the clean gate refuses" "$here/release.txt" && grep -q "nothing was signed" "$here/release.txt" && [ ! -e "$here/scratch" ] && [ ! -e "$here/scratch/release" ]; then
		ok "release.sh --sign on a tree that is not clean is refused by the clean gate, before any test, and signs nothing"
	else
		bad "release.sh --sign on a tree that is not clean: status $status, $(cat "$here/release.txt")"
	fi
	(cd "$clone" && GUARD_UPDATE_TEST_ROOT_KEY="$root_point" sh scripts/release.sh "$here/scratch" > "$here/release.txt" 2>&1)
	status=$?
	if [ "$status" -eq 1 ] && grep -q "never carries a test root key" "$here/release.txt"; then
		ok "release.sh refuses to run with a test root key set"
	else
		bad "release.sh with a test root key set: status $status"
	fi
	(cd "$clone" && GUARD_UPDATE_TEST_ROOT_KEY="$root_point" sh packaging/make-payload.sh "$here/out" > "$here/payload.txt" 2>&1)
	status=$?
	if [ "$status" -eq 1 ] && grep -q "never carries a test root key" "$here/payload.txt" && [ ! -e "$here/out" ]; then
		ok "make-payload.sh refuses to build with a test root key set"
	else
		bad "make-payload.sh with a test root key set: status $status"
	fi
else
	bad "git could not clone $repo"
fi

if [ "$fails" -eq 0 ]; then
	echo "All update checks passed."
else
	echo "$fails update check(s) failed."
fi
[ "$fails" -eq 0 ]
