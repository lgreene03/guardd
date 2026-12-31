#!/bin/sh
# Host test of the gates scripts/release.sh passes before it tests, builds or
# signs (scripts/release-gate.sh), in a stand-in git repository with stand-in
# cargo, test scripts, evidence check and signer: each gate refuses alone, in
# the order the cheapest first, nothing is signed and no test or build is run
# on any refusal, a trial is never signed, the evidence is read from GitHub
# for a signing and not for a trial, a signing refuses to run with a test
# variable set, a release's sequence is reserved in the ledger before its
# manifest is signed and replaced by its line after, so that a signer that
# fails still burns the sequence, and a second signing from that tree is
# refused until the line is committed. No key, no network, no VM, nothing
# outside a folder of its own.
#
# Usage: sh scripts/test-release-gate.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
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

for f in release.sh release-gate.sh; do
	[ -f "$here/$f" ] || {
		echo "test-release-gate: $f is not beside this test"
		exit 1
	}
done
sh -n "$here/release-gate.sh" || {
	echo "test-release-gate: release-gate.sh does not parse"
	exit 1
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-release-gate.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-release-gate: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---- the stand-ins -----------------------------------------------------

mkdir -p "$T/bin"
cat > "$T/bin/cargo" << 'EOF'
#!/bin/sh
echo "cargo $1" >> "$STUB/calls"
# A change made during the run, when a file says so: an uncommitted file, or a commit.
[ ! -e "$STUB/flag-dirty" ] || echo stray > stray.txt
[ ! -e "$STUB/flag-commit" ] || git -c user.email=a@example.invalid -c user.name=a commit -q --allow-empty -m moved
exit 0
EOF
chmod 755 "$T/bin/cargo"
# The evidence check: says no while the file STUB/evidence-no is there, and,
# given --online, says gh is not installed while STUB/gh-missing is there, as
# the real script does. Beside the gates as scripts/release-evidence.sh in each
# stand-in repository, and kept here for the gate run with its seam.
cat > "$T/evidence-stub.sh" << 'EOF'
#!/bin/sh
echo "evidence $*" >> "$STUB/calls"
if [ -e "$STUB/evidence-no" ]; then
	echo "release-evidence: refused: the stand-in says the full release checks are not shown" >&2
	exit 1
fi
case " $* " in
*" --online "*)
	if [ -e "$STUB/gh-missing" ]; then
		echo "release-evidence: refused: gh is not installed, so the x86_64 run 1 cannot be read from GitHub" >&2
		exit 1
	fi
	;;
esac
echo "release-evidence: taken"
EOF
echo "key" > "$T/key.pem"

# make_repo DIR: a clean repository with the files release.sh runs, HEAD tagged
# v0.0.7, a changelog section, evidence and a ledger whose highest sequence is 5.
make_repo() {
	r=$1
	mkdir -p "$r/scripts" "$r/packaging" "$r/app" "$r/results/release-evidence"
	cp "$here/release.sh" "$here/release-gate.sh" "$r/scripts/"
	cp "$T/evidence-stub.sh" "$r/scripts/release-evidence.sh"
	cat > "$r/scripts/sign-manifest.sh" << 'EOF'
#!/bin/sh
# A stand-in for scripts/sign-manifest.sh: PAYLOAD KEY SEQUENCE CHANNEL OUT.
echo "sign-manifest $3 $4" >> "$STUB/calls"
tail -n 1 results/release-ledger.txt > "$STUB/ledger-at-signing"
[ ! -e "$STUB/signer-fails" ] || { echo "sign-manifest.sh: the stand-in fails; nothing was signed" >&2; exit 1; }
mkdir -p "$5"
if [ -e "$STUB/manifest-without-hash" ]; then
	printf '{\n  "type": "guard-release-manifest"\n}\n' > "$5/manifest.json"
else
	printf '{\n  "type": "guard-release-manifest",\n  "channel": "%s",\n  "sequence": %s,\n  "version": "%s",\n  "archive_sha256": "%s",\n  "archive_bytes": 10,\n  "signed_unix": 1800000000\n}\n' "$4" "$3" "$(cat "$1/VERSION")" "$(printf 'ab%.0s' $(seq 1 32))" > "$5/manifest.json"
fi
echo "{}" > "$5/manifest.json.sig"
EOF
	cat > "$r/scripts/repro-check.sh" << 'EOF'
#!/bin/sh
echo "repro-check" >> "$STUB/calls"
mkdir -p "$1/out-a"
echo 0.0.7 > "$1/out-a/VERSION"
echo "sums" > "$1/out-a/SHA256SUMS"
touch "$1/.guard-repro-check"
EOF
	for s in app/test.sh packaging/test-setup.sh packaging/test-make-payload.sh packaging/make-payload.sh; do
		printf '#!/bin/sh\necho "%s" >> "$STUB/calls"\n' "$s" > "$r/$s"
	done
	chmod 755 "$r/app/test.sh" "$r/packaging/test-setup.sh"
	echo 'version = "0.0.7"' > "$r/Cargo.toml"
	printf '# Changelog\n\n## [Unreleased]\n\n## [0.0.7]\n\n- a change\n' > "$r/CHANGELOG.md"
	echo "stand-in evidence" > "$r/results/release-evidence/v0.0.7.txt"
	printf '# release ledger\n\n# channel sequence version archive-sha256 commit signed-unix\nstable 5 0.0.6 %s %s 1790000000\n' "$(printf 'cd%.0s' $(seq 1 32))" "$(printf 'ef%.0s' $(seq 1 20))" > "$r/results/release-ledger.txt"
	(
		cd "$r" || exit 1
		git init -q . || exit 1
		git config user.email test@example.invalid
		git config user.name test
		git config commit.gpgsign false
		git add -A
		git commit -q -m "a release"
		git tag v0.0.7
	) || exit 1
}

n=0
# NAME=VALUE words for release to put in the environment of the run, or none.
seam=""
# release DIR [ARG...]: scripts/release.sh --sign in DIR with KEY and the given
# arguments; sets rc, out and err, and clears the calls it made.
release() {
	r=$1
	shift
	n=$((n + 1))
	: > "$T/calls"
	(cd "$r" && export STUB="$T" PATH="$T/bin:$PATH" && for kv in $seam; do export "$kv"; done && sh scripts/release.sh "$T/scratch-$n" "$@") > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
}
sign() { release "$1" --sign "$T/key.pem" --sequence "${2:-6}" ${3:+--channel "$3"}; }
called() { grep -q "^$1" "$T/calls"; }
nothing_ran() { ! grep -q -v '^evidence ' "$T/calls"; }
refused_at() { # GATE: exit 1, the gate named, and nothing run or signed
	[ "$rc" = 1 ] && grep -q "the $1 gate refuses" "$T/err.txt" && grep -q "nothing was signed" "$T/err.txt" && nothing_ran
}
git_in() { (cd "$R" && git "$@"); }

# ---- the release that passes every gate --------------------------------

R=$T/ok
make_repo "$R"
sign "$R" 6
if [ "$rc" = 0 ] && called "cargo test" && called "cargo clippy" && called "repro-check" && called "sign-manifest 6 stable" && grep -q "Release v0.0.7 is ready, its manifest signed" "$T/out.txt"; then
	pass "every gate passed: the tests run, the payload built twice and the manifest signed once"
else
	fail "accepted release: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
fi
[ "$(grep -c '^sign-manifest' "$T/calls")" = 1 ] && pass "the signer is called once" || fail "signer calls: $(grep -c '^sign-manifest' "$T/calls")"
head_commit=$(git_in rev-parse HEAD)
want="stable 6 0.0.7 $(printf 'ab%.0s' $(seq 1 32)) $head_commit 1800000000"
[ "$(tail -n 1 "$R/results/release-ledger.txt")" = "$want" ] && grep -q "^   $want$" "$T/out.txt" && pass "its line is added to the ledger and printed: channel, sequence, version, archive hash, commit and time of signing" || fail "ledger: $(tail -n 2 "$R/results/release-ledger.txt")"
git_in diff --quiet -- results/release-ledger.txt && fail "the ledger's working file did not change" || pass "the ledger's line is an uncommitted change"
[ "$(cat "$T/ledger-at-signing")" = "stable 6 0.0.7 reserved $head_commit" ] && pass "the sequence is reserved in the ledger before the signer runs" || fail "ledger at signing: $(cat "$T/ledger-at-signing")"
grep -q reserved "$R/results/release-ledger.txt" && fail "a reserved line is left in the ledger after the signing" || pass "the reserved line is replaced by the release's own, not left beside it"
[ "$(grep -c "^stable 6 " "$R/results/release-ledger.txt")" = 1 ] && pass "the sequence is in the ledger once" || fail "sequence 6 lines: $(grep -c '^stable 6 ' "$R/results/release-ledger.txt")"
# The order the gates run in is cheap first: the evidence before any test.
first=$(grep -n -e '^evidence' -e '^cargo' "$T/calls" | head -n 1)
case $first in *evidence*) pass "the evidence is read before the first test runs" ;; *) fail "first of evidence and cargo: $first" ;; esac
sign "$R" 7
refused_at clean && pass "a second --sign from that tree is refused until the line is committed" || fail "second signing: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
git_in add -A
git_in commit -q -m "the ledger's line"
sign "$R" 7
refused_at tag && pass "once it is committed, HEAD is no longer the tagged commit, so the same release cannot be signed again" || fail "after the commit: exit $rc: $(cat "$T/err.txt")"

# ---- each gate refuses alone ---------------------------------------------

R=$T/clean
make_repo "$R"
echo "not committed" > "$R/untracked.txt"
sign "$R"
refused_at clean && pass "clean: a file that is not committed refuses, nothing signed, nothing run" || fail "clean: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
R=$T/dirty-tracked
make_repo "$R"
echo "more" >> "$R/CHANGELOG.md"
sign "$R"
refused_at clean && pass "clean: a change to a tracked file refuses" || fail "clean, tracked: exit $rc: $(cat "$T/err.txt")"

R=$T/untagged
make_repo "$R"
git_in tag -d v0.0.7 > /dev/null
sign "$R"
refused_at tag && pass "tag: HEAD with no tag for the version refuses" || fail "tag: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
R=$T/othertag
make_repo "$R"
git_in tag -d v0.0.7 > /dev/null
git_in tag v0.0.70
git_in tag v0.0.6
sign "$R"
refused_at tag && pass "tag: other tags on HEAD, v0.0.70 and v0.0.6, are not the version's" || fail "other tags: exit $rc: $(cat "$T/err.txt")"
R=$T/oldtag
make_repo "$R"
echo "# a later edit" >> "$R/docs.md"
git_in add -A
git_in commit -q -m "after the tag"
sign "$R"
refused_at tag && pass "tag: the version's tag on an earlier commit than HEAD refuses" || fail "old tag: exit $rc: $(cat "$T/err.txt")"

R=$T/nochangelog
make_repo "$R"
printf '# Changelog\n\n## [Unreleased]\n\n- the next release, 0.0.7, is planned\n\n## [0.0.6]\n' > "$R/CHANGELOG.md"
git_in add -A
git_in commit -q -m "no section for the version"
git_in tag -f v0.0.7 > /dev/null
sign "$R"
refused_at changelog && pass "changelog: no section for the version refuses" || fail "changelog: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
R=$T/evidence
make_repo "$R"
: > "$T/evidence-no"
sign "$R"
refused_at evidence && grep -q "the stand-in says the full release checks are not shown" "$T/err.txt" && pass "evidence: a refusal of release-evidence.sh refuses, with its words, nothing signed" || fail "evidence: exit $rc: $(cat "$T/err.txt")"
grep -q "^evidence check --online HEAD results/release-evidence/v0.0.7.txt" "$T/calls" && pass "evidence: HEAD and the version's evidence file are what is checked, read online for a signing" || fail "evidence call: $(cat "$T/calls")"
rm -f "$T/evidence-no"

R=$T/ledger
make_repo "$R"
for seq in 5 4 1; do
	sign "$R" "$seq"
	refused_at ledger && grep -q "is not above 5" "$T/err.txt" && pass "ledger: the sequence $seq, not above the highest, 5, refuses" || fail "ledger $seq: exit $rc: $(cat "$T/err.txt")"
done
for seq in 06 0 5x -3 1234567890123456789; do
	sign "$R" "$seq"
	refused_at ledger && pass "ledger: the sequence \"$seq\", not a whole number above 0 without leading zeros or too long, refuses" || fail "ledger \"$seq\": exit $rc: $(cat "$T/err.txt")"
done
printf 'beta 9 0.0.6 %s %s 1790000100\n' "$(printf 'cd%.0s' $(seq 1 32))" "$(printf 'ef%.0s' $(seq 1 20))" >> "$R/results/release-ledger.txt"
git_in add -A
git_in commit -q -m "a beta release"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 7 stable
refused_at ledger && grep -q "is not above 9" "$T/err.txt" && pass "ledger: a sequence below another channel's refuses, as sequences run across every channel" || fail "other channel: exit $rc: $(cat "$T/err.txt")"
sign "$R" 10 stable
[ "$rc" = 0 ] && pass "ledger: a sequence above every channel's is taken, 10 above 9 by its value and not its first digit" || fail "10 above 9: exit $rc: $(cat "$T/err.txt")"

R=$T/ledger-bad
make_repo "$R"
for bad in "stable 6 0.0.6" "stable x 0.0.6 $(printf 'cd%.0s' $(seq 1 32)) $(printf 'ef%.0s' $(seq 1 20)) 1" "Stable 6 0.0.6 $(printf 'cd%.0s' $(seq 1 32)) $(printf 'ef%.0s' $(seq 1 20)) 1" "stable 6 0.0.6 abc $(printf 'ef%.0s' $(seq 1 20)) 1" "stable 6 0.0.6 $(printf 'cd%.0s' $(seq 1 32)) abc 1" "stable 06 0.0.6 $(printf 'cd%.0s' $(seq 1 32)) $(printf 'ef%.0s' $(seq 1 20)) 1" "just words"; do
	printf '%s\n' "$bad" >> "$R/results/release-ledger.txt"
	git_in add -A
	git_in commit -q -m "a ledger line"
	git_in tag -f v0.0.7 > /dev/null
	sign "$R" 100
	refused_at ledger && grep -q "has a line that is not CHANNEL SEQUENCE" "$T/err.txt" && pass "ledger: the line \"$bad\" is not a ledger line, so refuses" || fail "bad ledger line \"$bad\": exit $rc: $(cat "$T/err.txt")"
	git_in reset -q --hard HEAD~1
	git_in tag -f v0.0.7 > /dev/null
done
R=$T/ledger-none
make_repo "$R"
git_in rm -q results/release-ledger.txt
git_in commit -q -m "no ledger"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 100
refused_at ledger && grep -q "has no results/release-ledger.txt" "$T/err.txt" && pass "ledger: none at HEAD refuses, as no sequence is then known to be above the earlier ones" || fail "no ledger: exit $rc: $(cat "$T/err.txt")"
# A ledger a local edit would lower: the working file has no line, HEAD's has.
R=$T/ledger-edit
make_repo "$R"
printf '# release ledger\n' > "$R/results/release-ledger.txt"
git_in update-index --assume-unchanged results/release-ledger.txt
sign "$R" 3
refused_at ledger && pass "ledger: read as HEAD has it, so an edit of the working file that git is told to ignore cannot lower the bar" || fail "ledger edit: exit $rc: $(cat "$T/err.txt")"
R=$T/ledger-comments
make_repo "$R"
printf '# only a header\n\n' > "$R/results/release-ledger.txt"
git_in add -A
git_in commit -q -m "an empty ledger"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 1
[ "$rc" = 0 ] && pass "ledger: comments and blank lines alone are a ledger no release is in, so sequence 1 is taken" || fail "empty ledger: exit $rc: $(cat "$T/err.txt")"

# ---- the evidence is read online for a signing, and not for a trial -----------

R=$T/online
make_repo "$R"
sign "$R" 6
grep -q "^evidence check --online HEAD results/release-evidence/v0.0.7.txt$" "$T/calls" && [ "$(grep -c '^evidence' "$T/calls")" = 1 ] && pass "a signing reads the evidence with --online, once" || fail "signing evidence calls: $(grep '^evidence' "$T/calls")"
R=$T/online-trial
make_repo "$R"
release "$R"
grep -q "^evidence check HEAD results/release-evidence/v0.0.7.txt$" "$T/calls" && ! grep -q -e "--online" "$T/calls" && pass "a trial reads the evidence offline" || fail "trial evidence calls: $(grep '^evidence' "$T/calls")"
R=$T/no-gh
make_repo "$R"
: > "$T/gh-missing"
sign "$R" 6
refused_at evidence && grep -q "gh is not installed" "$T/err.txt" && pass "--sign where gh is missing or cannot read the run: refused at the evidence gate, which is named, nothing signed" || fail "gh missing: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
release "$R"
[ "$rc" = 0 ] && called "cargo test" && ! called "sign-manifest" && pass "a trial with gh missing still runs, since it reads nothing from GitHub" || fail "trial without gh: exit $rc: $(cat "$T/err.txt")"
rm -f "$T/gh-missing"
R=$T/alone-online
make_repo "$R"
(cd "$R" && STUB=$T sh scripts/release-gate.sh 0.0.7 6 stable) > "$T/out.txt" 2> "$T/err.txt"
[ "$?" = 0 ] && grep -q "^evidence check --online HEAD " "$T/calls" && pass "release-gate.sh run alone is the signing gate, so reads the evidence online" || fail "gate alone online: $(cat "$T/err.txt") $(cat "$T/calls")"

# ---- a signing refuses to run with a test variable set ----------------------------

R=$T/seams
make_repo "$R"
for kv in GATE_LEDGER=results/other.txt GATE_EVIDENCE_DIR=results/other GATE_EVIDENCE_CHECK=true RELEASE_EVIDENCE_AFFECTED=/bin/true; do
	seam=$kv
	sign "$R" 6
	name=${kv%%=*}
	if [ "$rc" = 1 ] && grep -q "refuses to run with $name set" "$T/err.txt" && [ ! -s "$T/calls" ]; then
		pass "--sign with $name set: refused before any gate, naming it, nothing run"
	else
		fail "$name: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
	fi
done
seam="GATE_LEDGER=a GATE_EVIDENCE_CHECK=true RELEASE_EVIDENCE_AFFECTED=b"
sign "$R" 6
[ "$rc" = 1 ] && grep -q "with GATE_LEDGER, GATE_EVIDENCE_CHECK, RELEASE_EVIDENCE_AFFECTED set" "$T/err.txt" && [ ! -s "$T/calls" ] && pass "--sign names every variable that is set" || fail "three set: exit $rc: $(cat "$T/err.txt")"
seam="GATE_LEDGER= GATE_EVIDENCE_DIR= GATE_EVIDENCE_CHECK= RELEASE_EVIDENCE_AFFECTED="
sign "$R" 6
[ "$rc" = 0 ] && called "sign-manifest 6 stable" && pass "a variable set to nothing is no seam: the gates read their own, and --sign goes on" || fail "empty seams: exit $rc: $(cat "$T/err.txt")"
seam="GATE_EVIDENCE_DIR=results/release-evidence"
R=$T/seams-trial
make_repo "$R"
release "$R"
[ "$rc" = 0 ] && ! called "sign-manifest" && pass "a trial is not refused for a test variable, since it signs nothing" || fail "trial with a seam: exit $rc: $(cat "$T/err.txt")"
seam=""

# ---- a signing that fails still burns its sequence --------------------------------

R=$T/burn
make_repo "$R"
: > "$T/signer-fails"
sign "$R" 6
rm -f "$T/signer-fails"
head_commit=$(git_in rev-parse HEAD)
if [ "$rc" = 1 ] && called "sign-manifest 6 stable" && grep -q "the sequence 6 stays reserved" "$T/err.txt" && ! grep -q "no archive hash" "$T/err.txt" && ! grep -q "^5. The ledger" "$T/out.txt" && [ "$(tail -n 1 "$R/results/release-ledger.txt")" = "stable 6 0.0.7 reserved $head_commit" ]; then
	pass "a signer that fails leaves the reserved line, and the release says the sequence stays reserved"
else
	fail "signer fails: exit $rc: $(cat "$T/err.txt") $(tail -n 2 "$R/results/release-ledger.txt")"
fi
sign "$R" 7
refused_at clean && pass "after a failed signing, the next --sign is refused until the reserved line is committed" || fail "after failed signing: exit $rc: $(cat "$T/err.txt")"
git_in add -A
git_in commit -q -m "the reserved line"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 6
refused_at ledger && grep -q "is not above 6" "$T/err.txt" && pass "once committed, the reserved sequence 6 is not used again" || fail "reserved sequence reused: exit $rc: $(cat "$T/err.txt")"
sign "$R" 7
[ "$rc" = 0 ] && called "sign-manifest 7 stable" && pass "the next sequence, 7, is taken" || fail "sequence 7: exit $rc: $(cat "$T/err.txt")"

R=$T/no-hash
make_repo "$R"
: > "$T/manifest-without-hash"
sign "$R" 6
rm -f "$T/manifest-without-hash"
head_commit=$(git_in rev-parse HEAD)
if [ "$rc" = 1 ] && grep -q "has no archive hash or signing time to put in the ledger; the sequence 6 stays reserved" "$T/err.txt" && [ "$(tail -n 1 "$R/results/release-ledger.txt")" = "stable 6 0.0.7 reserved $head_commit" ]; then
	pass "a manifest the ledger's line cannot be made from leaves the reserved line, said"
else
	fail "manifest without hash: exit $rc: $(cat "$T/err.txt") $(tail -n 1 "$R/results/release-ledger.txt")"
fi

R=$T/readonly
make_repo "$R"
chmod 444 "$R/results/release-ledger.txt"
if [ "$(id -u)" = 0 ]; then
	pass "a ledger that cannot be written: skipped, since root writes it"
else
	sign "$R" 6
	[ "$rc" = 1 ] && grep -q "could not reserve the sequence 6" "$T/err.txt" && ! called "sign-manifest" && pass "a ledger that cannot be written refuses before anything is signed" || fail "read-only ledger: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
fi

# A reserved line counts as its sequence for the gate, and is held to its form.
R=$T/ledger-reserved
make_repo "$R"
printf 'stable 6 0.0.7 reserved %s\n' "$(printf 'ef%.0s' $(seq 1 20))" >> "$R/results/release-ledger.txt"
git_in add -A
git_in commit -q -m "a reserved sequence"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 6
refused_at ledger && grep -q "is not above 6" "$T/err.txt" && pass "ledger: a reserved line holds its sequence, 6 is refused" || fail "reserved 6: exit $rc: $(cat "$T/err.txt")"
sign "$R" 7
[ "$rc" = 0 ] && pass "ledger: a sequence above a reserved one is taken" || fail "above reserved: exit $rc: $(cat "$T/err.txt")"
R=$T/ledger-reserved-bad
make_repo "$R"
for bad in "stable 6 0.0.6 reserved" "stable 6 0.0.6 reserved abc" "stable 6 0.0.6 reserved $(printf 'ef%.0s' $(seq 1 20)) extra" "stable 6 0.0.6 reserved $(printf 'cd%.0s' $(seq 1 32))" "stable 6 0.0.6 reserved $(printf 'ef%.0s' $(seq 1 20)) 1800000000" "stable 06 0.0.6 reserved $(printf 'ef%.0s' $(seq 1 20))" "Stable 6 0.0.6 reserved $(printf 'ef%.0s' $(seq 1 20))"; do
	printf '%s\n' "$bad" >> "$R/results/release-ledger.txt"
	git_in add -A
	git_in commit -q -m "a ledger line"
	git_in tag -f v0.0.7 > /dev/null
	sign "$R" 100
	refused_at ledger && grep -q "has a line that is not CHANNEL SEQUENCE" "$T/err.txt" && pass "ledger: the line \"$bad\" is not a reserved line, so refuses" || fail "bad reserved line \"$bad\": exit $rc: $(cat "$T/err.txt")"
	git_in reset -q --hard HEAD~1
	git_in tag -f v0.0.7 > /dev/null
done

# ---- the first gate that refuses is the cheapest of those that do ----------

R=$T/order
make_repo "$R"
printf '# Changelog\n\n## [Unreleased]\n' > "$R/CHANGELOG.md"
git_in add -A
git_in commit -q -m "no section"
git_in tag -d v0.0.7 > /dev/null
echo "x" > "$R/untracked.txt"
: > "$T/evidence-no"
sign "$R" 5
refused_at clean && pass "order: with every gate refusing, the clean gate speaks first" || fail "order 1: $(cat "$T/err.txt")"
rm "$R/untracked.txt"
sign "$R" 5
refused_at tag && pass "order: clean again, the tag gate speaks" || fail "order 2: $(cat "$T/err.txt")"
git_in tag v0.0.7
sign "$R" 5
refused_at changelog && pass "order: tagged, the changelog gate speaks" || fail "order 3: $(cat "$T/err.txt")"
printf '# Changelog\n\n## [0.0.7]\n' > "$R/CHANGELOG.md"
git_in add -A
git_in commit -q -m "the section"
git_in tag -f v0.0.7 > /dev/null
sign "$R" 5
refused_at evidence && pass "order: with its section, the evidence gate speaks" || fail "order 4: $(cat "$T/err.txt")"
rm -f "$T/evidence-no"
sign "$R" 5
refused_at ledger && pass "order: with its evidence, the ledger gate speaks" || fail "order 5: $(cat "$T/err.txt")"
sign "$R" 6
[ "$rc" = 0 ] && called "sign-manifest 6 stable" && pass "order: with a sequence above the ledger's, the release is signed" || fail "order 6: exit $rc: $(cat "$T/err.txt")"

# ---- a trial is never signed -----------------------------------------------------

R=$T/trial-ok
make_repo "$R"
release "$R"
if [ "$rc" = 0 ] && called "cargo test" && called "repro-check" && ! called "sign-manifest" && grep -q "Release v0.0.7 is ready. Nothing was signed or uploaded." "$T/out.txt"; then
	pass "a trial on a tree that passes: the tests and the build run, nothing is signed, exit 0"
else
	fail "trial ok: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
fi
[ "$(tail -n 1 "$R/results/release-ledger.txt" | cut -d ' ' -f 2)" = 5 ] && pass "a trial adds no line to the ledger" || fail "trial ledger: $(tail -n 1 "$R/results/release-ledger.txt")"
R=$T/trial-dirty
make_repo "$R"
echo "x" > "$R/untracked.txt"
release "$R"
if [ "$rc" = 2 ] && called "cargo test" && ! called "sign-manifest" && grep -q "not a release: the working tree has changes that are not committed; carrying on as a trial" "$T/out.txt" && grep -q "A trial, not a release" "$T/out.txt"; then
	pass "a trial on a tree that is not clean: it runs, nothing is signed, exit 2, as before"
else
	fail "trial dirty: exit $rc: $(cat "$T/out.txt") $(cat "$T/calls")"
fi
R=$T/trial-more
make_repo "$R"
git_in tag -d v0.0.7 > /dev/null
: > "$T/evidence-no"
release "$R"
if [ "$rc" = 2 ] && grep -q "HEAD is not tagged v0.0.7; the release checks' evidence for HEAD is not taken: the stand-in says" "$T/out.txt" && ! called "sign-manifest"; then
	pass "a trial says each reason it is not a release, the evidence among them"
else
	fail "trial more: exit $rc: $(cat "$T/out.txt")"
fi
rm -f "$T/evidence-no"
R=$T/trial-noledger
make_repo "$R"
git_in rm -q results/release-ledger.txt
git_in commit -q -m "no ledger"
git_in tag -f v0.0.7 > /dev/null
release "$R"
[ "$rc" = 0 ] && ! called "sign-manifest" && pass "a trial needs no sequence, so the ledger is not read for one" || fail "trial no ledger: exit $rc: $(cat "$T/err.txt")"
release "$R" --sequence 4
[ "$rc" = 1 ] && grep -q "go with --sign" "$T/err.txt" && nothing_ran && pass "--sequence without --sign is refused as before" || fail "sequence alone: exit $rc: $(cat "$T/err.txt")"

# ---- the tree changing while the tests run ----------------------------------------------

R=$T/dirty-during
make_repo "$R"
: > "$T/flag-dirty"
sign "$R" 6
rm -f "$T/flag-dirty"
if [ "$rc" = 1 ] && grep -q "the working tree changed during the run; nothing was signed" "$T/err.txt" && ! called "sign-manifest"; then
	pass "a file left in the tree by the tests: refused after them, nothing signed"
else
	fail "dirty during: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
fi
R=$T/commit-during
make_repo "$R"
: > "$T/flag-commit"
sign "$R" 6
rm -f "$T/flag-commit"
if [ "$rc" = 1 ] && grep -q "the working tree changed during the run; nothing was signed" "$T/err.txt" && ! called "sign-manifest"; then
	pass "a commit made while the tests ran: refused after them, nothing signed"
else
	fail "commit during: exit $rc: $(cat "$T/err.txt") $(cat "$T/calls")"
fi

# ---- the gates run alone ---------------------------------------------------------------

R=$T/alone
make_repo "$R"
(cd "$R" && STUB=$T GATE_EVIDENCE_CHECK="sh $T/evidence-stub.sh" sh scripts/release-gate.sh 0.0.7 6 stable) > "$T/out.txt" 2> "$T/err.txt"
[ "$?" = 0 ] && grep -q "every gate passed for 0.0.7, sequence 6, channel stable" "$T/out.txt" && pass "release-gate.sh run alone: every gate passed, exit 0" || fail "gate alone: $(cat "$T/out.txt") $(cat "$T/err.txt")"
(cd "$R" && STUB=$T GATE_EVIDENCE_CHECK="sh $T/evidence-stub.sh" sh scripts/release-gate.sh 0.0.7 5 stable) > "$T/out.txt" 2> "$T/err.txt"
[ "$?" = 1 ] && grep -q "the ledger gate refuses" "$T/err.txt" && pass "release-gate.sh run alone: the ledger gate refuses, exit 1" || fail "gate alone refused: $(cat "$T/err.txt")"
(cd "$R" && sh scripts/release-gate.sh 0.0.7) > /dev/null 2>&1
[ "$?" = 2 ] && pass "release-gate.sh with too few arguments: exit 2" || fail "gate usage"
# The changelog is read as HEAD has it: a section written and not committed is not one.
R=$T/changelog-head
make_repo "$R"
printf '\n## [0.0.9]\n\n- written, not committed\n' >> "$R/CHANGELOG.md"
(cd "$R" && sh -c '. scripts/release-gate.sh; gate_changelog 0.0.9') > /dev/null 2>&1
[ "$?" = 1 ] && pass "a changelog section that is not committed is not one: the gate reads HEAD" || fail "changelog read from the working tree"
(cd "$R" && sh -c '. scripts/release-gate.sh; gate_changelog 0.0.7') > /dev/null 2>&1
[ "$?" = 0 ] && pass "a section HEAD has is found, whatever else the working file holds" || fail "changelog section of HEAD not found"
# Sourced, it defines the gates and runs nothing.
(cd "$R" && STUB=$T sh -c '. scripts/release-gate.sh; type gate_all > /dev/null && echo defined') > "$T/out.txt" 2> "$T/err.txt"
[ "$(cat "$T/out.txt")" = defined ] && [ ! -s "$T/err.txt" ] && pass "sourced, it only defines its functions" || fail "sourced: $(cat "$T/out.txt") $(cat "$T/err.txt")"

echo "test-release-gate: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
