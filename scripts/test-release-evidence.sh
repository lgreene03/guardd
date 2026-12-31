#!/bin/sh
# Host test of scripts/release-evidence.sh over a stand-in git repository,
# stand-in release check summaries and a stand-in gh: what it takes as
# evidence that a tree passed the full release check on macOS 26, macOS 27,
# Linux on arm64 and the x86_64 run, and each reason it refuses. Nothing
# here starts a VM or touches the network, and nothing outside a folder of
# its own is changed. The stand-in affected-checks says a change to
# crates/, scripts/vm/, scripts/linux/, packaging/ or a Cargo file
# reaches every check, and a document or a result none.
#
# Usage: sh scripts/test-release-evidence.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
script=$here/release-evidence.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-release-evidence.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-release-evidence: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ ! -f "$script" ]; then
	fail "release-evidence.sh is not beside this test, at $script"
	echo "test-release-evidence: $passes passed, $fails failed"
	exit 1
fi
sh -n "$script" || {
	fail "release-evidence.sh does not parse"
	exit 1
}

# ---- the stand-ins -----------------------------------------------------

mkdir -p "$T/bin"
cat > "$T/affected.sh" << 'EOF'
#!/bin/sh
# A stand-in for scripts/affected-checks.sh: what BASE...HEAD changed decides.
names=$(git diff --name-only --no-renames "$1...${2:-HEAD}") || exit 1
hit=no
for n in $names; do
	case $n in crates/* | Cargo.toml | Cargo.lock | scripts/vm/* | scripts/linux/* | packaging/*) hit=yes ;; .github/*) [ "$hit" = yes ] || hit=x86 ;; esac
done
if [ "$hit" = yes ]; then
	printf 'linux: cli\nmacos: boundary\nx86: yes\n'
elif [ "$hit" = x86 ]; then
	printf 'linux: none\nmacos: none\nx86: yes\n'
else
	printf 'linux: none\nmacos: none\nx86: no\n'
fi
echo "by hand: none"
EOF
chmod 755 "$T/affected.sh"
# The stand-in gh: what the run is, from GH_SAYS; every call is kept.
cat > "$T/bin/gh" << 'EOF'
#!/bin/sh
echo "gh $*" >> "$STUB/gh-calls"
[ -z "${GH_DOWN:-}" ] || exit 1
echo "${GH_SAYS:-success $RUN_COMMIT x86-check}"
EOF
chmod 755 "$T/bin/gh"

R=$T/repo
mkdir -p "$R"
(
	cd "$R" || exit 1
	git init -q . || exit 1
	git config user.email test@example.invalid
	git config user.name test
	git config commit.gpgsign false
	mkdir -p crates/x docs results
	echo 'version = "0.0.1"' > Cargo.toml
	echo "# changes" > CHANGELOG.md
	echo "fn main() {}" > crates/x/lib.rs
	echo "a" > docs/a.md
	git add -A
	git commit -q -m "the tree the checks ran on"
) || exit 1
git_in() { (cd "$R" && git "$@"); }
A=$(git_in rev-parse HEAD)

sha256_of() {
	if command -v sha256sum > /dev/null 2>&1; then sha256sum < "$1" | cut -d ' ' -f 1; else shasum -a 256 < "$1" | cut -d ' ' -f 1; fi
}

mac_summary() { # FILE VERSION COMMIT
	mkdir -p "$(dirname "$1")"
	{
		echo "Release check, 2026-12-18T10:00:00Z, stand-in-vm"
		printf 'ProductName:\tmacOS\tProductVersion:\t%s\tBuildVersion:\tstand-in \n' "$2"
		echo "Tree: $3, the working tree as scripts/vm/sync.sh copies it, with no uncommitted change"
		echo "Tier: full, the release check."
		echo "service    pass   120s  The service check: passed"
		echo "tamper       pass    30s  Tamper check passed"
		echo "Tree at the end: unchanged"
		echo "Release check in stand-in-vm: every check passed."
	} > "$1"
}
linux_summary() { # FILE COMMIT
	mkdir -p "$(dirname "$1")"
	{
		echo "Release check (Linux), 2026-12-18T10:00:00Z, linux-spike"
		echo "Tree: $2, as git archive gives HEAD"
		echo "Guest: Ubuntu 24.04.3 LTS, Linux 7.0.0-44-generic aarch64, checks run as admin"
		echo "Tier: full, the release check."
		echo "build                pass     60s  built"
		echo "tests                pass    300s  ok"
		echo "Release check in linux-spike: every check passed."
	} > "$1"
}
S=$R/results/runs
good_summaries() { # COMMIT
	mac_summary "$S/mac26/summary.txt" 26.0 "$1"
	mac_summary "$S/mac27/summary.txt" 27.2 "$1"
	linux_summary "$S/linux/summary.txt" "$1"
}
# evidence FILE [x86 line words]: the file of the summaries now in S.
evidence() {
	{
		echo "macos26 results/runs/mac26/summary.txt $(sha256_of "$S/mac26/summary.txt")"
		echo "macos27 results/runs/mac27/summary.txt $(sha256_of "$S/mac27/summary.txt")"
		echo "linux results/runs/linux/summary.txt $(sha256_of "$S/linux/summary.txt")"
		echo "${2-x86 run 123456789 $A success}"
	} > "$1"
}

now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000' 2> /dev/null || python3 -I -c 'import time; print(int(time.time() * 1000))'; }

# check_ [--online] COMMIT FILE: sets rc and out (stdout) and err (stderr).
check_() {
	(
		cd "$R" || exit 99
		RELEASE_EVIDENCE_AFFECTED=$T/affected.sh PATH=$T/bin:$PATH STUB=$T RUN_COMMIT=$A GH_SAYS=$gh_says GH_DOWN=$gh_down sh "$script" check "$@"
	) > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
}
accepted() { [ "$rc" = 0 ] && [ ! -s "$T/err.txt" ]; }
refused_for() { [ "$rc" = 1 ] && grep -F -q -- "$1" "$T/err.txt"; }
expect_ok() {
	if accepted; then pass "$1"; else fail "$1: exit $rc: $(cat "$T/err.txt")"; fi
}
expect_refused() { # TITLE REASON
	if refused_for "$2"; then pass "$1"; else fail "$1: exit $rc, wanted \"$2\": $(cat "$T/err.txt")"; fi
}

gh_says=""
gh_down=""
E=$T/evidence.txt
good_summaries "$A"
evidence "$E"

# ---- the evidence taken --------------------------------------------------

: > "$T/gh-calls"
check_ "$A" "$E"
expect_ok "a full release check of each platform and an x86_64 run, all of the tree asked about: taken"
grep -q "^  macos26: results/runs/mac26/summary.txt, the tree $A$" "$T/out.txt" && grep -q "^  x86: the run 123456789, of the commit $A$" "$T/out.txt" && pass "it says each summary and the tree it names" || fail "report: $(cat "$T/out.txt")"
[ ! -s "$T/gh-calls" ] && pass "with no --online nothing is asked of GitHub" || fail "gh was called: $(cat "$T/gh-calls")"
check_ HEAD "$E"
expect_ok "a name for the commit, HEAD, is taken as the commit it names"
check_ "$(printf '%s' "$A" | cut -c1-12)" "$E"
expect_ok "a short commit is read as the full one"

# ---- what each refusal is for -----------------------------------------------

try() { # TITLE REASON COMMAND... : change the summaries or the file, check, put back
	t_title=$1
	t_reason=$2
	shift 2
	good_summaries "$A"
	evidence "$E"
	"$@"
	check_ "$A" "$E"
	expect_refused "$t_title" "$t_reason"
	good_summaries "$A"
	evidence "$E"
}
edit() { # FILE SED-SCRIPT: a change to a summary, its hash then recorded again
	sed "$2" "$1" > "$1.new" && mv "$1.new" "$1"
	evidence "$E"
}
edit_mac26() { edit "$S/mac26/summary.txt" "$1"; }
edit_linux() { edit "$S/linux/summary.txt" "$1"; }

try "a branch tier summary: refused as not the full release check" "not the full release check" edit_mac26 's/^Tier: .*/Tier: branch, not a release check: realwork left out, cycle for 1 round(s)./'
try "a subset of the checks named: refused as not the full release check" "not the full release check" edit_linux 's/^Tier: .*/Tier: full; only the checks named: tests./'
try "a Linux branch tier: refused as not the full release check" "not the full release check" edit_linux 's/^Tier: .*/Tier: branch, not a release check: deb-life left out, the rest as in the full release check./'
try "a check that FAILed: refused" "has a check that failed" edit_mac26 's/^tamper \( *\)pass /tamper \1FAIL /'
try "a check that was skipped: refused" "was skipped" edit_linux 's/^tests \( *\)pass /tests \1skip /'
try "uncommitted changes counted in a macOS summary: refused" "uncommitted change" edit_mac26 's/with no uncommitted change/with 2 uncommitted change(s) in it/'
try "uncommitted changes noted in a Linux summary: refused" "uncommitted change" edit_linux 's/as git archive gives HEAD$/as git archive gives HEAD; 3 uncommitted change(s) in the working tree are not in it/'
try "a tree that changed during the run: refused" "tree changed during the run" edit_mac26 's/^Tree at the end: unchanged/Tree at the end: CHANGED during the run: this summary names no single tree (it began at a with 0 uncommitted change(s) and ended at b with 0 uncommitted change(s))/'
try "a macOS summary with no line for the tree at its end: refused" "tree changed during the run" edit_mac26 '/^Tree at the end:/d'
try "a summary that names no tree: refused" "names no tree" edit_linux '/^Tree: /d'
try "a verdict that is not every check passed: refused" "does not end by saying every check passed" edit_mac26 's/^Release check in stand-in-vm: .*/Release check in stand-in-vm: 1 check(s) failed; see out\/*.log./'
try "a verdict that says every check passed and then more: refused" "does not end by saying every check passed" edit_mac26 's/every check passed\./every check passed, nearly./'
try "a summary that goes on after its verdict: refused" "does not end by saying every check passed" edit_mac26 '$a\
Notes: nothing further.'
try "a Linux verdict that says every check run passed, with some skipped: refused" "does not end by saying every check passed" edit_linux 's/every check passed\./every check run passed; skipped: deb-life./'
try "a summary with no passing check: refused" "no check that passed" edit_mac26 '/^service /d;/^tamper /d'
try "a Linux summary of an x86_64 guest: refused as not of one arm64 guest" "not of one arm64 guest" edit_linux 's/aarch64/x86_64/'
linux_in_mac26() { cp "$S/linux/summary.txt" "$S/mac26/summary.txt"; evidence "$E"; }
try "a Linux summary in the macOS slot: refused as not beginning as one" "does not begin as a release check's does" linux_in_mac26

# A macOS 27 summary in the macOS 26 slot, and the reverse.
good_summaries "$A"
mac_summary "$S/mac26/summary.txt" 27.2 "$A"
evidence "$E"
check_ "$A" "$E"
expect_refused "a macOS 27 summary in the macOS 26 slot: refused" "of macOS 27, not 26"
good_summaries "$A"
mac_summary "$S/mac27/summary.txt" 26.0 "$A"
evidence "$E"
check_ "$A" "$E"
expect_refused "a macOS 26 summary in the macOS 27 slot: refused" "of macOS 26, not 27"
good_summaries "$A"

# A summary edited after it was recorded, replaced or gone.
evidence "$E"
echo "an edit" >> "$S/mac27/summary.txt"
check_ "$A" "$E"
expect_refused "a summary edited after its hash was recorded: refused" "its SHA-256 differs"
good_summaries "$A"
evidence "$E"
rm -f "$S/linux/summary.txt"
check_ "$A" "$E"
expect_refused "a summary that is gone: refused" "is not there"
good_summaries "$A"

# A path that climbs out of its folder and back, to a summary that is there.
evidence "$E"
sed 's|^macos27 results/runs/mac27/|macos27 results/runs/../runs/mac27/|' "$E" > "$T/climb.txt"
check_ "$A" "$T/climb.txt"
expect_refused "a summary named by a path with .. in it: refused, though it is there" "holds .."

# The evidence file: each platform once, the x86_64 run, and nothing else.
for slot in macos26 macos27 linux; do
	grep -v "^$slot " "$E" > "$T/less.txt"
	check_ "$A" "$T/less.txt"
	expect_refused "no line for $slot: refused" "names no summary for $slot"
done
grep -v "^x86 " "$E" > "$T/less.txt"
check_ "$A" "$T/less.txt"
expect_refused "no x86_64 line: refused" "names no x86_64 run"
{ cat "$E"; grep "^linux " "$E"; } > "$T/twice.txt"
check_ "$A" "$T/twice.txt"
expect_refused "two lines for one platform: refused" "two lines name linux"
{ cat "$E"; echo "macos28 results/runs/mac27/summary.txt $(sha256_of "$S/mac27/summary.txt")"; } > "$T/more.txt"
check_ "$A" "$T/more.txt"
expect_refused "a platform that is not one of the four: refused" "a line that is none of the four"
sed 's/^macos26 \(.*\) .*$/macos26 \1 abc/' "$E" > "$T/short.txt"
check_ "$A" "$T/short.txt"
expect_refused "a hash that is not 64 hexadecimal digits: refused" "SHA-256 on the macos26 line is not 64"
for bad in "x86 run 12 $A failure" "x86 run twelve $A success" "x86 run 12 abc success" "x86 12 $A success" "x86 run 12 $A"; do
	evidence "$T/x86.txt" "$bad"
	check_ "$A" "$T/x86.txt"
	expect_refused "the x86 line \"$bad\": refused" "the x86 line is not"
done
{ echo "# a comment"; echo; cat "$E"; } > "$T/commented.txt"
check_ "$A" "$T/commented.txt"
expect_ok "comments and blank lines in the evidence file are passed over"
check_ "$A" "$T/none.txt"
expect_refused "no evidence file: refused" "is not a file"
check_ "not-a-commit-of-this-repository" "$E"
expect_refused "a commit that is not one: refused" "is not a commit"

# ---- the evidence of an earlier commit ------------------------------------------

mkdir -p "$R/results/release-evidence"
cp "$E" "$R/results/release-evidence/earlier.txt"
echo "more words" >> "$R/docs/a.md"
echo "- an entry" >> "$R/CHANGELOG.md"
git_in add -A
git_in commit -q -m "a document, the changelog and the evidence itself"
B=$(git_in rev-parse HEAD)
check_ "$B" "$E"
expect_ok "evidence of the earlier commit, a document, the changelog and the evidence file since: kept"
echo "fn main() { run(); }" > "$R/crates/x/lib.rs"
git_in add -A
git_in commit -q -m "code"
C=$(git_in rev-parse HEAD)
check_ "$C" "$E"
expect_refused "evidence of the earlier commit, code changed since: refused" "reaches a check or the x86_64 run"
check_ "$B" "$E"
expect_ok "and the commit before the code change still keeps it"
bumped=$(echo 'version = "0.0.2"' | git_in hash-object -w --stdin)
(cd "$R" && GIT_INDEX_FILE=$T/index git read-tree "$A" && GIT_INDEX_FILE=$T/index git update-index --cacheinfo "100644,$bumped,Cargo.toml") || exit 1
V=$(git_in commit-tree -p "$A" -m "a version bump" "$(cd "$R" && GIT_INDEX_FILE=$T/index git write-tree)")
check_ "$V" "$E"
expect_refused "a bump of the version in Cargo.toml since: refused" "reaches a check or the x86_64 run"
# A change that reaches only the x86_64 run, no release check of either platform.
workflow=$(echo "name: x86" | git_in hash-object -w --stdin)
(cd "$R" && GIT_INDEX_FILE=$T/index git read-tree "$B" && GIT_INDEX_FILE=$T/index git update-index --add --cacheinfo "100644,$workflow,.github/workflows/linux-x86.yml") || exit 1
W=$(git_in commit-tree -p "$B" -m "the x86_64 workflow" "$(cd "$R" && GIT_INDEX_FILE=$T/index git write-tree)")
check_ "$W" "$E"
expect_refused "a change since that reaches only the x86_64 run: refused" "reaches a check or the x86_64 run"
# A commit that is not an ancestor: the changes on its own side are not seen by the diff.
S1=$(git_in commit-tree -p "$A" -m "a side commit" "$(git_in rev-parse "$A^{tree}")")
good_summaries "$S1"
evidence "$E" "x86 run 123456789 $S1 success"
check_ "$B" "$E"
expect_refused "evidence of a commit that is not an ancestor: refused" "is not an ancestor"
good_summaries "$A"
evidence "$E"
# An x86_64 run of a commit this repository does not hold.
other=0000000000000000000000000000000000000001
evidence "$E" "x86 run 123456789 $other success"
check_ "$A" "$E"
expect_refused "an x86_64 run of a commit that is not in the repository: refused" "is not in this repository"
# One platform's summary of an earlier commit and another's of this one.
mac_summary "$S/mac26/summary.txt" 26.0 "$B"
evidence "$E"
check_ "$B" "$E"
expect_ok "summaries of two commits, the later changing no code: each stands for the commit asked about"
mac_summary "$S/mac26/summary.txt" 26.0 "$C"
evidence "$E"
check_ "$B" "$E"
expect_refused "a summary of a later commit than the one asked about: refused" "is not an ancestor"
good_summaries "$A"
evidence "$E"

# ---- reading the x86_64 run from GitHub, when asked ------------------------------

: > "$T/gh-calls"
check_ --online "$A" "$E"
expect_ok "--online: the run is a success of the commit on x86-check: taken"
grep -q "^gh run view 123456789 --json" "$T/gh-calls" && pass "--online asks GitHub for that run alone, with gh run view" || fail "gh calls: $(cat "$T/gh-calls")"
[ "$(wc -l < "$T/gh-calls" | tr -d ' ')" = 1 ] && ! grep -q -e "workflow run" -e "api" -e "rerun" -e "cancel" "$T/gh-calls" && pass "--online makes no call but the one that reads" || fail "gh calls: $(cat "$T/gh-calls")"
gh_says="success 1111111111111111111111111111111111111111 x86-check"
check_ --online "$A" "$E"
expect_refused "--online: a run of another commit: refused" "is \"success 1111111111111111111111111111111111111111 x86-check\""
gh_says="failure $A x86-check"
check_ --online "$A" "$E"
expect_refused "--online: a run that failed: refused" "is \"failure $A x86-check\""
gh_says="success $A main"
check_ --online "$A" "$E"
expect_refused "--online: a run on another branch: refused" "x86-check"
gh_says=""
gh_down=1
check_ --online "$A" "$E"
expect_refused "--online: GitHub not answering: refused" "gh could not read the x86_64 run"
gh_down=""

# gh not installed: a PATH of the tools the script uses and no gh.
mkdir -p "$T/nogh"
for c in git awk sed grep cut wc tr shasum sha256sum openssl dirname basename cat head; do
	p=$(command -v "$c" 2> /dev/null) || continue
	case $p in /*) ln -s "$p" "$T/nogh/$c" ;; esac
done
check_nogh() {
	(
		cd "$R" || exit 99
		RELEASE_EVIDENCE_AFFECTED=$T/affected.sh PATH=$T/nogh STUB=$T /bin/sh "$script" check "$@"
	) > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
}
check_nogh --online "$A" "$E"
expect_refused "--online: gh not installed: refused, saying so" "gh is not installed"
check_nogh "$A" "$E"
expect_ok "without --online gh is not needed"

# ---- read through the release gate, as release.sh does ----------------------------
# The real script under the gate's own call: a signing passes --online and so
# needs gh to answer; a trial does not and so does not.

G=$T/gate-evidence
mkdir -p "$G"
# The gate splits its check on spaces, so the script is run from a path with none.
cp "$script" "$T/evidence-under-test.sh"
# HEAD is the commit the summaries and the run are of.
H=$(git_in rev-parse HEAD)
good_summaries "$H"
evidence "$E" "x86 run 123456789 $H success"
gate_ev() { # GATE-CALL: run in the repository with the real script as the check
	: > "$T/gh-calls"
	cp "$E" "$G/v0.0.1.txt"
	(
		cd "$R" || exit 99
		RELEASE_EVIDENCE_AFFECTED=$T/affected.sh PATH=$T/bin:$PATH STUB=$T RUN_COMMIT=$H GH_SAYS=$gh_says GH_DOWN=$gh_down GATE_EVIDENCE_CHECK="sh $T/evidence-under-test.sh check" GATE_EVIDENCE_DIR=$G sh -c ". '$here/release-gate.sh'; $1"
	) > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
}
gate_ev 'gate_evidence 0.0.1 --online'
[ "$rc" = 0 ] && grep -q "^gh run view 123456789 " "$T/gh-calls" && pass "the gate's online evidence check reads the x86_64 run from GitHub through the real script" || fail "gate online: exit $rc: $(cat "$T/err.txt") $(cat "$T/gh-calls")"
gh_says="failure $H x86-check"
gate_ev 'gate_evidence 0.0.1 --online'
[ "$rc" != 0 ] && pass "the gate's online evidence check refuses a run that failed" || fail "gate online, failed run: exit $rc"
gh_says=""
gh_down=1
gate_ev 'gate_evidence 0.0.1 --online; echo "why: $gate_why"'
grep -q "why: the release checks' evidence for HEAD is not taken: gh could not read the x86_64 run" "$T/out.txt" && pass "with gh unable to answer, the gate says the evidence is not taken, and why" || fail "gate online, gh down: $(cat "$T/out.txt") $(cat "$T/err.txt")"
gate_ev 'gate_evidence 0.0.1; echo "rc: $?"'
grep -q "^rc: 0$" "$T/out.txt" && [ ! -s "$T/gh-calls" ] && pass "the gate's offline evidence check, as a trial reads it, asks GitHub nothing though gh is down" || fail "gate offline: $(cat "$T/out.txt") $(cat "$T/gh-calls")"
gate_ev 'gate_trial 0.0.1'
[ ! -s "$T/gh-calls" ] && ! grep -q "evidence" "$T/out.txt" && pass "a trial's gates read the evidence offline: no call to gh, and no word of evidence among its reasons" || fail "gate trial: $(cat "$T/out.txt") $(cat "$T/gh-calls")"
gh_down=""
good_summaries "$A"
evidence "$E"

# ---- the hostile file --------------------------------------------------------------

big=$T/big.txt
awk 'BEGIN { for (i = 0; i < 1048576; i++) printf "x" ; printf "\n" }' > "$big"
before=$(now_ms)
check_ "$A" "$big"
after=$(now_ms)
expect_refused "an evidence file of one line of a megabyte: refused unread" "is larger than"
[ $((after - before)) -lt 200 ] && pass "a line of a megabyte is judged in $((after - before)) ms, under 200" || fail "a line of a megabyte took $((after - before)) ms"
awk 'BEGIN { for (i = 0; i < 1000000; i++) print "" }' > "$big"
before=$(now_ms)
check_ "$A" "$big"
after=$(now_ms)
expect_refused "an evidence file of a million lines: refused unread" "is larger than"
[ $((after - before)) -lt 200 ] && pass "a million lines are judged in $((after - before)) ms, under 200" || fail "a million lines took $((after - before)) ms"
awk 'BEGIN { for (i = 0; i < 30000; i++) print "#" }' > "$big"
before=$(now_ms)
check_ "$A" "$big"
after=$(now_ms)
expect_refused "30,000 lines of comments, the most the size read allows: refused for the platforms they name" "names no summary for macos26"
[ $((after - before)) -lt 200 ] && pass "the most lines the size allows are judged in $((after - before)) ms, under 200" || fail "the most lines took $((after - before)) ms"
good_summaries "$A"
awk 'BEGIN { for (i = 0; i < 1048576; i++) printf "x" ; printf "\n" }' >> "$S/mac26/summary.txt"
evidence "$E"
before=$(now_ms)
check_ "$A" "$E"
after=$(now_ms)
expect_refused "a summary with a line of a megabyte: refused unread" "is larger than"
[ $((after - before)) -lt 200 ] && pass "a summary's line of a megabyte is judged in $((after - before)) ms, under 200" || fail "a summary's line of a megabyte took $((after - before)) ms"
good_summaries "$A"
evidence "$E"

# ---- collect --------------------------------------------------------------------------

col() { (cd "$R" && PATH=$T/bin:$PATH sh "$script" collect "$@") > "$T/out.txt" 2> "$T/err.txt"; rc=$?; }
col v0.0.9 --macos26 results/runs/mac26/summary.txt --macos27 "$S/mac27/summary.txt" --linux results/runs/linux/summary.txt --x86 123456789 "$A"
F=$R/results/release-evidence/v0.0.9.txt
[ "$rc" = 0 ] && [ -f "$F" ] && pass "collect writes results/release-evidence/TAG.txt" || fail "collect: exit $rc: $(cat "$T/err.txt")"
[ "$(wc -l < "$F" | tr -d ' ')" = 4 ] && grep -q "^macos26 results/runs/mac26/summary.txt $(sha256_of "$S/mac26/summary.txt")$" "$F" && grep -q "^macos27 results/runs/mac27/summary.txt $(sha256_of "$S/mac27/summary.txt")$" "$F" && grep -q "^linux results/runs/linux/summary.txt $(sha256_of "$S/linux/summary.txt")$" "$F" && grep -q "^x86 run 123456789 $A success$" "$F" && pass "it holds a line for each of the four, a path and its SHA-256, and the x86_64 run" || fail "collected: $(cat "$F")"
check_ "$A" "$F"
expect_ok "what collect wrote is evidence check takes"
col v0.0.9 --macos26 "$S/mac26/summary.txt" --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 123456789 "$A"
[ "$rc" = 1 ] && grep -q "is there already" "$T/err.txt" && pass "collect does not write over evidence it has written" || fail "overwrite: exit $rc: $(cat "$T/err.txt")"
col --force v0.0.9 --macos26 "$S/mac26/summary.txt" --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 123456789 "$A"
[ "$rc" = 0 ] && pass "unless asked with --force" || fail "force: exit $rc: $(cat "$T/err.txt")"
col v0.0.10 --macos26 results/runs/nowhere.txt --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 123456789 "$A"
[ "$rc" = 1 ] && grep -q "is not a file" "$T/err.txt" && [ ! -e "$R/results/release-evidence/v0.0.10.txt" ] && pass "collect: a summary that is not there, refused and nothing written" || fail "missing summary: exit $rc: $(cat "$T/err.txt")"
for tag in "../x" "a b" ".hidden" "-flag" ""; do
	col "$tag" --macos26 "$S/mac26/summary.txt" --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 123456789 "$A"
	[ "$rc" != 0 ] && pass "collect: the tag \"$tag\" is refused" || fail "tag \"$tag\": exit $rc"
done
col v0.0.11 --macos26 "$S/mac26/summary.txt" --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 12x "$A"
[ "$rc" = 1 ] && grep -q "is not a number" "$T/err.txt" && pass "collect: a run that is not a number, refused" || fail "run id: exit $rc: $(cat "$T/err.txt")"
col v0.0.11 --macos26 "$S/mac26/summary.txt" --macos27 "$S/mac27/summary.txt" --linux "$S/linux/summary.txt" --x86 12 abc
[ "$rc" = 1 ] && grep -q "is not a full commit" "$T/err.txt" && pass "collect: a run's commit that is not a full commit, refused" || fail "run commit: exit $rc: $(cat "$T/err.txt")"
col v0.0.11 --macos26 "$S/mac26/summary.txt"
[ "$rc" = 2 ] && pass "collect: a use with a platform missing is a usage, exit 2" || fail "usage: exit $rc"

# Usage.
for args in "" "frobnicate" "check" "check a" "check a b c"; do
	(cd "$R" && sh "$script" $args) > /dev/null 2> "$T/err.txt"
	[ "$?" = 2 ] && pass "usage: \"$args\" is exit 2" || fail "usage \"$args\": exit $?"
done

echo "test-release-evidence: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
