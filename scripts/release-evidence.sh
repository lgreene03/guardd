#!/bin/sh
# What the release checks showed, written down and read back before a
# release is signed.
#
#   release-evidence.sh collect [--dir DIR] [--force] TAG
#       --macos26 SUMMARY --macos27 SUMMARY --linux SUMMARY --x86 RUNID COMMIT
#   release-evidence.sh check [--online] COMMIT FILE
#
# collect writes DIR/TAG.txt, by default results/release-evidence/TAG.txt,
# which names, one line for each of macOS 26, macOS 27, Linux on arm64 and
# the x86_64 run, the summary a full release check wrote and its SHA-256, or
# the GitHub run of .github/workflows/linux-x86.yml on a push to x86-check:
#
#   macos26 results/release-DATE-NAME-macos26/summary.txt SHA256
#   macos27 results/release-DATE-NAME-macos27/summary.txt SHA256
#   linux results/linux-DATE-NAME/summary.txt SHA256
#   x86 run RUNID COMMIT success
#
# check refuses unless, for each of the four, COMMIT's tree has been shown:
#
#   - the summary named is there and still has the SHA-256 recorded;
#   - it is the full tier, the line "Tier: full, the release check." and no
#     branch tier nor named subset, and no check line says FAIL or skip;
#   - it names the tree, "Tree: COMMIT", with no uncommitted change, and a
#     macOS summary says "Tree at the end: unchanged";
#   - its last line says every check passed;
#   - a macOS summary names ProductVersion 26 or 27 as its slot says, and a
#     Linux summary an arm64 guest;
#   - the x86_64 line says success for a commit.
#
# The commit a summary or the x86_64 run names may be an earlier one, E, only
# if E is an ancestor of COMMIT and scripts/affected-checks.sh E COMMIT says
# no Linux check, no macOS check and no x86_64 run is reached: the commit
# that holds the evidence, and an edit of a document, then keep it, and a
# change to what is built, a bump of the version in Cargo.toml among it,
# does not. With --online the x86_64 run is also read from GitHub, with
# gh run view, which reads and changes nothing; with no --online nothing is
# fetched. A file larger than 64 KiB is refused unread, so no hostile file
# costs more than its size.
#
# What this does not show: that a summary was not written by hand. It reads
# what the release checks wrote and what a git repository holds; the key
# that signs a release, and who may hold it, are not here.
#
# Exit status: 0 for evidence taken, 1 for a refusal, 2 for a use that is
# not one of the above.
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
# scripts/affected-checks.sh, or the stand-in a host test names.
AFFECTED=${RELEASE_EVIDENCE_AFFECTED:-$here/affected-checks.sh}
LARGEST=65536
SUMMARY_LARGEST=262144

usage() {
	cat >&2 << 'EOF'
usage: release-evidence.sh collect [--dir DIR] [--force] TAG --macos26 SUMMARY --macos27 SUMMARY --linux SUMMARY --x86 RUNID COMMIT
       release-evidence.sh check [--online] COMMIT FILE
EOF
	exit 2
}
refuse() {
	echo "release-evidence: refused: $*" >&2
	exit 1
}
die() {
	echo "release-evidence: $*" >&2
	exit 1
}

hex40() {
	case $1 in
	*[!0-9a-f]*) return 1 ;;
	esac
	[ "${#1}" = 40 ]
}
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

toplevel() {
	git rev-parse --show-toplevel 2> /dev/null || die "not in a git repository"
}

# ---- collect --------------------------------------------------------------

collect() {
	dir=""
	force=no
	while [ $# -gt 0 ]; do
		case $1 in
		--dir)
			[ $# -ge 2 ] || usage
			dir=$2
			shift 2
			;;
		--force)
			force=yes
			shift
			;;
		-*) break ;;
		*) break ;;
		esac
	done
	[ $# -ge 1 ] || usage
	tag=$1
	shift
	case $tag in
	'' | *[!A-Za-z0-9._-]* | .* | -*) die "the tag $tag is not a name of letters, digits, dots, dashes and underscores" ;;
	esac
	mac26=""
	mac27=""
	lin=""
	run_id=""
	run_commit=""
	while [ $# -gt 0 ]; do
		case $1 in
		--macos26)
			[ $# -ge 2 ] || usage
			mac26=$2
			shift 2
			;;
		--macos27)
			[ $# -ge 2 ] || usage
			mac27=$2
			shift 2
			;;
		--linux)
			[ $# -ge 2 ] || usage
			lin=$2
			shift 2
			;;
		--x86)
			[ $# -ge 3 ] || usage
			run_id=$2
			run_commit=$3
			shift 3
			;;
		*) usage ;;
		esac
	done
	[ -n "$mac26" ] && [ -n "$mac27" ] && [ -n "$lin" ] && [ -n "$run_id" ] || usage
	top=$(toplevel) || exit 1
	[ -n "$dir" ] || dir=$top/results/release-evidence
	case $run_id in '' | *[!0-9]*) die "the run $run_id is not a number" ;; esac
	hex40 "$run_commit" || die "the x86_64 run's commit $run_commit is not a full commit"
	lines=""
	for pair in "macos26 $mac26" "macos27 $mac27" "linux $lin"; do
		slot=${pair%% *}
		path=${pair#* }
		[ -f "$path" ] || die "the $slot summary $path is not a file"
		abs=$(cd "$(dirname "$path")" && pwd -P)/$(basename "$path")
		case $abs in
		"$top"/*) rec=${abs#"$top"/} ;;
		*) rec=$abs ;;
		esac
		case $rec in *[[:space:]]* | *..*) die "the $slot summary's path $rec holds a space or .., which the record cannot hold" ;; esac
		[ "$(size_of "$path")" -le "$SUMMARY_LARGEST" ] || die "the $slot summary is larger than $SUMMARY_LARGEST bytes"
		lines="$lines$slot $rec $(sha256_of "$path")
"
	done
	lines="${lines}x86 run $run_id $run_commit success
"
	mkdir -p "$dir" || die "cannot make $dir"
	file=$dir/$tag.txt
	if [ -e "$file" ] && [ "$force" = no ]; then
		die "$file is there already; it is evidence, so it is not written over without --force"
	fi
	printf '%s' "$lines" > "$file" || die "cannot write $file"
	echo "release-evidence: wrote $file"
}

# ---- check ----------------------------------------------------------------

# Whether the evidence of the commit $1 counts for $full: it is that commit,
# or an ancestor of it from which no check of either platform and no x86_64
# run is reached. The first reason it does not is in $why.
why=""
covered() {
	[ "$1" != "$full" ] || return 0
	hex40 "$1" || {
		why="$1 is not a full commit"
		return 1
	}
	git cat-file -e "$1^{commit}" 2> /dev/null || {
		why="the commit $1 is not in this repository"
		return 1
	}
	git merge-base --is-ancestor "$1" "$full" 2> /dev/null || {
		why="the commit $1 is not an ancestor of $full, so what changed since it is not known"
		return 1
	}
	reached=$(cd "$top" && "$AFFECTED" "$1" "$full" 2> /dev/null) || {
		why="scripts/affected-checks.sh could not say what $1 to $full reaches"
		return 1
	}
	verdict=$(printf '%s\n' "$reached" | awk '
		$0 == "linux: none" { l = 1 }
		$0 == "macos: none" { m = 1 }
		$0 == "x86: no" { x = 1 }
		END { print (l && m && x) ? "none" : "reached" }')
	[ "$verdict" = none ] || {
		why="a change since the commit $1 reaches a check or the x86_64 run"
		return 1
	}
	return 0
}

# facts SLOT FILE: one line of what a summary says, as words that hold no
# text of the file but a commit, a count or a name of ours.
facts() {
	awk -v slot="$1" '
	function hex40(s) { return length(s) == 40 && s !~ /[^0-9a-f]/ }
	BEGIN { tier = 0; tiers = 0; trees = 0; commit = "none"; clean = 0; ends = 0; endok = 0; fails = 0; skips = 0; passes = 0; prod = "none"; arm = 0; guests = 0; head = 0 }
	NR == 1 { if (slot == "linux" ? ($0 ~ /^Release check \(Linux\), /) : ($0 ~ /^Release check, /)) head = 1 }
	{ last = $0 }
	/^Tier:/ { tiers++; if ($0 == "Tier: full, the release check.") tier++ }
	/^Tree: / {
		trees++
		c = $2
		sub(/,$/, "", c)
		if (hex40(c)) commit = c
		if (slot == "linux") { if ($0 == "Tree: " c ", as git archive gives HEAD") clean = 1 }
		else if ($0 == "Tree: " c ", the working tree as scripts/vm/sync.sh copies it, with no uncommitted change") clean = 1
	}
	/^Tree at the end:/ { ends++; if ($0 == "Tree at the end: unchanged") endok++ }
	/^[A-Za-z0-9_.-]+ +(pass|FAIL|skip) +[0-9]+s  / { if ($2 == "pass") passes++; else if ($2 == "FAIL") fails++; else skips++ }
	NR == 2 && slot != "linux" { for (i = 1; i < NF; i++) if ($i == "ProductVersion:") { prod = $(i + 1); sub(/\..*/, "", prod); if (prod !~ /^[0-9]+$/) prod = "none" } }
	/^Guest: / { guests++; if ($0 ~ / (aarch64|arm64)(,| |$)/) arm = 1 }
	END {
		okend = (slot == "linux") ? 1 : (ends == 1 && endok == 1)
		okverdict = (last ~ /^Release check in [A-Za-z0-9._-]+: every check passed\.$/)
		print head, tier, tiers, trees, clean, okend, fails, skips, passes, okverdict, prod, guests, arm, commit
	}' "$2"
}

check() {
	online=no
	if [ "${1:-}" = --online ]; then
		online=yes
		shift
	fi
	[ $# -eq 2 ] || usage
	want=$1
	file=$2
	top=$(toplevel) || exit 1
	full=$(git rev-parse --verify "$want^{commit}" 2> /dev/null) || refuse "$want is not a commit of this repository"
	[ -f "$file" ] || refuse "$file is not a file"
	[ "$(size_of "$file")" -le "$LARGEST" ] || refuse "$file is larger than $LARGEST bytes, so it is not read"
	parsed=$(awk '
	function hex40(s) { return length(s) == 40 && s !~ /[^0-9a-f]/ }
	function hex64(s) { return length(s) == 64 && s !~ /[^0-9a-f]/ }
	function bad(m) { print "BAD " m; exit 1 }
	/^#/ || /^[ \t]*$/ { next }
	$1 == "macos26" || $1 == "macos27" || $1 == "linux" {
		if (NF != 3) bad("the " $1 " line is not `" $1 " PATH SHA256`")
		if (seen[$1]++) bad("two lines name " $1)
		if (!hex64($3)) bad("the SHA-256 on the " $1 " line is not 64 hexadecimal digits")
		print "S " $1 " " $2 " " $3
		next
	}
	$1 == "x86" {
		if (NF != 5 || $2 != "run" || $3 !~ /^[0-9]+$/ || !hex40($4) || $5 != "success") bad("the x86 line is not `x86 run RUNID COMMIT success`")
		if (seen["x86"]++) bad("two lines name x86")
		print "X " $3 " " $4
		next
	}
	{ bad("a line that is none of the four") }
	' "$file") || {
		refuse "$file: $(printf '%s\n' "$parsed" | sed -n 's/^BAD //p' | head -n 1)"
	}
	for slot in macos26 macos27 linux; do
		printf '%s\n' "$parsed" | grep -q "^S $slot " || refuse "$file names no summary for $slot"
	done
	printf '%s\n' "$parsed" | grep -q '^X ' || refuse "$file names no x86_64 run"
	report=""
	for slot in macos26 macos27 linux; do
		rec=$(printf '%s\n' "$parsed" | sed -n "s/^S $slot //p")
		path=${rec%% *}
		recorded=${rec#* }
		case $path in
		*..*) refuse "the $slot summary's path $path holds .." ;;
		/*) real=$path ;;
		*) real=$top/$path ;;
		esac
		[ -f "$real" ] || refuse "the $slot summary $path is not there"
		[ "$(size_of "$real")" -le "$SUMMARY_LARGEST" ] || refuse "the $slot summary $path is larger than $SUMMARY_LARGEST bytes"
		[ "$(sha256_of "$real")" = "$recorded" ] || refuse "the $slot summary $path is not as it was recorded: its SHA-256 differs, so it was edited or replaced"
		set -- $(facts "$slot" "$real")
		f_head=$1 f_tier=$2 f_tiers=$3 f_trees=$4 f_clean=$5 f_end=$6 f_fails=$7 f_skips=$8 f_passes=$9
		shift 9
		f_verdict=$1 f_prod=$2 f_guests=$3 f_arm=$4 f_commit=$5
		[ "$f_head" = 1 ] || refuse "the $slot summary $path does not begin as a release check's does"
		[ "$f_tier" = 1 ] && [ "$f_tiers" = 1 ] || refuse "the $slot summary $path is not the full release check: its tier is not the line \"Tier: full, the release check.\", it is a branch tier or a subset of the checks"
		[ "$f_trees" = 1 ] && [ "$f_commit" != none ] || refuse "the $slot summary $path names no tree"
		[ "$f_clean" = 1 ] || refuse "the $slot summary $path names a tree with an uncommitted change in the working tree, or a tree in words that are not a release check's"
		[ "$f_end" = 1 ] || refuse "the $slot summary $path says the tree changed during the run, or does not say it did not"
		[ "$f_fails" = 0 ] || refuse "the $slot summary $path has a check that failed"
		[ "$f_skips" = 0 ] || refuse "the $slot summary $path has a check that was skipped"
		[ "$f_passes" -ge 1 ] || refuse "the $slot summary $path has no check that passed"
		[ "$f_verdict" = 1 ] || refuse "the $slot summary $path does not end by saying every check passed"
		case $slot in
		macos26) [ "$f_prod" = 26 ] || refuse "the $slot summary $path is of macOS $f_prod, not 26" ;;
		macos27) [ "$f_prod" = 27 ] || refuse "the $slot summary $path is of macOS $f_prod, not 27" ;;
		linux) { [ "$f_guests" = 1 ] && [ "$f_arm" = 1 ]; } || refuse "the $slot summary $path is not of one arm64 guest" ;;
		esac
		covered "$f_commit" || refuse "the $slot summary $path is of the tree $f_commit, which does not stand for $full: $why"
		report="$report  $slot: $path, the tree $f_commit
"
	done
	x=$(printf '%s\n' "$parsed" | sed -n 's/^X //p')
	run_id=${x%% *}
	run_commit=${x#* }
	covered "$run_commit" || refuse "the x86_64 run $run_id is of the commit $run_commit, which does not stand for $full: $why"
	if [ "$online" = yes ]; then
		command -v gh > /dev/null 2>&1 || refuse "gh is not installed, so the x86_64 run $run_id cannot be read from GitHub"
		said=$(gh run view "$run_id" --json conclusion,headSha,headBranch --jq '.conclusion + " " + .headSha + " " + .headBranch' 2> /dev/null) || refuse "gh could not read the x86_64 run $run_id"
		[ "$said" = "success $run_commit x86-check" ] || refuse "GitHub says the x86_64 run $run_id is \"$said\", not a success of $run_commit on x86-check"
	fi
	echo "release-evidence: $full has its evidence in $file"
	printf '%s' "$report"
	echo "  x86: the run $run_id, of the commit $run_commit$([ "$online" = yes ] && echo ', read from GitHub')"
}

[ $# -ge 1 ] || usage
mode=$1
shift
case $mode in
collect) collect "$@" ;;
check) check "$@" ;;
*) usage ;;
esac
