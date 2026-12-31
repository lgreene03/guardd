#!/bin/sh
# The gates a release passes before anything is tested, built or signed, as
# functions scripts/release.sh calls first, each cheap, each naming itself
# when it refuses. Run from the repository root. Sourced, it only defines
# them; run as
#
#   sh scripts/release-gate.sh VERSION SEQUENCE CHANNEL
#
# it calls gate_all and says which gate refused, if one did.
#
#   clean      the working tree has no change that is not committed
#   tag        HEAD is tagged vVERSION
#   changelog  CHANGELOG.md, as HEAD has it, has a "## [VERSION]" section
#   evidence   results/release-evidence/vVERSION.txt holds the full release
#              checks of HEAD's tree, as scripts/release-evidence.sh check
#              reads them; for a release to be signed, with --online, so
#              that the x86_64 run is read from GitHub too and a missing or
#              unreachable gh refuses, and for a trial offline
#   ledger     SEQUENCE is above every sequence in results/release-ledger.txt,
#              on any channel, as HEAD has the file
#
# The ledger is a tracked file under results/, and not under packaging/, on
# purpose: scripts/affected-checks.sh says results reach no check, where a
# file under packaging/ reaches every macOS check and would make the
# evidence out of date each time a line was committed. It holds a line for
# each release signed,
#
#   CHANNEL SEQUENCE VERSION ARCHIVE-SHA256 COMMIT SIGNED-UNIX-TIME
#
# and, from the moment a sequence is taken until its manifest is signed, one
# that holds no archive or time yet,
#
#   CHANNEL SEQUENCE VERSION reserved COMMIT
#
# which counts as the sequence it names, so that a signing that fails still
# burns its sequence. The file is read from HEAD with git show, never from
# the working tree, so that an edit that is not committed cannot lower the
# bar. A line that is not one of those, in the file or among its comments and
# blank lines, refuses: the ledger is the floor of what may be signed.
# scripts/release.sh adds the reserved line to the working file before it
# signs, replaces it with the release's own line after, and prints it; the
# next --sign is then refused by the clean gate until the line is committed.
#
# What this does not show: that the ledger holds every sequence ever
# issued, which is the repository's history and whoever may push to it; and
# that a sequence is used once across a clone nobody committed from.

GATE_LEDGER=${GATE_LEDGER:-results/release-ledger.txt}
GATE_EVIDENCE_DIR=${GATE_EVIDENCE_DIR:-results/release-evidence}
# How the evidence is read: scripts/release-evidence.sh, or the stand-in a
# host test names.
GATE_EVIDENCE_CHECK=${GATE_EVIDENCE_CHECK:-"sh scripts/release-evidence.sh check"}

gate_say() {
	printf 'release-gate: the %s gate refuses: %s\n' "$1" "$2" >&2
}

# Each gate sets gate_why to its reason and returns 1 when it refuses.
gate_why=""

gate_clean() {
	gate_why=""
	if [ -n "$(git status --porcelain)" ]; then
		gate_why="the working tree has changes that are not committed"
		return 1
	fi
}

gate_tag() {
	gate_why=""
	git tag --points-at HEAD | grep -qx "v$1" || {
		gate_why="HEAD is not tagged v$1"
		return 1
	}
}

gate_changelog() {
	gate_why=""
	git show HEAD:CHANGELOG.md 2> /dev/null | grep -q "^## \[$1\]" || {
		gate_why="CHANGELOG.md has no section for $1"
		return 1
	}
}

# gate_evidence VERSION [--online]: with --online the check also reads the
# x86_64 run from GitHub, and refuses where it cannot.
gate_evidence() {
	gate_why=""
	gate_out=$($GATE_EVIDENCE_CHECK ${2:+"$2"} HEAD "$GATE_EVIDENCE_DIR/v$1.txt" 2>&1) || {
		gate_why="the release checks' evidence for HEAD is not taken: $(printf '%s\n' "$gate_out" | head -n 1 | sed 's/^release-evidence: refused: //')"
		return 1
	}
}

# gate_ledger SEQUENCE: SEQUENCE is above every one in the ledger HEAD has.
gate_ledger() {
	gate_why=""
	gate_text=$(git show "HEAD:$GATE_LEDGER" 2> /dev/null) || {
		gate_why="HEAD has no $GATE_LEDGER, so no sequence is known to be above the earlier ones"
		return 1
	}
	case $1 in
	'' | 0* | *[!0-9]*)
		gate_why="the sequence $1 is not a whole number above 0 without leading zeros"
		return 1
		;;
	esac
	[ "${#1}" -le 18 ] || {
		gate_why="the sequence $1 is too long"
		return 1
	}
	gate_floor=$(printf '%s\n' "$gate_text" | awk -v want="$1" '
		function hex(s, n) { return length(s) == n && s !~ /[^0-9a-f]/ }
		function digits(s) { return s != "" && s !~ /[^0-9]/ && s !~ /^0/ && length(s) <= 18 }
		function above(a, b) { return length(a) > length(b) || (length(a) == length(b) && a "" > b "") }
		/^#/ || /^[ \t]*$/ { next }
		{
			signed = NF == 6 && hex($4, 64) && hex($5, 40) && digits($6)
			reserved = NF == 5 && $4 == "reserved" && hex($5, 40)
			if (!(signed || reserved) || $1 !~ /^[a-z0-9-]+$/ || !digits($2) || $3 !~ /^[0-9A-Za-z.+-]+$/) { print "BAD " NR; bad = 1; exit 1 }
			if (above($2, top)) top = $2
		}
		END { if (!bad) print "TOP " (top == "" ? "0" : top) " " (above(want, top) ? "above" : "not") }') || {
		gate_why="$GATE_LEDGER has a line that is not CHANNEL SEQUENCE VERSION ARCHIVE-SHA256 COMMIT SIGNED-TIME, nor CHANNEL SEQUENCE VERSION reserved COMMIT (line $(printf '%s\n' "$gate_floor" | sed -n 's/^BAD //p' | head -n 1))"
		return 1
	}
	case $gate_floor in
	"TOP "*" above") return 0 ;;
	esac
	gate_top=${gate_floor#TOP }
	gate_why="the sequence $1 is not above ${gate_top% *}, the highest in $GATE_LEDGER, on any channel"
	return 1
}

# gate_all VERSION SEQUENCE CHANNEL: every gate, the cheapest first, stopping
# at the first that refuses and naming it. It is the gate of a release to be
# signed, so the evidence is read online.
gate_all() {
	for gate in clean tag changelog evidence ledger; do
		case $gate in
		clean) gate_clean ;;
		tag) gate_tag "$1" ;;
		changelog) gate_changelog "$1" ;;
		evidence) gate_evidence "$1" --online ;;
		ledger) gate_ledger "$2" ;;
		esac || {
			gate_say "$gate" "$gate_why"
			return 1
		}
	done
}

# gate_trial VERSION: the reasons a release of VERSION could not be signed
# from this tree, joined by "; ", of every gate that needs no sequence; none
# when there are none.
gate_trial() {
	trial_why=""
	for gate in clean tag changelog evidence; do
		case $gate in
		clean) gate_clean ;;
		tag) gate_tag "$1" ;;
		changelog) gate_changelog "$1" ;;
		evidence) gate_evidence "$1" ;;
		esac || trial_why="${trial_why:+$trial_why; }$gate_why"
	done
	printf '%s' "$trial_why"
}

# The line that takes a sequence before its manifest is signed:
# gate_reserve_line CHANNEL SEQUENCE VERSION COMMIT.
gate_reserve_line() {
	printf '%s %s %s reserved %s\n' "$1" "$2" "$3" "$4"
}

# The line of a release signed, for the ledger: gate_line CHANNEL SEQUENCE
# VERSION MANIFEST COMMIT, the archive's hash and the time of signing read
# from the manifest.
gate_line() {
	line_sha=$(sed -n 's/^ *"archive_sha256": "\([0-9a-f]*\)",*$/\1/p' "$4")
	line_time=$(sed -n 's/^ *"signed_unix": \([0-9]*\),*$/\1/p' "$4")
	[ -n "$line_sha" ] && [ -n "$line_time" ] || return 1
	printf '%s %s %s %s %s %s\n' "$1" "$2" "$3" "$line_sha" "$5" "$line_time"
}

case ${0##*/} in
release-gate.sh)
	[ "$#" -eq 3 ] || {
		echo "usage: release-gate.sh VERSION SEQUENCE CHANNEL" >&2
		exit 2
	}
	gate_all "$1" "$2" "$3" && echo "release-gate: every gate passed for $1, sequence $2, channel $3"
	;;
esac
