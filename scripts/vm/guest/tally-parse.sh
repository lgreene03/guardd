#!/bin/sh
# The guest's own parser of one tally line (`Tally::line` in
# crates/analyse/src/run.rs), used by analyse.sh's watch-start, report,
# counts, model-counts and staging-judge cases. Pure function definitions
# only, nothing executed at the top level, so this is sourced, never run:
# `. "$(dirname "$0")/tally-parse.sh"`. Kept apart from analyse.sh itself
# so a host test (crates/analyse/src/run.rs, tests::the_guest_shell_parser_
# reads_every_field_tally_line_writes) can source it on its own and check
# it against a real `Tally::line()`, field for field, rather than this
# parser and that format string drifting apart unnoticed the way they once
# did when `staging` was added to the line with no matching change here.

# field LINE BEFORE AFTER: the number between BEFORE and AFTER in a tally
# line.
field() { printf '%s\n' "$1" | sed -n "s/.*$2 \([0-9][0-9]*\)$3.*/\1/p" | head -n 1; }

# read_tally LINE: the counts of a tally line, from watch's report or once.
read_tally() {
	t_windows="$(field "$1" ': windows' ' gated')"
	t_gated="$(field "$1" ' gated' ' (refused')"
	t_refused="$(field "$1" '(refused' ', told')"
	t_told="$(field "$1" ', told' ', hidden places')"
	t_hidden="$(field "$1" ', hidden places' ', credential names')"
	t_names="$(field "$1" ', credential names' ', staging')"
	t_staging="$(field "$1" ', staging' ') asked')"
	t_asked="$(field "$1" ') asked' ' suspicious')"
	t_suspicious="$(field "$1" ' suspicious' ' ordinary')"
	t_ordinary="$(field "$1" ' ordinary' ' bad answers')"
	t_bad_answers="$(field "$1" ' bad answers' ' failed')"
	t_failed="$(field "$1" ' failed' ' not asked')"
	t_not_asked="$(field "$1" ' not asked' ' (no model')"
	t_no_model="$(field "$1" '(no model' ', hourly limit')"
	t_dropped="$(field "$1" ', dropped' ') bad lines')"
	t_bad_lines="$(field "$1" ' bad lines' '')"
	for v in "$t_windows" "$t_gated" "$t_refused" "$t_told" "$t_hidden" "$t_names" "$t_staging" "$t_asked" "$t_suspicious" \
		"$t_ordinary" "$t_bad_answers" "$t_failed" "$t_not_asked" "$t_no_model" "$t_dropped" "$t_bad_lines"; do
		[ -n "$v" ] || return 1
	done
}

# The counts two runs must agree on: windows, gated, and each reason.
gate_key() {
	read_tally "$1" || { echo unreadable; return; }
	echo "windows $t_windows gated $t_gated (refused $t_refused, told $t_told, hidden places $t_hidden, credential names $t_names, staging $t_staging)"
}
