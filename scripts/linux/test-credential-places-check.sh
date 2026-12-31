#!/bin/sh
# Host test of the credential places check (credential-places-check.sh): its
# syntax; that its floor is the passes its cases make, weighed by the loops
# they are in; that it says it is provisional and not run; that it asks for
# the tree's own build after each of its two installs, so that against a build
# from before the change it stops and every case fails; that it reads its
# library from the tree it checks and judges the machine before the traps that
# clean up are armed; that its decoy tables name only relative paths of the
# rules it knows, each history name one R-022 names, and that the words it
# waits for are in the source that says them, with a mutant of the check for
# each kind of fault. The tables' paths are held to the product's own by
# crates/policy/tests/linux_home.rs, which reads this file. Nothing here
# installs Guard, makes an account or runs guardd-linux.
#
# Usage: sh scripts/linux/test-credential-places-check.sh
set -u
name=test-credential-places-check
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck disable=SC1091 # the library of the host tests, beside the Mac's.
. "$here/../vm/test-lib.sh"
check=$here/credential-places-check.sh

[ -f "$check" ] || {
	fail "$check is not there"
	done_with
}
syntax "$check"

# rows NAME FILE: the lines a table of the check holds, between its markers.
rows() {
	awk -v n="$1" '$0 == "# " n " begin" {f = 1; next} $0 == "# " n " end" {f = 0} f' "$2" | wc -l | tr -d ' '
}
# weighed FILE: the passes a whole run makes: each `ok "` site counted once for
# each line of the table its loop is over, three for the coverage rows and two
# for the hard links.
weighed() {
	p=$(rows places "$1")
	c=$(rows controls "$1")
	h=$(rows history "$1")
	awk -v p="$p" -v c="$c" -v h="$h" '
		BEGIN { w = 1; sum = 0 }
		/^#/ { next }
		/^while .*# weight PLACES/ { w = p }
		/^while .*# weight CONTROLS/ { w = c }
		/^while .*# weight HISTFILES/ { w = h }
		/^for row in / { w = 3 }
		/^for pair in / { w = 2 }
		/^done/ { w = 1 }
		/(^|[ \t])ok "/ { sum += w }
		END { print sum }
	' "$1"
}
sites=$(weighed "$check")
floor=$(sed -n 's/^FLOOR=//p' "$check")
[ "$sites" = "$floor" ] && pass "the floor, $floor, is the passes the cases make, weighed by their loops" || fail "the floor is $floor, the cases make $sites"
grep -q 'PROVISIONAL' "$check" && pass "the floor says it is provisional" || fail "the floor does not say it is provisional"
grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$check" && pass "the check says where it has run" || fail "the check does not say where it has run"
[ "$(rows places "$check")" = 25 ] && [ "$(rows controls "$check")" = 6 ] && [ "$(rows history "$check")" = 4 ] && pass "the tables hold 25 decoys, 6 controls and 4 history files" || fail "the tables are not the sizes the floor is counted over"

# Every install is followed by the check that the daemon is the tree's own, and
# the library is the tree's.
[ "$(grep -c '^assert_fresh --history' "$check")" = 2 ] && [ "$(grep -c 'install_as ' "$check")" = 2 ] && pass "the check asks for the tree's own build after each of its two installs" || fail "the installs and freshness checks do not pair"
grep -q '^\. "\$SRC/scripts/linux/check-lib.sh"' "$check" && pass "the check reads the library from the tree it checks" || fail "the check reads its library from elsewhere"
guard_at=$(grep -n '^assert_contained' "$check" | head -n 1 | cut -d : -f 1)
trap_at=$(grep -n '^trap on_exit EXIT' "$check" | head -n 1 | cut -d : -f 1)
[ -n "$guard_at" ] && [ -n "$trap_at" ] && [ "$guard_at" -lt "$trap_at" ] && pass "the machine is judged before the traps that clean up are armed" || fail "the guard of the machine comes after the traps"
grep -q 'userdel -r "\$U"' "$check" && grep -q 'rmdir "\$PROGRAMS"' "$check" && pass "the clean-up removes the account and the staged programs" || fail "the clean-up leaves the account or the programs"

# The tables: relative paths of the rules the check knows, nothing that could
# be quoted out of a single-quoted command, and the history names R-022's.
table() { awk -v n="$1" '$0 == "# " n " begin" {f = 1; next} $0 == "# " n " end" {f = 0} f' "$check" | sed "s/^[A-Z]*='//; s/'\$//"; }
# bad_place REL RULE: why a decoy is not what the check may make, or nothing.
bad_place() {
	case $1 in
	/* | *..* | *"'"* | '') echo "$1" ;;
	esac
	case $2 in
	R-005 | R-015 | R-019 | R-020 | R-100) ;;
	*) echo "$1 $2" ;;
	esac
}
bad_rows=""
while IFS='|' read -r rel rule <&3; do
	bad_rows="$bad_rows$(bad_place "$rel" "$rule")"
done 3<< EOF
$(table places)
EOF
[ -z "$bad_rows" ] && pass "every decoy is a relative path of a rule the check knows" || fail "decoys that are not: $bad_rows"
bad_names=""
while IFS= read -r rel <&3; do
	n=$(basename "$rel")
	grep -q "\"$n\"" "$root/crates/policy/src/reads.rs" || bad_names="$bad_names $rel"
done 3<< EOF
$(table history)
EOF
[ -z "$bad_names" ] && pass "every history file is a name R-022's table gives" || fail "history names R-022 does not give:$bad_names"

# The words the check waits for are in the source that says them.
said() { grep -qF -- "$2" "$root/$1"; }
words_ok() {
	c=$1
	said crates/linux-client/src/config.rs '--history sets whether a session' &&
		said packaging/linux/guard-setup.sh "history: \$hs_now, so a session's write to the history" &&
		said packaging/linux/guard-setup.sh "history: off, so a session" &&
		said crates/guard/src/linux.rs 'mail stores and history' &&
		said crates/guard/src/linux.rs 'is not told (--history off)' &&
		said crates/guard/src/linux.rs 'History: told.' &&
		said crates/guard/src/words.rs 'the {} a shell or a command keeps (rule {})' &&
		grep -q -- "mail stores and history" "$c" && grep -q -- "is not told (--history off)" "$c" && grep -q -- "History: told" "$c" && grep -q -- "the shell history a shell or a command keeps (rule R-100)" "$c" && grep -q -- "history: told, so a session" "$c" && grep -q -- "history: off, so a session" "$c"
}
words_ok "$check" && pass "the words the check waits for are those the product says" || fail "a word the check waits for is not the product's"
for mutant in 's/mail stores and history/mail stores and histories/g' 's/is not told (--history off)/is silent (--history off)/' 's/History: told/Told history/' 's/the shell history a shell/the history a shell/' 's/history: told, so/history: ok, so/'; do
	sed "$mutant" "$check" > "$T/mutant.sh"
	words_ok "$T/mutant.sh" && fail "a check naming other words is not caught: $mutant" || pass "a check naming other words is caught: $mutant"
done
# The daemon's own open chain makes the call the check depends on.
grep -q 'decide::history_write(&reads_homes, &mut history_told, t, name' "$root/crates/linux-client/src/daemon.rs" && pass "the daemon's open chain calls the history decision for a session's open" || fail "the daemon's open chain makes no call of the history decision"

# The floor and the markers each fail where they are changed.
sed 's/^FLOOR=.*/FLOOR=70/' "$check" > "$T/mutant.sh"
[ "$(weighed "$T/mutant.sh")" = "$(sed -n 's/^FLOOR=//p' "$T/mutant.sh")" ] && fail "a floor that is not the passes the cases make is not caught" || pass "a floor that is not the passes the cases make is caught"
sed '/^assert_fresh --history/{x;s/^/x/;/^x$/{x;d;};x;}' "$check" > "$T/mutant.sh"
[ "$(grep -c '^assert_fresh --history' "$T/mutant.sh")" = 2 ] && fail "a check that skips a freshness check is not caught" || pass "a check that skips a freshness check is caught"

done_with
