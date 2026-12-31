#!/bin/sh
# Host test of the check of installed agents (agents-found-check.sh): its
# syntax; its floor against its cases; its table of stand-ins against the one
# of installs; what it takes away of a home and what it leaves; the shell the
# stand-ins are given, run by sh over decoys in a folder of this test's own;
# and what it must not do. No root, no VM, no daemon.
# Usage: sh scripts/linux/test-agents-found-check.sh
set -u
name=test-agents-found-check
passes=0
fails=0
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
script=$here/agents-found-check.sh
installs=$here/../../packaging/linux/agent-installs.tsv
want() {
	if [ "$1" = "$2" ]; then
		passes=$((passes + 1))
		printf 'pass: %s\n' "$3"
	else
		fails=$((fails + 1))
		printf 'FAIL: %s: want %s, got %s\n' "$3" "$2" "$1"
	fi
}
done_() {
	echo "$name: $passes passed, $fails failed"
	[ "$fails" = 0 ]
}
[ "$(id -u)" != 0 ] || {
	echo "run as an ordinary user: the check is read as a library only then"
	exit 2
}
T=$(mktemp -d /tmp/$name.XXXXXX) || exit 1
T=$(cd "$T" && pwd -P)
want "$(sh -n "$script" 2>&1)" "" "the check is sound shell"
want "$(AGENTS_FOUND_CHECK_LIB=2 sh "$script" 2>&1 | grep -c 'is for the host test')" 1 "another use of it as a library is refused, saying so"
AGENTS_FOUND_CHECK_LIB=1
# shellcheck source=scripts/linux/agents-found-check.sh
. "$script"

echo "== the table of stand-ins"
# Each is an install of the other table, but for its version and hash.
plain() { sed -e 's/[0-9][0-9]*\.[0-9][0-9.]*/V/g' -e 's|/_npx/[0-9a-f]*/|/_npx/H/|'; }
wrong=$(printf '%s\n' "$STANDINS" | while IFS='|' read -r where kind login; do
	path=$(printf '%s' "$where" | plain)
	awk -F '\t' '!/^#/ {sub("^~/", "", $5); sub("^/home/linuxbrew/", "", $5); print $5 "|" $1 "|" $8}' "$installs" | plain | grep -F -x -q "$path|$kind|$login" || echo "$where"
done)
want "$wrong" "" "each stand-in is where an install puts the program, of its kind, and reads its login as the row says"
want "$(awk -F '\t' '$1 == "claude_code" && $5 == "'"$SYSTEM"'" {n++} END {print (n > 0) ? "yes" : "no"}' "$installs")" yes "and so is $SYSTEM"

want "$(printf '%s\n' "$STANDINS" | grep -c -F "$CODEX|codex|yes")" 1 "the Codex that writes another agent's program is one of them"

echo "== the floor"
rows=$(printf '%s\n' "$STANDINS" | wc -l | tr -d ' ')
kept=$(printf '%s\n' "$STANDINS" | grep -c '|yes$')
own=$(sed -n 's/^for where in \(.*\); do$/\1/p' "$script" | wc -w | tr -d ' ')
# After the loops, each line that starts a judgement of one case.
after=$(sed -n '/^# ---- guard status/,$p' "$script" | grep -c -E '^(own|held|not_own) |^if .*then ok |^if .*; else ok ')
want "$FLOOR" $((1 + 3 * rows + 3 + 1 + 2 * kept + own + after)) "the floor is every case: the install, three a stand-in, $SYSTEM's three, gemini's, two writes of each kept one, $own by Claude Code itself and $after more"
want "$(sed -n 's/^agentsfound://p' "$here/release-check.sh")" "$FLOOR" "and the Linux release check asks for it"

echo "== what it takes away"
home=$T/home
made_files | while IFS= read -r f; do
	mkdir -p "$home/$(dirname "$f")"
	echo decoy > "$home/$f"
done
want "$(take_home "$home"; echo $?)" 0 "a home of what the check makes is taken away"
want "$([ -e "$home" ] && echo there)" "" "whole"
mkdir -p "$home/.vscode/extensions/other" "$T/elsewhere/credentials-folder"
echo kept > "$home/.vscode/extensions/other/file"
echo kept > "$T/elsewhere/credentials"
ln -s "$T/elsewhere" "$home/.aws"
want "$(take_home "$home" | grep -c 'extensions/other/file$')" 1 "a file the check did not make is said"
want "$(cat "$home/.vscode/extensions/other/file" "$T/elsewhere/credentials" | tr '\n' ' ')" "kept kept " "and left, and so is what a link leads to"
rm -f "$home/.aws" "$home/.vscode/extensions/other/file" "$T/elsewhere/credentials"
rmdir "$home/.vscode/extensions/other" "$home/.vscode/extensions" "$home/.vscode" "$home" "$T/elsewhere/credentials-folder" "$T/elsewhere"

echo "== the account it acts as"
# The check's own clean, from its text, with the machine stood in for: SAYS is
# the account's comment and home, or empty for no such account. Gives its exit
# status and what it called.
eval "$(sed -n '/^clean() {$/,/^}$/p' "$script")"
cleaned() {
	(
		says=$1
		SYSTEM=$T/none
		PROGRAMS=$T/none
		id() { [ -n "$says" ]; }
		getent() { echo "$U:x:1001:1001:$says:/bin/bash"; }
		pkill() { echo pkill >> "$T/calls"; }
		sleep() { :; }
		userdel() { echo userdel >> "$T/calls"; }
		take_home() { echo take_home >> "$T/calls"; }
		: > "$T/calls"
		clean > /dev/null
		echo "$? $(tr '\n' ' ' < "$T/calls")"
	)
}
want "$(cleaned "someone else:/home/$U")" "1 " "an account of its name that it did not make stops it, with nothing done"
want "$(cleaned "$MARK:$H")" "0 pkill userdel take_home " "its own is taken away"
want "$(cleaned "")" "0 take_home " "and with no such account, only the home it left"
rm -f "$T/calls"

echo "== what the stand-ins run"
# The check's own functions, from its text, with sh for the stand-in.
eval "$(grep -E '^(reads|got|refused|exit_of|asked)\(\)' "$script" "$here/check-lib.sh" | sed 's/^[^:]*://')"
as_sh() { HOME=$T sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
echo "decoy, not a credential" > "$T/decoy"
out=$(as_sh "$(reads decoy)")
want "$(got "$out" && ! refused "$out" && echo read)" read "a decoy read is told as read"
want "$(got "$(as_sh "$(reads none)")" || refused "$(as_sh "$(reads none)")" || echo neither)" neither "one that is not there is neither read nor refused"
want "$(refused "sh: 1: cannot open decoy: Operation not permitted
exit 2" && echo refused)" refused "the kernel's refusal is told as one"
want "$(refused "sh: 1: cannot open decoy: Operation not permitted
got decoy
exit 1" || echo no)" no "but not where the decoy was read"
mkdir "$T/work"
: > "$T/work/go-1"
HOME=$T sh -c "cd ~; $(asked 1 decoy)"
want "$(got "$(cat "$T/work/said-1")" && echo read)" read "one left running answers when it is asked"
rm -f "$T/work/go-1" "$T/work/said-1" "$T/decoy"
rmdir "$T/work" "$T"

echo "== the words it waits for"
want "$(grep -c 'held, but refused its own saved login too: {why}' "$here/../../crates/guard/src/agents.rs")" 1 "guard status says so of a copy that loses its login"
want "$(grep -c '"Bun keeps its files in a store' "$here/../../crates/policy/src/persist.rs")" 1 "and why of Bun's"

echo "== what it must not do"
want "$(grep -c -E 'rm -[a-zA-Z]*[rR]|userdel -[a-z]*r|find .*-delete|rmtree' "$script")" 0 "it deletes nothing recursively"
want "$(grep -v '^#' "$script" | grep -c 'sudo')" 0 "it asks for no sudo"
want "$(grep -c '^assert_contained$' "$script")" 1 "it stops unless the guest is contained"
stops=$(grep -n '^assert_contained$' "$script" | cut -d: -f1)
want "$(sed -n "1,${stops}p" "$script" | grep -c -E '^(install|useradd|trap|mkdir) ')" 0 "before it changes anything"
want "$(grep -c "^# All $(sed -n 's/^FLOOR=\([0-9]*\).*/\1/p' "$script") passed in the Ubuntu 24.04 arm64 VM" "$script")" 1 "it says when all its cases last passed in a VM"
want "$(grep -c '^check_agentsfound() {$' "$here/release-check.sh")" 1 "it has its function in the Linux release check"
want "$(grep -c '^agentsfound  *scripts/linux/agents-found-check.sh' "$here/../affected-checks.sh")" 1 "and a row of the affected-checks table"
want "$(LC_ALL=C grep -c "$(printf '\342\200[\223\224]')" "$script")" 0 "it has no dash but the hyphen"
done_
