#!/bin/sh
# Host test of scripts/linux/programs-check.sh. Runs on the host, with
# no VM and no root, installs nothing and starts no guardd-linux: the check
# refuses to run off Linux or as another user than root, which is tested; the
# names it runs as stand-ins are held to the product's own table, each
# stand-in a name the table has and each lookalike a name it has not; its
# floor is recomputed from the cases it holds; and the words it looks for are
# in the product's own source.
#
# Usage: sh scripts/linux/test-programs-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/programs-check.sh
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

[ -f "$script" ] || {
	fail "programs-check.sh is not beside this test, at $script"
	echo "test-programs-check: $passes passed, $fails failed"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/ptc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-programs-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n programs-check.sh" || fail "sh -n programs-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n programs-check.sh" || fail "dash -n programs-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	OUT=$T/out SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e "$T/out" ] && [ ! -e /tmp/guard-programs-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The stand-ins are names of the product's table, the lookalikes and the
# renamed copy are not, and the dot family's name is one it takes.
tools=$root/crates/policy/src/tools.rs
listed() { sed -n "s/^$1=\"\\(.*\\)\"\$/\\1/p" "$script" | head -n 1; }
names=$(listed PROGRAM_NAMES)
looks=$(listed LOOKALIKES)
[ -n "$names" ] && [ -n "$looks" ] || fail "the check names no stand-ins or no lookalikes"
tabled() { grep -q -F "(\"$1\", Class::" "$tools"; }
miss=""
for n in $names; do tabled "$n" || miss="$miss $n"; done
if [ -z "$miss" ]; then pass "each of the stand-ins' names is in the table: $names"; else fail "not in the table:$miss"; fi
extra=""
for n in $looks xmrig-copy mail.mailutils; do tabled "$n" && extra="$extra $n"; done
if [ -z "$extra" ]; then pass "no lookalike, no renamed copy and no dotted name is in the table whole: $looks xmrig-copy mail.mailutils"; else fail "in the table whole:$extra"; fi
if tabled mail && grep -q 'mail.mailutils' "$script"; then pass "mail.mailutils is run as the name family of the table's mail"; else fail "mail.mailutils is not tied to mail"; fi
# One stand-in at least from each class the table has.
classes=""
for c in Prompt Capture Cracker Miner Mailer Module Hider Flooder Scrambler Phisher Interceptor Forger Loader Guesser RemoteControl; do
	got=no
	for n in $names; do grep -q -F "(\"$n\", Class::$c)" "$tools" && got=yes; done
	[ "$got" = yes ] || classes="$classes $c"
done
if [ -z "$classes" ]; then pass "the stand-ins cover every class of the table"; else fail "no stand-in of the class:$classes"; fi

# 4. The stand-ins are copies of /bin/true and never links.
if grep -q -F 'install -m 0755 -o root -g root /bin/true "$S/bin/$n"' "$script" && ! grep -q 'ln -s' "$script"; then pass "each stand-in is a copy of /bin/true, never a link"; else fail "a stand-in may be a link, or is not a copy of /bin/true"; fi

# 5. The floor is recomputed from the cases: the told arm's four set-up cases,
# one for each stand-in, guard log's two, the three runs in a new session, the
# second program, the developer's, mail.mailutils, each lookalike and the
# renamed copy, each kind of command, the environment's and the fetch's with no
# pipe, seven more with no pipe, a script given to Python and one run by itself, a mode copied
# from a file open to all, each ordinary command and one only printed, one kind twice and the
# developer's own;
# the refusal of refused; the off arm's five; the uninstall.
n_names=$(printf '%s\n' "$names" | wc -w | tr -d ' ')
n_looks=$(printf '%s\n' "$looks" | wc -w | tr -d ' ')
kinds=$(listed KINDS)
n_kinds=$(printf '%s\n' "$kinds" | wc -w | tr -d ' ')
miss=""
for k in $kinds; do
	grep -q -F "=> \"$k\"," "$tools" && grep -q -F "	$k) echo " "$script" || miss="$miss $k"
done
if [ -n "$kinds" ] && [ -z "$miss" ]; then pass "each kind of command is the product's and has its command: $kinds"; else fail "no such kind, or no command for it:$miss"; fi
miss=""
for k in $kinds; do
	sed -n '/^program_of() {$/,/^}$/p' "$script" | grep -q -E "(^|[ 	])$k( \||\))" || miss="$miss $k"
done
if [ -z "$miss" ] && [ "$(grep -c '^one_telling "' "$script")" = 13 ]; then pass "each kind has the program its telling names, and thirteen more tellings are looked for"; else fail "no program named for:$miss, or not thirteen more tellings"; fi
n_untold=$(grep -c '^untold "' "$script")
want=$((4 + n_names + 2 + 3 + 1 + 1 + 1 + n_looks + 1 + n_kinds + 13 + 1 + n_untold + 1 + 2 + 1 + 5 + 1))
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$script")
if [ "$floor" = "$want" ]; then pass "the floor, $floor, is the cases the check holds"; else fail "the floor is ${floor:-none}, the cases make $want"; fi
if grep -q -F "coverage and none told) and the uninstall's 1, $floor." "$script"; then pass "the header says the same floor"; else fail "the header's count is not $floor"; fi
loop=$(grep -c -E '^for n in (xmrig zenity kmod); do$' "$script")
if [ "$loop" = 1 ] && grep -q -F 'a new session'"'"'s three runs of $n are one record' "$script"; then pass "three runs of one program in a new session are held to one record"; else fail "no case of three runs in a session"; fi

# 6. What each arm is told it is, and what it is written against.
if grep -q -F -e 'Written to fail against the build before' "$script"; then pass "the check says it is written to fail against the build before"; else fail "the check does not say so"; fi
for arm in "told: installed with no --session-tools" "refused: the installer refuses --session-tools refused" "off: installed with --session-tools off" "uninstall: the unit and the record are gone"; do
	if grep -q -F -- "$arm" "$script"; then pass "a case: $arm"; else fail "no case: $arm"; fi
done
if grep -q -F 'rule=R-103 would=log sent=allow kind=claude_code' "$script" && ! grep -q -E 'would=deny|sent=deny' "$script"; then pass "a told run is looked for as would log, sent allow, and nothing is looked for as refused"; else fail "the check looks for a refusal, or does not look for a told record"; fi
if grep -q -F 'recorded: $l is ' "$script" && grep -q -F 'insmod modprobe rmmod lsmod depmod mail mailx' "$script"; then pass "where insmod, modprobe, rmmod, lsmod, depmod, mail and mailx resolve is recorded and not judged"; else fail "the resolved paths are not recorded"; fi

# 7. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	w_file=$root/$1
	shift
	for phrase in "$@"; do
		if grep -q -F -- "$phrase" "$w_file" && grep -q -F -- "$phrase" "$script"; then
			pass "in the check and in $(basename "$w_file"): $phrase"
		else
			fail "not in both the check and $(basename "$w_file"): $phrase"
		fi
	done
}
words packaging/linux/guard-setup.sh \
	"session-tools: off, so a session" \
	"--session-tools is off or told"
# The told status line has the state filled in, so the check's words for it
# are the installer's with told in the place of the variable.
if grep -q -F 'session-tools: $ts_now, so a session' "$root/packaging/linux/guard-setup.sh" && grep -q -F "^session-tools: told, so a session" "$script"; then
	pass "the check's words for the told status line are the installer's, the state filled in"
else
	fail "the check's words for the told status line differ from the installer's"
fi
words crates/guard/src/linux.rs \
	"Told, not refused (R-103)" \
	"Off (R-103)"
# The words of guard log, which the check reads: the class's phrase in
# guard's words (the check spells the apostrophe as any character, for the
# shell's sake), and what the block says it is in the table's.
if grep -q -F "a program that uses this machine's power to mine a cryptocurrency" "$root/crates/guard/src/words.rs" && grep -q -F 'Allowed “[^ ]*” to run “xmrig”, a program that uses this machine.s power to mine a cryptocurrency (a program a session ran, rule R-103)' "$script"; then
	pass "guard log's words for the miner are the check's"
else
	fail "guard log's words for the miner differ from the check's"
fi
if grep -q -F "the program that loads and removes kernel modules" "$root/crates/guard/src/words.rs" && grep -q -F 'run “kmod”, the program that loads and removes kernel modules' "$script"; then
	pass "guard log's words for kmod are the check's"
else
	fail "guard log's words for kmod differ from the check's"
fi
if grep -q -F 'what: "a program a session ran"' "$tools"; then pass "what a block of R-103 says it is, in the table, is the check's"; else fail "the table's words for a block of R-103 differ"; fi
if grep -q -F -- '--session-tools' "$root/crates/linux-client/src/config.rs" && grep -q -F -e '--session-tools' "$root/packaging/linux/guard-setup.sh"; then pass "--session-tools is the daemon's and the installer's option"; else fail "--session-tools is not both's"; fi

# 8. No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-programs-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-programs-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
