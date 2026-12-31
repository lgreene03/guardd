#!/bin/sh
# Host test of the folder moves check (folder-moves-check.sh): its syntax;
# that its floor is the passes its cases make, weighed by the loops they are
# in; that it says what of it has run and what has not, and tells how far git
# came by git's words; that it reads its library from the tree it checks, asks for the tree's own build and judges the
# machine before the traps that clean up are armed; that it deletes no folder
# with anything in it; that its count of a log's moves, run here over a
# stand-in log, its putting away of a home, and its clean-up of what is left,
# run here over stand-in folders, do what they say; and that the words it
# waits for are in the source that says them, with a mutant of the check for
# each kind of fault. The tables are held to the product's own decision by
# crates/policy/tests/linux_home.rs, which reads the check. Nothing here
# installs Guard, makes an account or runs guardd-linux.
#
# Usage: sh scripts/linux/test-folder-moves-check.sh
set -u
name=test-folder-moves-check
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
# shellcheck disable=SC1091 # the library of the host tests, beside the Mac's.
. "$here/../vm/test-lib.sh"
check=$here/folder-moves-check.sh

[ -f "$check" ] || {
	fail "$check is not there"
	done_with
}
syntax "$check"

# part NAME FILE: what the check holds between its markers.
part() { awk -v n="$1" '$0 == "# " n " begin" {f = 1; next} $0 == "# " n " end" {f = 0} f' "$2"; }
rows() { part "$1" "$2" | wc -l | tr -d ' '; }
# weighed FILE: the passes a whole run makes: each `ok "` site counted once for
# each line of the table its loop is over, or each pair it is given, and all in
# the outer loop twice.
weighed() {
	awk -v m="$(rows moves "$1")" -v o="$(rows over "$1")" -v l="$(rows links "$1")" -v s="$(rows swaps "$1")" -v r="$(rows ordinary "$1")" -v k="$(rows linked "$1")" '
		BEGIN { outer = 1; w = 1; sum = 0 }
		/^#/ { next }
		/^for .*# weight FORMS$/ { outer = 2 }
		/^\twhile .*# weight MOVES$/ { w = m }
		/^\twhile .*# weight OVER$/ { w = o }
		/^\twhile .*# weight LINKS$/ { w = l }
		/^\twhile .*# weight SWAPS$/ { w = s }
		/^\twhile .*# weight ORDINARY$/ { w = r }
		/^\twhile .*# weight LINKED$/ { w = k }
		/^\tfor .*# weight PAIRS$/ { w = gsub(/" "/, "") + 1 }
		/^\tfor .*# weight STATES$/ { w = 2 }
		/^\tdone/ { w = 1 }
		/^done/ { outer = 1 }
		/(^|[ \t])ok "/ { sum += w * outer }
		END { print sum }
	' "$1"
}
floor_of() { sed -n 's/^FLOOR=//p' "$1"; }
sites=$(weighed "$check")
[ "$sites" = "$(floor_of "$check")" ] && pass "the floor, $sites, is the passes the cases make, weighed by their loops" || fail "the floor is $(floor_of "$check"), the cases make $sites"
sed 's/^FLOOR=.*/FLOOR=60/' "$check" > "$T/mutant.sh"
[ "$(weighed "$T/mutant.sh")" = "$(floor_of "$T/mutant.sh")" ] && fail "a floor that is not the passes the cases make is not caught" || pass "a floor that is not the passes the cases make is caught"
grep -q '^# Every case has passed on kernel 7\.0; on 6\.8, all but the two of a file in$' "$check" && grep -q '^# ~/\.config/Signal, which have not run there\.$' "$check" && pass "the check says what of it has run and what has not" || fail "the check does not say what of it has run, or what has not"

# unasked FILE: each case that asks for a refusal's record and not that the
# command itself was refused, by its line.
unasked() { grep -n 'told "\$from"' "$1" | grep -v 'refused "\$out" && .*told "\$from"'; }
[ "$(grep -c 'told "\$from"' "$check")" -ge 20 ] && [ -z "$(unasked "$check")" ] && pass "each case that asks for a refusal's record asks that the move was refused" || fail "a record alone passes: $(unasked "$check")"
for site in '.config/Signal R-005' '.config/Signal/config.json R-005' '.azure R-015'; do
	awk -v s="told \"\$from\" $site " 'index($0, s) { sub(/refused "\$out" && /, "") } { print }' "$check" > "$T/mutant.sh"
	[ "$(unasked "$T/mutant.sh" | wc -l)" -eq 1 ] && pass "one that asks for the record alone is caught: $site" || fail "one that asks for the record alone is not caught: $site"
done
# in_flood FILE: whether the folder made once the map is full is asked of by a
# file in it, which its name in the folder above does not keep.
in_flood() { awk '/IS FULL" && refused "\$out" && told "\$from" \.config\/Signal\/config\.json R-005 / && prev ~ /agent "mv -T \.config\/Signal\/config\.json work\/moved"/ {ok = 1} {prev = $0} END {exit !ok}' "$1"; }
in_flood "$check" && pass "a file in a folder made once the map is full is asked for" || fail "no file in a folder made once the map is full is asked for"
sed 's|agent "mv -T \.config/Signal/config\.json |agent "mv -T .config/Signal |' "$check" > "$T/mutant.sh"
in_flood "$T/mutant.sh" && fail "the folder's own rename in its place is not caught" || pass "the folder's own rename in its place is caught"

# How far git came, by its own words: the first is what it said in the VM, the
# second what it says where it may read its store.
part saw "$check" > "$T/saw.sh"
sees() {
	[ "$(git_saw "fatal: unable to open /home/gmove1/.git-credentials: Operation not permitted
exit 0")" = "git was stopped at reading its store and tried no write" ] &&
		[ "$(git_saw "fatal: unable to write credential store: Operation not permitted
exit 0")" = "git read its store and its rename over it was refused" ] &&
		[ -z "$(git_saw "exit 0")" ] && [ -z "$(git_saw "git: 'credential-store' is not a git command
exit 1")" ]
}
# shellcheck disable=SC1091
. "$T/saw.sh"
sees && pass "how far git came is told by its words, and where it says nothing of a refusal nothing is" || fail "what git said is told as another thing"
sed 's/^		\*"unable to open .*$/		*) echo "git was stopped at reading its store and tried no write" ;;/' "$T/saw.sh" > "$T/saw-mutant.sh"
cmp -s "$T/saw.sh" "$T/saw-mutant.sh" && fail "the mutant changes nothing"
(
	# shellcheck disable=SC1091
	. "$T/saw-mutant.sh"
	sees
) && fail "a sign-in that goes on whatever git says is not caught" || pass "a sign-in that goes on whatever git says is caught"
grep -q '^	if \[ -n "\$saw" \] && .*ok "git: a sign-in in a session ends with no error, .*: \$saw"' "$check" && pass "the case says how far git came, and fails where git does not" || fail "the case of git's sign-in passes with no word of git's"
[ "$(rows moves "$check") $(rows over "$check") $(rows links "$check") $(rows swaps "$check") $(rows ordinary "$check") $(rows linked "$check")" = "19 2 2 2 12 4" ] && pass "the tables hold 19 moves, 2 vacant names, 2 links, 2 exchanges, 12 renames of ordinary work and 4 places links lead to" || fail "the tables are not the sizes the floor is counted over"

[ "$(grep -c '^assert_fresh --traces$' "$check")" = 1 ] && [ "$(grep -c 'install_as ' "$check")" = 1 ] && pass "the check asks for the tree's own build after its install" || fail "the install and the freshness check do not pair"
grep -q '^\. "\$SRC/scripts/linux/check-lib.sh"' "$check" && pass "the check reads the library from the tree it checks" || fail "the check reads its library from elsewhere"
guard_at=$(grep -n '^assert_contained' "$check" | head -n 1 | cut -d : -f 1)
trap_at=$(grep -n '^trap on_exit EXIT' "$check" | head -n 1 | cut -d : -f 1)
[ -n "$guard_at" ] && [ -n "$trap_at" ] && [ "$guard_at" -lt "$trap_at" ] && pass "the machine is judged before the traps that clean up are armed" || fail "the guard of the machine comes after the traps"

# deletes FILE: each line that removes anything but one file, or an empty
# folder, by name.
deletes() {
	grep -v '^[[:space:]]*#' "$1" | grep -n -E '(^|[^a-z])(rm|userdel)[[:space:]]' | grep -v -E 'rm -f "\$(DROPIN|H/work/linked|PROGRAMS/guardd-linux|tl_home/\$tl_name)"|userdel "\$U2?"'
	grep -v '^[[:space:]]*#' "$1" | grep -n -e 'rmtree' -e '[-]delete' -e 'unlink' | grep -v -e 'os.unlink(a)$' -e ':	agent "unlink \.password-store/team" > /dev/null$' -e ':			agent "unlink \.codex/auth\.json; unlink \.pypirc" > /dev/null$'
}
[ -z "$(deletes "$check")" ] && pass "it removes single files and empty folders alone, by name" || fail "it removes more: $(deletes "$check")"
sed 's/userdel "\$U"/userdel --remove "$U"/' "$check" > "$T/mutant.sh"
[ -n "$(deletes "$T/mutant.sh")" ] && pass "a clean-up that removes the account's home is caught" || fail "a clean-up that removes the account's home is not caught"
sed 's/agent "unlink \.password-store\/team"/agent "unlink .password-store\/*"/' "$check" > "$T/mutant.sh"
[ -n "$(deletes "$T/mutant.sh")" ] && pass "a session's link taken away by more than its name is caught" || fail "a session's link taken away by more than its name is not caught"
sed 's/rm -f "\$tl_home\/\$tl_name"/rm -f "$tl_home"\/*/' "$check" > "$T/mutant.sh"
[ -n "$(deletes "$T/mutant.sh")" ] && pass "a file left taken away by more than its name is caught" || fail "a file left taken away by more than its name is not caught"

# cleans FILE: whether both accounts the check makes are the ones its clean-up
# deletes, and both homes the ones it puts away.
cleans() {
	awk '/^clean\(\) \{$/ {f = 1} f {print} f && /^}$/ {exit}' "$1" > "$T/clean.sh"
	grep -q '^for u in "\$U" "\$U2"; do$' "$1" && grep -q 'userdel "\$U" ' "$T/clean.sh" && grep -q 'userdel "\$U2" ' "$T/clean.sh" &&
		grep -q 'for cl_h in "\$H" "\$H2"; do$' "$T/clean.sh" && grep -q 'put_away "\$cl_h"' "$T/clean.sh"
}
cleans "$check" && pass "both accounts are deleted and both homes put away" || fail "an account or a home is left"
sed 's/for cl_h in "\$H" "\$H2"/for cl_h in "$H"/' "$check" > "$T/mutant.sh"
cleans "$T/mutant.sh" && fail "a clean-up that leaves the second home is not caught" || pass "a clean-up that leaves the second home is caught"
# Each case that asks for a record after the fifty scripts waits for a minute
# of the daemon's records that they have not used up.
fresh() {
	awk '/^\t# Fifty scripts/ {f = 1} f && /^\tsleep / && $2 >= 60 {ok = 1; exit} f && /^\tfrom=/ {exit} END {exit !ok}' "$1"
}
fresh "$check" && pass "a minute passes between the fifty scripts and the next record asked for" || fail "the record after the fifty scripts is asked for in the minute they used up"
sed 's/^\tsleep 65$/\tsleep 15/' "$check" > "$T/mutant.sh"
fresh "$T/mutant.sh" && fail "a record asked for in that minute is not caught" || pass "a record asked for in that minute is caught"
# The daemon runs again after it is stopped, before the cases that need it.
stop_at=$(grep -n '^systemctl stop "\$UNIT"$' "$check" | cut -d : -f 1)
again_at=$(grep -n 'restart_with "--consumer \$bound"; then$' "$check" | cut -d : -f 1)
stale_at=$(grep -n 'ok "restart: a folder moved away' "$check" | cut -d : -f 1)
[ "${stop_at:-0}" -gt 0 ] && [ "$stop_at" -lt "${again_at:-0}" ] && [ "$again_at" -lt "${stale_at:-0}" ] && pass "the folder is moved away with the daemon stopped, and asked of once it runs again" || fail "the restart's cases are out of order: $stop_at, $again_at, $stale_at"

# The count of a log's moves, over a stand-in log.
part seen "$check" > "$T/seen.sh"
# shellcheck disable=SC2034 # read by what is sourced.
DLOG=$T/decisions.jsonl
# shellcheck disable=SC2034
H=/home/gmove1
cat > "$DLOG" << 'EOF'
{"event":"auth_rename","rule":"R-001","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"target":{"source":"/home/gmove1/.aws","destination":"moved"}}
{"event":"auth_rename","rule":"R-010","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"target":{"source":"mine","destination":"/home/gmove1/.pypirc"}}
{"event":"auth_link","rule":"R-003","would":"deny","sent":"deny","agent":{"kind":"install_script"},"target":{"source":"/home/gmove1/.npmrc","destination":"linked"}}
{"event":"auth_rename","rule":"R-100","would":"deny","sent":"allow","agent":{"kind":"claude_code"},"target":{"source":"/home/gmove1/Maildir/.../1:2,S","destination":"moved"}}
not a record
{"event":"auth_open","rule":"R-001","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"target":{"path":"/home/gmove1/.aws/credentials"}}
EOF
# shellcheck disable=SC1091
. "$T/seen.sh"
counts() {
	printf '%s ' "$(seen 0)" "$(seen 1)" "$(seen 0 end=.aws rule=R-001 kind=claude_code event=auth_rename)" "$(seen 1 end=.aws)" "$(seen 0 end=aws)" \
		"$(seen 0 end=.pypirc)" "$(seen 0 end=.npmrc event=auth_rename)" "$(seen 0 end=.npmrc event=auth_link kind=install_script)" \
		"$(seen 0 end=Maildir/cur/1:2,S sent=allow)" "$(seen 0 end=Mail/cur/1:2,S)" "$(seen 0 end=Maildir/cur/2:2,S)" "$(seen 0 sent=deny)"
}
want="4 3 1 0 0 1 0 1 1 0 0 3 "
[ "$(counts)" = "$want" ] && pass "a move is counted by its event, rule, kind and refused end, whole or below a kept folder, and an open is not" || fail "the counts are $(counts), not $want"
for mutant in 's/ and name == whole.rsplit.*$//' 's/return path == whole$/return True/' 's/if i < start:/if False:/' 's/not in ("auth_rename", "auth_link")/in ()/'; do
	sed "$mutant" "$T/seen.sh" > "$T/seen-mutant.sh"
	cmp -s "$T/seen.sh" "$T/seen-mutant.sh" && fail "a mutant that changes nothing: $mutant"
	got=$(
		# shellcheck disable=SC1091
		. "$T/seen-mutant.sh"
		counts
	)
	[ "$got" = "$want" ] && fail "a count that is wrong is not caught: $mutant" || pass "a count that is wrong is caught: $mutant"
done

# The home put away, over a stand-in: renamed whole, beside an earlier one.
part away "$check" > "$T/away.sh"
# shellcheck disable=SC1091
. "$T/away.sh"
LEFT=$T/left
H=$T/home
put_away "$H" && [ ! -e "$LEFT" ] && pass "no home, nothing put away" || fail "with no home the check made $LEFT"
for n in 1 2; do
	mkdir -p "$H/.aws"
	echo "decoy $n" > "$H/.aws/credentials"
	put_away "$H" > "$T/said.txt"
	[ ! -e "$H" ] && [ "$(cat "$LEFT/home-$n/.aws/credentials")" = "decoy $n" ] && grep -q "^recorded: .* $LEFT/home-$n\$" "$T/said.txt" && pass "home $n is renamed whole into the check's folder, and it says where" || fail "home $n: $(cat "$T/said.txt")"
done
[ "$(cat "$LEFT/home-1/.aws/credentials")" = "decoy 1" ] && pass "an earlier one is left as it was" || fail "an earlier home was written over"

# The clean-up of what is left, over stand-in homes: every file the check's
# tables and its make_decoys name, and what its cases make besides, all in the
# scratch folder and all made here.
{
	part made "$check"
	part left "$check"
} > "$T/take.sh"
# shellcheck disable=SC1091
. "$T/take.sh"
LEFT=$T/left2
OUT=$T/out
mkdir -p "$OUT"
decoys() {
	{
		part moves "$check" | sed -e "s/^MOVES='//" -e "s/'\$//" | awk -F '|' '$3 == "file" {print $1}'
		part over "$check" | sed -e "s/^OVER='//" -e "s/'\$//" | awk -F '|' '$3 == "file" {print $1}'
		part linked "$check" | sed -e "s/^LINKED='//" -e "s/'\$//" | awk -F '|' '$3 == "file" {print $1}'
		part ordinary "$check" | sed -e "s/^ORDINARY='//" -e "s/'\$//" | awk -F '|' '$3 == "file" {print $1; print $2}'
		sed -n 's/^	mk \([^$]*\)$/\1/p' "$check"
		printf '%s\n' .bashrc .azure/msal_token_cache.json .config/Signal/config.json work/signal-installed/config.json work/signal-tracing/config.json work/late-tracing/deep/b.gpg .ssh/late-installed/key notes/New-tracing.kdbx work/git-lock .local/share/claude/versions/9.9.9-guard-folder-moves-check
	} | sort -u
}
# stand_in N: a home as a run leaves it, made at $LEFT/home-N.
stand_in() {
	decoys > "$T/decoys.txt"
	while IFS= read -r rel; do
		mkdir -p "$LEFT/home-$1/$(dirname "$rel")"
		echo decoy > "$LEFT/home-$1/$rel"
	done < "$T/decoys.txt"
	mkdir -p "$LEFT/home-$1/work/links-installed" "$LEFT/home-$1/work/d" "$LEFT/home-$1/stores/team/.git" "$LEFT/home-$1/.config/google-chrome/0made-7" "$LEFT/home-$1/.password-store"
	ln -s ../../stores/team "$LEFT/home-$1/.password-store/team"
	ln -s ../work/tree "$LEFT/home-$1/work/links-installed/made-300"
}
take_left > "$T/said.txt" && [ ! -s "$T/said.txt" ] && [ ! -e "$LEFT" ] && pass "nothing left, nothing taken away" || fail "with nothing left: $(cat "$T/said.txt")"
stand_in 1
stand_in 4
[ "$(wc -l < "$T/decoys.txt")" -ge 40 ] && [ -f "$LEFT/home-4/Maildir/cur/1700000000.M1P1.decoy:2,S" ] && [ -f "$LEFT/home-4/stores/team/a.gpg" ] && pass "the stand-in homes hold the check's own decoys" || fail "the stand-in homes hold $(wc -l < "$T/decoys.txt") decoys"
take_left > "$T/said.txt" && [ ! -e "$LEFT" ] && [ ! -s "$T/said.txt" ] && pass "what this run and an earlier one left is taken away, and the folder is gone" || fail "left: $(cat "$T/said.txt")"
stand_in 1
stand_in 2
echo "somebody's" > "$LEFT/home-2/work/app/notes.txt"
take_left > "$T/said.txt" && fail "a file the check does not know is no failure" || pass "a file the check does not know fails it"
[ "$(cat "$LEFT/home-2/work/app/notes.txt")" = "somebody's" ] && [ ! -e "$LEFT/home-1" ] && [ ! -e "$LEFT/home-2/work/mine" ] && [ "$(cat "$T/said.txt")" = "recorded: not the check's own, and left: $LEFT/home-2/work/app/notes.txt" ] && pass "it stays, with the folders above it alone, and is said" || fail "said: $(cat "$T/said.txt")"
rm -f "$LEFT/home-2/work/app/notes.txt"
take_left > "$T/said.txt" && [ ! -e "$LEFT" ] && pass "once it is gone, so are they" || fail "left: $(cat "$T/said.txt")"
# A link in a home's place of a folder leads out of it to files of the same
# names, which are not the check's.
mkdir -p "$T/elsewhere/cur" "$LEFT/home-3"
echo "somebody's" > "$T/elsewhere/credentials"
ln -s "$T/elsewhere" "$LEFT/home-3/.aws"
ln -s "$T/elsewhere" "$LEFT/home-3/Maildir"
take_left > "$T/said.txt" && fail "a link the check does not know is no failure" || pass "a link the check does not know fails it"
[ "$(cat "$T/elsewhere/credentials")" = "somebody's" ] && [ -d "$T/elsewhere/cur" ] && [ -L "$LEFT/home-3/.aws" ] && pass "nothing is taken away through a link" || fail "a file or folder was taken away through a link"
sed 's/lies_in "\$tl_home" "\$tl_name" && rm/rm/' "$T/take.sh" > "$T/take-mutant.sh"
cmp -s "$T/take.sh" "$T/take-mutant.sh" && fail "the mutant changes nothing"
(
	# shellcheck disable=SC1091
	. "$T/take-mutant.sh"
	take_left > /dev/null
)
[ -e "$T/elsewhere/credentials" ] && fail "a clean-up that goes through a link is not caught" || pass "a clean-up that goes through a link is caught"
LEFT=$T/left3
stand_in 1
grep -v -x 'dotfiles/terraformrc' "$T/take.sh" > "$T/take-mutant.sh"
(
	# shellcheck disable=SC1091
	. "$T/take-mutant.sh"
	take_left > "$T/said.txt"
) && fail "a decoy missing from the clean-up's names is not caught" || pass "a decoy missing from the clean-up's names is caught"
# The clean-up runs before the count is judged, once the accounts are gone.
awk '/^clean$/ {at = NR} /^if take_left / {ok = at && at == NR - 1} /^finish / {exit} END {exit !ok}' "$check" && pass "the clean-up is a case of its own, before the verdict" || fail "the clean-up does not come before the verdict"

# The words the check waits for are in the source that says them.
kept="a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs"
said() { grep -qF -- "$2" "$root/$1"; }
words_ok() {
	c=$1
	said crates/linux-client/src/outside/kept.rs "$kept" && grep -qF -- "$kept" "$c" &&
		said crates/linux-client/src/outside/kept.rs "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" && grep -qF -- "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" "$c" &&
		said crates/linux-client/src/outside/kept.rs "A SESSION CAN MOVE A FOLDER" && grep -qF -- "A SESSION CAN MOVE A FOLDER" "$c" &&
		said packaging/linux/guard-setup.sh "sessions' moves of folders that hold credentials: refused" && grep -qF -- "sessions' moves of folders that hold credentials: refused" "$c" &&
		said packaging/linux/guard-setup.sh "sessions' moves of folders that hold credentials: observed only" && grep -qF -- "sessions' moves of folders that hold credentials: observed only" "$c" &&
		said crates/guard/src/linux.rs "Starts outside the session: refused by" && grep -qF -- "Starts outside the session: " "$c" &&
		said crates/control/src/protocol.rs '"credential folders"' && grep -qF -- "credential folders" "$c" &&
		said crates/linux-client/src/outside/load.rs "kept as tracing programs by --test-tracing" && grep -qF -- "kept as tracing programs by --test-tracing" "$c" &&
		said crates/linux-client/src/outside/load.rs "since this kernel does not run the bpf LSM" && grep -qF -- "since this kernel does not run the bpf LSM" "$c"
}
words_ok "$check" && pass "the words the check waits for are those the product says" || fail "a word the check waits for is not the product's"
for mutant in 's/by its name, refused by Guard/by its name, refused by the/' 's/A SESSION CAN MOVE A FOLDER/A SESSION MAY MOVE A FOLDER/' 's/MAY MOVE IS FULL/MAY MOVE IS CROWDED/g' "s/hold credentials: refused/hold credentials: kept/" "s/hold credentials: observed/hold credentials: watched/" 's/credential folders/credentials folders/' 's/kept as tracing programs by/run as tracing programs by/'; do
	sed "$mutant" "$check" > "$T/mutant.sh"
	words_ok "$T/mutant.sh" && fail "a check waiting for other words is not caught: $mutant" || pass "a check waiting for other words is caught: $mutant"
done

done_with
