#!/bin/sh
# Host test of the Linux checks of R-035 and R-036 (input-check.sh,
# volume-check.sh and what they share, check-lib.sh): the syntax of each; that
# each floor is what its script's cases make, summed by the weight of the loop
# each is in; that each check asks the daemon under test to be this tree's own
# build after every start; that every word of the daemon's, the status's and
# the coverage's that a check waits for is in the source that says it, with a
# mutant of the check that names another; the volume check's reading of
# coverage's marked list, with three mutants; the stand-in listener and client
# the input check binds, run here over a real Unix socket; the decision log's
# query over a synthetic log, with six mutants of it; the stop of a run whose
# daemon is not the tree's build, not running or not serving, with five
# mutants; the stop of a run in a machine that was not started contained, over
# thirteen machines, with ten mutants, and that the guard comes before the
# traps that clean up are armed; that each check's clean-up removes every path
# the check makes, with a mutant; the wait for a line the daemon says, with
# one; the floor's verdict; and that each check, killed by a signal in the
# middle of its run, in the shell Ubuntu has as sh, uninstalls what it
# installed and removes what it made (its own lines run with a stand-in for
# every command that changes a machine, and four mutants). Nothing here
# installs Guard, makes an account, mounts an image or runs guardd-linux.
#
# Usage: sh scripts/linux/test-checks.sh
set -u
name=test-checks
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # the library of the host tests, beside the Mac's.
. "$here/../vm/test-lib.sh"
# shellcheck disable=SC1091 # the guard's cases, beside this one.
. "$here/test-guard-lib.sh"
lib=$here/check-lib.sh
input=$here/input-check.sh
volume=$here/volume-check.sh

for f in "$lib" "$input" "$volume"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$lib" "$input" "$volume"

# Each floor is the sum of the passes a run makes, the weight of a pass in a
# loop being the loop's length: the names the script lists, and their
# lookalikes.
weighed() {
	names=$(sed -n 's/^NAMES="\(.*\)"$/\1/p' "$1" | wc -w | tr -d ' ')
	lookalikes=$(sed -n 's/^LOOKALIKES="\(.*\)"$/\1/p' "$1" | wc -w | tr -d ' ')
	awk -v names="$names" -v lookalikes="$lookalikes" '
		BEGIN { w = 1; sum = 0 }
		/^for n in \$NAMES; do/ { w = names }
		/^for n in \$LOOKALIKES; do/ { w = lookalikes }
		/^done/ { w = 1 }
		/(^|[ \t])ok "/ { sum += w }
		END { print sum }
	' "$1"
}
sites_input=$(weighed "$input")
sites_volume=$(grep -c -E '(^|[[:space:]])ok "' "$volume")
floor_input=$(sed -n 's/^FLOOR=//p' "$input")
floor_volume=$(sed -n 's/^FLOOR=//p' "$volume")
[ "$sites_input" = "$floor_input" ] && pass "the input check's floor, $floor_input, is the passes its cases make, weighed by their loops" || fail "the input check's floor is $floor_input, its cases make $sites_input"
[ "$sites_volume" = "$floor_volume" ] && pass "the volume check's floor, $floor_volume, is the passes its cases make" || fail "the volume check's floor is $floor_volume, its cases make $sites_volume"
for f in "$input" "$volume"; do
	grep -q 'PROVISIONAL' "$f" && pass "$(basename "$f"): the floor says it is provisional" || fail "$(basename "$f"): the floor does not say it is provisional"
	grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$f" && pass "$(basename "$f") says where it has run" || fail "$(basename "$f") does not say where it has run"
done
# Every start of the daemon under test is followed by the check that it is the
# tree's own: the input check installs three times, and the volume check's
# arm, which every install of it goes through, asks.
[ "$(grep -c '^assert_fresh --input' "$input")" = 3 ] && [ "$(grep -c 'install_as ' "$input")" = 3 ] && pass "the input check asks for the tree's own build after each of its three installs" || fail "the input check's installs and freshness checks do not pair"
arm_body=$(awk '/^arm\(\) \{/ {f = 1} f {print} f && /^}/ {exit}' "$volume")
[ "$(printf '%s\n' "$arm_body" | grep -c 'install_as "\$ar_name"')" = 1 ] && [ "$(printf '%s\n' "$arm_body" | grep -c 'assert_fresh --volumes')" = 1 ] && [ "$(grep -c 'install_as ' "$volume")" = 1 ] && [ "$(grep -c '^arm [a-z]* ' "$volume")" -ge 4 ] && pass "every install of the volume check is an arm, which asks for the tree's own build after it" || fail "the volume check installs outside an arm, or its arm does not ask"
for f in "$input" "$volume"; do
	grep -q '^\. "\$SRC/scripts/linux/check-lib.sh"' "$f" && pass "$(basename "$f") reads the library from the tree it checks" || fail "$(basename "$f") reads its library from elsewhere"
done
# The account's runtime folder is removed only for a number of the account's
# own, and nothing is installed by either check.
grep -q -- 'rm -rf "/run/user/\$UID1"' "$input" && grep -q "\*\[!0-9\]\*) ;;" "$input" && grep -q '\[ "\$UID1" -ge 1000 \]' "$input" && pass "the input check removes its runtime folder only for a whole number of 1000 or more" || fail "the input check's removal of the runtime folder is not guarded"
for f in "$input" "$volume"; do
	if grep -v '^[[:space:]]*#' "$f" | grep -n -E '(^|[^a-z-])(apt|apt-get|dpkg|snap|pip|pip3|curl|wget|npm|brew) ' | grep -v 'FAIL:\|echo\|installs nothing' > "$T/forbidden.txt"; then
		fail "$(basename "$f") names a command that installs or downloads: $(head -n 1 "$T/forbidden.txt")"
	else
		pass "$(basename "$f") installs and downloads nothing"
	fi
done

# The words a check waits for are the words the source says: a check that
# waits for a word nothing says fails for no reason of the rule's.
root=$(cd "$here/../.." && pwd -P)
sayso() {
	# sayso FILE-OF-THE-CHECK WORD SOURCE: the check holds WORD, and so does SOURCE.
	if grep -q -F -- "$2" "$1" && grep -q -F -- "$2" "$root/$3"; then
		pass "the check waits for \"$2\", and $3 says it"
	else
		fail "\"$2\": the check holds it $(grep -c -F -- "$2" "$1") time(s), $3 holds it $(grep -c -F -- "$2" "$root/$3") time(s)"
	fi
}
sayso "$volume" "volumes judged under R-036, a session's use of one told: " crates/linux-client/src/volumes.rs
sayso "$volume" "named by --volume" crates/linux-client/src/volumes.rs
sayso "$volume" "is no longer mounted, so it is forgotten (R-036)" crates/linux-client/src/volfollow.rs
sayso "$volume" "Off (R-036): --volumes off was given" crates/guard/src/linux.rs
sayso "$volume" "not refused" crates/linux-client/src/config.rs
sayso "$volume" "cannot refuse" crates/linux-client/src/config.rs
sayso "$input" "Told, not refused (R-035)" crates/guard/src/linux.rs
sayso "$input" "Enforced in part (R-035)" crates/guard/src/linux.rs
sayso "$input" "Off (R-035): --input off was given" crates/guard/src/linux.rs
sayso "$input" "input: told, so a session" packaging/linux/guard-setup.sh
sayso "$lib" "report socket at" crates/linux-client/src/daemon.rs
# The coverage row's words are built from the rule, as the source writes it.
grep -q 'format!("Off ({rule}): --volumes off was given' "$root/crates/guard/src/linux.rs" && grep -q 'format!("Told, not refused ({rule}): {marked}' "$root/crates/guard/src/linux.rs" && pass "the volume row's off and told words are the ones the check reads, built from the rule" || fail "the volume row's words are not as the check reads them"
# A check that waits for another word is caught: the word the mutant holds is
# no longer the daemon's.
wordcaught() {
	wc_name=$1
	if mutate "$volume" "$T/mutant-volume.sh"; then
		wm=$(sed -n 's/.*wait_said "\(volumes [a-z]* under R-036[^"]*\)".*/\1/p' "$T/mutant-volume.sh" | head -n 1)
		if grep -q -F -- "volumes judged under R-036, a session's use of one told: " "$T/mutant-volume.sh"; then
			fail "word mutant $wc_name: not caught: the check still waits for the daemon's words"
		elif ! grep -q -F -- "${wm%%:*}" "$root/crates/linux-client/src/volumes.rs"; then
			pass "word mutant $wc_name: caught: the check waits for \"${wm%%:*}\", which the source does not say"
		else
			fail "word mutant $wc_name: the mutant's word is the source's"
		fi
	else
		fail "word mutant $wc_name: its text is not in the check exactly once"
	fi
}
wordcaught "the start line's wording changed" << 'EOF'
volumes judged under R-036, a session's use of one told: $M/a
===
volumes watched under R-036, a session's use of one told: $M/a
EOF

# The volume check's reading of coverage's row.
awk '/^row_text\(\) \{/ {f = 1} f {print} f && /^}/ {n++} n == 3 {exit}' "$volume" > "$T/reading.sh"
[ -s "$T/reading.sh" ] && grep -q 'marks_listed()' "$T/reading.sh" && grep -q 'wait_listed()' "$T/reading.sh" && pass "the volume check's row_text, marks_listed and wait_listed are in the script" || fail "the volume check's reading of the row is not where it should be"
readingtest() {
	# readingtest FILE: the count of answers wrong of the three functions, over synthetic rows.
	(
		sleep() { :; }
		# shellcheck disable=SC1090 # the functions under test.
		. "$1"
		ROW=""
		coverage() { printf '{"rows":[{"rule":"R-001","read":"x"},{"rule":"R-036","read":"%s"}]}' "$ROW"; }
		bad=0
		ROW="Told, not refused (R-036): marked: /m/a, /m/b; a use is seen after it is made"
		marks_listed /m/a || bad=$((bad + 1))
		marks_listed /m/b || bad=$((bad + 1))
		marks_listed /m && bad=$((bad + 1))
		marks_listed /m/ab && bad=$((bad + 1))
		ROW="Told, not refused (R-036): marked: /m/a, and 3 more; x"
		marks_listed /m/a || bad=$((bad + 1))
		ROW="Told, not refused (R-036): marked: /m/a; NOT watched, since it could not be marked: /m/c: refused; x"
		marks_listed /m/c && bad=$((bad + 1))
		marks_listed /m/a || bad=$((bad + 1))
		ROW="Told, not refused (R-036): no removable disk or share is mounted now, so none is marked; x"
		marks_listed /m/a && bad=$((bad + 1))
		ROW="Off (R-036): --volumes off was given, so x"
		marks_listed /m/a && bad=$((bad + 1))
		[ "$(row_text)" = "$ROW" ] || bad=$((bad + 1))
		ROW="Told, not refused (R-036): marked: /m/a; x"
		wait_listed /m/a YES || bad=$((bad + 1))
		wait_listed /m/z NO || bad=$((bad + 1))
		wait_listed /m/z YES && bad=$((bad + 1))
		wait_listed /m/a NO && bad=$((bad + 1))
		echo "$bad"
	)
}
bad=$(readingtest "$T/reading.sh")
[ "$bad" = 0 ] && pass "marks_listed reads the first list of the row as items, not the failures', and row_text the row of R-036" || fail "the volume check's reading of the row: $bad answer(s) wrong"
readingcaught() {
	rd_name=$1
	if mutate "$T/reading.sh" "$T/mutant-reading.sh"; then
		rd_bad=$(readingtest "$T/mutant-reading.sh")
		[ "$rd_bad" != 0 ] && pass "reading mutant $rd_name: caught ($rd_bad answer(s) wrong)" || fail "reading mutant $rd_name: not caught"
	else
		fail "reading mutant $rd_name: its text is not in the functions exactly once"
	fi
}
readingcaught "only the first item of the list is read" << 'EOF'
items = [i.strip() for i in m.group(1).split(", ")] if m else []
===
items = [m.group(1).split(", ")[0].strip()] if m else []
EOF
readingcaught "a part of an item is taken for it" << 'EOF'
sys.exit(0 if sys.argv[1] in items else 1)
===
sys.exit(0 if any(sys.argv[1] in i for i in items) else 1)
EOF
readingcaught "the failures' list is read as marked" << 'EOF'
m = re.search(r"\): marked: ([^;]*)", text)
===
m = re.search(r"marked: ([^;]*)", text.split("NOT watched")[-1])
EOF

# The volume check's own handling of what it mounts: the places are fixed
# and its own, the images are unmounted before anything under them is
# removed, and the refused start is bounded.
grep -q '^W=/tmp/guard-volume-check-work$' "$volume" && grep -q '^M=/mnt/guard-volume-check$' "$volume" && pass "the volume check's folders are fixed and its own" || fail "the volume check's folders are not fixed"
um=$(grep -n '^	unmount_all$' "$volume" | head -n 1 | cut -d: -f1)
rmn=$(grep -n '^	rm -r.* "\$W" "\$M"$' "$volume" | head -n 1 | cut -d: -f1)
[ -n "$um" ] && [ -n "$rmn" ] && [ "$um" -lt "$rmn" ] && pass "clean unmounts the images before it removes the folder they are mounted under" || fail "clean removes before it unmounts: unmount $um, remove $rmn"
grep -q 'timeout 5 "\$SRC/target/release/guardd-linux" --enforce --volumes refused' "$volume" && pass "the start with --volumes refused is bounded by a timeout, so a parser that took it would not hang the run" || fail "the refused start is not bounded"

# The stand-in listener and client, run here over a real Unix socket, in a
# short folder: a socket's path is short.
SOCK_DIR=$(mktemp -d /tmp/gc.XXXXXX)
extract() {
	# extract FILE NAME: the heredoc a script writes to $S/NAME.
	awk -v n="$2" '
		index($0, "cat > \"$S/" n "\" << '"'"'EOF'"'"'") { f = 1; next }
		f && /^EOF$/ { exit }
		f { print }
	' "$1"
}
extract "$input" listener.py > "$SOCK_DIR/listener.py"
extract "$input" connect.py > "$SOCK_DIR/connect.py"
[ -s "$SOCK_DIR/listener.py" ] && [ -s "$SOCK_DIR/connect.py" ] && pass "the stand-in listener and client are in the input check" || fail "the stand-ins are not in the input check"
"$PY" -I "$SOCK_DIR/listener.py" "$SOCK_DIR/X97" > "$SOCK_DIR/listener.out" 2>&1 &
lp=$!
i=0
while [ ! -S "$SOCK_DIR/X97" ] && [ "$i" -lt 50 ]; do
	sleep 0.1
	i=$((i + 1))
done
out=$("$PY" -I "$SOCK_DIR/connect.py" "$SOCK_DIR/X97" 2>&1)
[ "$out" = connected ] && pass "the stand-in client connects to the stand-in listener" || fail "the stand-in client: $out"
out=$("$PY" -I "$SOCK_DIR/connect.py" "$SOCK_DIR/X98" 2>&1)
rc=$?
[ "$rc" = 1 ] && printf '%s' "$out" | grep -q '^connect failed' && pass "a connection to no listener fails, exit 1, and says so" || fail "no listener: exit $rc: $out"
kill "$lp" 2> /dev/null
rm -rf "$SOCK_DIR"

# The decision log's query, over a synthetic log in the written form.
mkdir -p "$T/var"
cat > "$T/var/decisions.jsonl" << 'EOF'
{"rule":"R-001","would":"deny","sent":"deny","agent":{"kind":"claude_code"},"target":{"type":"file","path":"/old"},"args":[]}
{"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"s1"},"target":{"type":"socket","path":"/tmp/.X11-unix/X97"},"args":[]}
{"rule":"R-035","would":"deny","sent":"deny","agent":{"kind":"codex","session":"s2"},"target":{"type":"socket","path":"/tmp/.X11-unix/X97"},"args":[]}
{"rule":"R-036","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"s1"},"target":{"type":"file","path":"/mnt/a"},"args":["write","removable volume"]}
{"rule":"R-036","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"s1"},"target":{"type":"file","path":"/mnt/a"},"args":["open","removable volume"]}
{"rule":"R-036","would":"log","sent":"allow","agent":null,"target":{"type":"file","path":"/mnt/a"},"args":["write","shared folder"]}
{"rule":"R-035","would":"log","sent":"allow","agent":{"kind":"claude_code","session":"s1"},"target":{"type":"socket","path":"\u0000/tmp/.X11-unix/X95"},"args":[]}
{"torn"
EOF
querytest() {
	# querytest LIB: the answers the library's `records` gives, the count of wrong ones.
	(
		SRC="$T/src"
		OUT="$T/out"
		PROGRAMS="$T/programs"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		DLOG="$T/var/decisions.jsonl"
		bad=0
		[ "$(records 0)" = 7 ] || bad=$((bad + 1))
		[ "$(records 1)" = 6 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035)" = 3 ] || bad=$((bad + 1))
		[ "$(records 0 pathhas=/tmp/.X11-unix/X95)" = 1 ] || bad=$((bad + 1))
		[ "$(records 0 path=/tmp/.X11-unix/X95)" = 0 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035 pathhas=.X11-unix/X9)" = 3 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-036 pathhas=/tmp/.X11-unix)" = 0 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035 would=log)" = 2 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035 would=deny sent=deny kind=codex)" = 1 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035 kind=claude_code path=/tmp/.X11-unix/X97)" = 1 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-035 path=/tmp/.X11-unix/X96)" = 0 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-036 arg0=write)" = 2 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-036 arg0=write arg1="removable volume")" = 1 ] || bad=$((bad + 1))
		[ "$(records 0 rule=R-036 kind=none)" = 1 ] || bad=$((bad + 1))
		[ "$(records 4 rule=R-036 arg0=write)" = 1 ] || bad=$((bad + 1))
		[ "$(records 6 rule=R-035)" = 1 ] || bad=$((bad + 1))
		DLOG="$T/var/no-such-file"
		[ "$(records 0 rule=R-036)" = 0 ] || bad=$((bad + 1))
		echo "$bad"
	)
}
bad=$(querytest "$lib")
[ "$bad" = 0 ] && pass "records: counts by rule, verdict, session kind, first and second argument and path, from a line, over a torn log and none" || fail "records: $bad answer(s) wrong"
libcaught() {
	lc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		lm_bad=$(querytest "$T/mutant-lib.sh")
		[ "$lm_bad" != 0 ] && pass "records mutant $lc_name: caught ($lm_bad answer(s) wrong)" || fail "records mutant $lc_name: not caught"
	else
		fail "records mutant $lc_name: its text is not in the library exactly once"
	fi
}
libcaught "the lines before FROM are counted" << 'EOF'
        if i < start:
            continue
===
        if i < 0:
            continue
EOF
libcaught "the path is not compared" << 'EOF'
            "path": (r.get("target") or {}).get("path", ""),
===
            "path": want.get("path", ""),
EOF
libcaught "a session-less record has a kind" << 'EOF'
            "kind": agent.get("kind", "") if agent else "none",
===
            "kind": agent.get("kind", "") if agent else "",
EOF
libcaught "a part of a path is taken for the whole" << 'EOF'
all(have["path"].find(v) >= 0 if k == "pathhas" else have.get(k) == v for k, v in want.items())
===
all(have["path"] == v if k == "pathhas" else have.get(k) == v for k, v in want.items())
EOF
libcaught "a part of a path is taken for any" << 'EOF'
all(have["path"].find(v) >= 0 if k == "pathhas" else have.get(k) == v for k, v in want.items())
===
all(True if k == "pathhas" else have.get(k) == v for k, v in want.items())
EOF
libcaught "the second argument is not read" << 'EOF'
            "arg1": args[1] if len(args) > 1 else "",
===
            "arg1": want.get("arg1", ""),
EOF

# rp, which the input check names a stand-in in a record by: a path by its
# bytes, an abstract name, which a record spells with a NUL first, by what
# follows its @.
awk '/^rp\(\) \{/ {f = 1} f {print} f && /^}/ {exit}' "$input" > "$T/rp.sh"
rptest() {
	(
		# shellcheck disable=SC1090 # the function under test.
		. "$1"
		bad=0
		[ "$(rp /tmp/.X11-unix/X97)" = "path=/tmp/.X11-unix/X97" ] || bad=$((bad + 1))
		[ "$(rp @/tmp/.X11-unix/X95)" = "pathhas=/tmp/.X11-unix/X95" ] || bad=$((bad + 1))
		[ "$(rp /run/user/1001/wayland-97)" = "path=/run/user/1001/wayland-97" ] || bad=$((bad + 1))
		echo "$bad"
	)
}
[ -s "$T/rp.sh" ] && [ "$(rptest "$T/rp.sh")" = 0 ] && pass "rp names a path by its bytes and an abstract name by what follows its @" || fail "rp: $(rptest "$T/rp.sh")"
rpcaught() {
	rpc_name=$1
	if mutate "$T/rp.sh" "$T/mutant-rp.sh"; then
		rpc_bad=$(rptest "$T/mutant-rp.sh")
		[ "$rpc_bad" != 0 ] && pass "rp mutant $rpc_name: caught" || fail "rp mutant $rpc_name: not caught"
	else
		fail "rp mutant $rpc_name: its text is not in the function exactly once"
	fi
}
rpcaught "an abstract name taken for a path" << 'EOF'
	@*) echo "pathhas=${1#@}" ;;
===
	@*) echo "path=${1#@}" ;;
EOF
rpcaught "a path taken for part of one" << 'EOF'
	*) echo "path=$1" ;;
===
	*) echo "pathhas=$1" ;;
EOF

# assert_fresh, with a stand-in tree, installed file, process and unit: it
# passes for the tree's own build, and stops, with the reason, for each
# way the daemon under test is not.
mkdir -p "$T/src/target/release" "$T/inst"
cat > "$T/src/target/release/guardd-linux" << 'EOF'
#!/bin/sh
echo "usage: guardd-linux --enforce --input off|told|refused --volumes off|told"
EOF
chmod 755 "$T/src/target/release/guardd-linux"
cp "$T/src/target/release/guardd-linux" "$T/inst/guardd-linux"
cp "$T/src/target/release/guardd-linux" "$T/inst/running"
printf '#!/bin/sh\necho an older build\n' > "$T/inst/older"
freshtest() {
	# freshtest LIB FLAGS INSTALLED RUNNING PID SERVING: assert_fresh's output
	# and status for a daemon so made.
	(
		SRC="$T/src"
		OUT="$T/out"
		PROGRAMS="$T/programs"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		INSTALLED="$T/inst/$3"
		SERVING_TRIES=2
		running=$4
		pidv=$5
		serving=$6
		sleep() { :; }
		sha256sum() {
			case $1 in
			/proc/*/exe) shasum -a 256 "$T/inst/$running" ;;
			*) shasum -a 256 "$1" ;;
			esac
		}
		systemctl() {
			case "$*" in
			"show -p MainPID --value $UNIT") echo "$pidv" ;;
			"show -p InvocationID --value $UNIT") echo inv1 ;;
			esac
		}
		journalctl() { [ "$serving" = yes ] && echo "report socket at $SOCKET"; }
		assert_fresh $2
	) 2>&1
}
r=$(freshtest "$lib" "--input --volumes" guardd-linux running 4242 yes)
case $r in
*"recorded: guardd-linux "*" is the tree's own build, names --input --volumes, and serves"*) pass "assert_fresh: the tree's own build, running and serving, passes and says so" ;;
*) fail "assert_fresh, the good case: $r" ;;
esac
checked() {
	# checked NAME LIB FLAGS INSTALLED RUNNING PID SERVING WORDS: the stop, with WORDS.
	r=$(freshtest "$2" "$3" "$4" "$5" "$6" "$7")
	rc=$?
	case $r in
	*"STOP: "*"$8"*) pass "$1: the run stops, saying: $8" ;;
	*) fail "$1: not stopped as it should be: $r" ;;
	esac
	[ "$rc" = 1 ] || fail "$1: exit $rc, not 1"
}
checked "a build that does not know the flag" "$lib" "--nonsense" guardd-linux running 4242 yes "does not name --nonsense in its help"
checked "an installed file that is another build" "$lib" "--input" older running 4242 yes "is not the tree's build"
checked "a process of an older build" "$lib" "--input" guardd-linux older 4242 yes "a copy of an older build still runs"
checked "no process" "$lib" "--input" guardd-linux running 0 yes "is not running"
checked "no report socket" "$lib" "--input" guardd-linux running 4242 no "does not serve"
r=$(freshtest "$lib" "--input" guardd-linux older 4242 yes)
case $r in *"a copy of an older build still runs"*) pass "a process of an older build is said to be one" ;; *) fail "an older process: $r" ;;
esac
freshcaught() {
	fc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		# The mutant must pass what should stop it, in at least one of the
		# five ways.
		fc_ok=""
		for case_args in "--nonsense|guardd-linux|running|4242|yes" "--input|older|running|4242|yes" "--input|guardd-linux|older|4242|yes" "--input|guardd-linux|running|0|yes" "--input|guardd-linux|running|4242|no"; do
			OLDIFS=$IFS
			IFS='|'
			# shellcheck disable=SC2086 # the five fields.
			set -- $case_args
			IFS=$OLDIFS
			out=$(freshtest "$T/mutant-lib.sh" "$1" "$2" "$3" "$4" "$5")
			case $out in *"STOP: "*) ;; *) fc_ok="$fc_ok $1/$2/$3/$4/$5" ;; esac
		done
		[ -n "$fc_ok" ] && pass "assert_fresh mutant $fc_name: caught (it lets pass:$fc_ok)" || fail "assert_fresh mutant $fc_name: not caught"
	else
		fail "assert_fresh mutant $fc_name: its text is not in the library exactly once"
	fi
}
freshcaught "the help is not read" << 'EOF'
		printf '%s\n' "$af_help" | grep -q -F -- "$flag" || stop
===
		true || stop
EOF
freshcaught "the installed file is not compared" << 'EOF'
	[ "$af_tree" = "$af_put" ] || stop
===
	true || stop
EOF
freshcaught "the running process is not compared" << 'EOF'
	[ "$af_tree" = "$af_run" ] || stop
===
	true || stop
EOF
freshcaught "a process of none is let pass" << 'EOF'
	[ -n "$af_pid" ] && [ "$af_pid" != 0 ] || stop
===
	true || stop
EOF
freshcaught "serving is not waited for" << 'EOF'
	wait_serving || stop
===
	true || stop
EOF

# The verdict by the floor.
verdict() {
	(
		SRC="$T/src"
		OUT="$T/out"
		PROGRAMS="$T/programs"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		pass=$2
		fail=$3
		finish "$4"
		echo "rc=$?"
	)
}
verdict "$lib" 5 0 5 | grep -q 'every check passed' && pass "finish: at the floor with no failure is a pass" || fail "finish at the floor"
verdict "$lib" 4 0 5 | grep -q 'not every check passed' && pass "finish: below the floor is a failure though none failed" || fail "finish below the floor"
verdict "$lib" 9 1 5 | grep -q 'rc=1' && pass "finish: a failing case fails the run, whatever the floor" || fail "finish with a failure"
caught_finish() {
	if mutate "$lib" "$T/mutant-lib.sh"; then
		cf=$(verdict "$T/mutant-lib.sh" 4 0 5 | grep -c 'every check passed')
		cg=$(verdict "$T/mutant-lib.sh" 9 1 5 | grep -c 'every check passed')
		[ "$cf" != 0 ] || [ "$cg" != 0 ] && pass "finish mutant $1: caught" || fail "finish mutant $1: not caught"
	else
		fail "finish mutant $1: its text is not in the library exactly once"
	fi
}
caught_finish "no floor" << 'EOF'
	if [ "$fail" -eq 0 ] && [ "$pass" -ge "$1" ]; then
===
	if [ "$fail" -eq 0 ]; then
EOF

# The check of the machine: started contained, a virtual machine and not a
# container, with a route and a gateway that does not answer. The function is
# the same text in the library and both probes; its thirteen machines are in
# test-guard-lib.sh. Here: the library's own, and what assert_contained does
# with its answer.
[ "$(guardbad "$lib")" = 0 ] && pass "contained_refusal in the library: a virtual machine started contained passes, and none of the twelve that fail it does" || fail "contained_refusal in the library answered $(guardbad "$lib") of its thirteen machines wrongly"
containedtest() {
	# containedtest LIB: assert_contained's answers over a machine that passes and one that does not.
	(
		SRC="$T/src"
		OUT="$T/out"
		PROGRAMS="$T/programs"
		gb_machine yes "0 kvm" 1 "default via 192.168.64.1 dev enp0s1 proto dhcp" 1
		# The library reads a fixed marker: this sources a copy that reads the test's own.
		sed "s#/run/guard-contained#$T/gmarker#g" "$1" > "$T/lib-marker.sh"
		cmp -s "$1" "$T/lib-marker.sh" && {
			echo 98
			exit
		}
		# shellcheck disable=SC1090 # the library under test.
		. "$T/lib-marker.sh"
		bad=0
		r=$( (PATH="$T/gbin"; assert_contained) 2>&1)
		[ -z "$r" ] || bad=$((bad + 1))
		rm -f "$T/gmarker"
		r=$( (PATH="$T/gbin"; assert_contained) 2>&1)
		case $r in "STOP: this machine does not hold the marker"*"stopped: "*) ;; *) bad=$((bad + 1)) ;; esac
		r=$( (PATH="$T/gbin"; assert_contained; echo went on) 2>&1)
		case $r in *"went on"*) bad=$((bad + 1)) ;; esac
		echo "$bad"
	)
}
bad=$(containedtest "$lib")
[ "$bad" = 0 ] && pass "assert_contained: says nothing for a machine started contained, and for one that is not stops the run with STOP and why, going no further" || fail "assert_contained: $bad answer(s) wrong"
containedcaught() {
	cc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		cc_bad=$(containedtest "$T/mutant-lib.sh")
		cc_fn=$(guardbad "$T/mutant-lib.sh")
		[ "$cc_bad" != 0 ] || [ "$cc_fn" != 0 ] && pass "assert_contained mutant $cc_name: caught" || fail "assert_contained mutant $cc_name: not caught"
	else
		fail "assert_contained mutant $cc_name: its text is not in the library exactly once"
	fi
}
containedcaught "the refusal does not stop the run" << 'EOF'
	ac_why=$(contained_refusal) || stop "$ac_why"
===
	ac_why=$(contained_refusal) || echo "$ac_why"
EOF
containedcaught "the marker is not asked for" << 'EOF'
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
===
	true || {
EOF
containedcaught "a ping that does not answer is not required" << 'EOF'
		1) return 0 ;;
===
		1) return 1 ;;
EOF
containedcaught "a missing route is taken for contained" << 'EOF'
	if [ -z "$cr_gw" ]; then
===
	if false; then
EOF
grep -q '^assert_contained$' "$input" && grep -q '^assert_contained$' "$volume" && pass "each check asks whether it is contained" || fail "a check does not ask whether the machine is contained"
# The machine is judged before the traps that clean up are armed, so that one
# that is refused is left as it was found; and before any change of it.
for f in "$input" "$volume"; do
	ac=$(grep -n '^assert_contained$' "$f" | head -n 1 | cut -d: -f1)
	tr_at=$(grep -n '^trap on_exit EXIT$' "$f" | head -n 1 | cut -d: -f1)
	root=$(grep -n '^\[ "\$(id -u)" = 0 \] || {$' "$f" | head -n 1 | cut -d: -f1)
	first=$(grep -n '^userdel\|^uninstall\|^clean$\|^install -d\|^mkdir\|^useradd\|^mount \|^losetup' "$f" | head -n 1 | cut -d: -f1)
	[ -n "$ac" ] && [ -n "$tr_at" ] && [ -n "$root" ] && [ "$root" -lt "$ac" ] && [ "$ac" -lt "$tr_at" ] && { [ -z "$first" ] || [ "$ac" -lt "$first" ]; } && pass "$(basename "$f"): the guard comes after the check that it is root, and before the traps that clean up and the first change of the machine" || fail "$(basename "$f"): the guard (line $ac) is not between the root check (line $root) and the traps (line $tr_at) or the first change (line $first)"
done
# The refused machine's clean-up never runs: the check, run as far as its guard
# with a machine that is refused, changes nothing and runs no trap.
for f in "$input" "$volume"; do
	awk '/^assert_contained$/ {print; exit} {print}' "$f" | sed -e '/^\. "\$SRC\/scripts\/linux\/check-lib.sh"/d' -e 's#^\[ "\$(id -u)" = 0 \] || {$#false || {#' > "$T/guard-run.sh"
	sed "s#/run/guard-contained#$T/none#g" "$lib" > "$T/lib-none.sh"
	r=$( (SRC="$T/src" OUT="$T/out" PATH="$T/gbin:$PATH"; . "$T/lib-none.sh"; . "$T/guard-run.sh"; echo went on) 2>&1)
	case $r in *"went on"*) bad=1 ;; *) bad=0 ;; esac
	[ "$bad" = 0 ] && pass "$(basename "$f"): a machine that is refused stops the run at the guard, with no trap armed and nothing cleaned" || fail "$(basename "$f"): the run went on past the guard: $r"
done
# Every path a check makes outside its own folders is removed by its clean-up:
# each absolute path under /tmp or /mnt the script names, but the folder of its
# results, is in clean() as it is written, or is a variable's value that clean()
# removes.
cleanpaths() {
	# cleanpaths SCRIPT: the paths the script makes that its clean() does not remove.
	cp_body=$(awk '/^clean\(\) \{/ {f = 1} f {print} f && /^}/ {exit}' "$1")
	cp_flat=" $(printf '%s' "$cp_body" | tr '\n\t' '  ') "
	for cp_p in $(grep -v '^[[:space:]]*#' "$1" | grep -o -E '(^|[^@A-Za-z0-9_$/])/(tmp|mnt)/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*' | sed -E 's#^[^/]*##' | sort -u); do
		case $cp_p in /tmp/.X11-unix | /tmp/guard-input-check | /tmp/guard-volume-check) continue ;; esac
		case $cp_flat in *" $cp_p "*) continue ;; esac
		cp_var=$(sed -n "s#^\([A-Z][A-Z0-9]*\)=$cp_p\$#\1#p" "$1" | head -n 1)
		if [ -n "$cp_var" ]; then
			case $cp_body in *"\"\$$cp_var\""*) continue ;; esac
		fi
		printf '%s\n' "$cp_p"
	done
}
for f in "$input" "$volume"; do
	left=$(cleanpaths "$f")
	[ -z "$left" ] && pass "$(basename "$f"): its clean-up removes every path the check makes, the lookalike in /tmp among them" || fail "$(basename "$f"): clean() leaves $(printf '%s' "$left" | tr '\n' ' ')"
done
cleancaught() {
	cl_name=$1
	if mutate "$2" "$T/mutant-check.sh"; then
		cl_left=$(cleanpaths "$T/mutant-check.sh")
		[ -n "$cl_left" ] && pass "clean-up mutant $cl_name: caught, leaving $(printf '%s' "$cl_left" | tr '\n' ' ')" || fail "clean-up mutant $cl_name: not caught"
	else
		fail "clean-up mutant $cl_name: its text is not in the check exactly once"
	fi
}
cleancaught "the input check leaves the lookalike /tmp/wayland-97" "$input" << 'EOF'
/tmp/.X11-unix/X96 /tmp/wayland-97
===
/tmp/.X11-unix/X96
EOF
cleancaught "the input check leaves a stand-in X socket" "$input" << 'EOF'
/tmp/.X11-unix/X97 /tmp/.X11-unix/X97x
===
/tmp/.X11-unix/X97x
EOF
cleancaught "the volume check leaves its mount folder" "$volume" << 'EOF'
	rm -rf "$W" "$M"
===
	rm -rf "$W"
EOF
# The folder for X sockets is removed only where the check made it.
grep -q 'x11_made=yes' "$input" && grep -q '\[ "\$x11_made" = yes \] && rmdir /tmp/.X11-unix' "$input" && pass "the input check removes the folder for X sockets only where it made it" || fail "the input check does not track the folder for X sockets it made"

# wait_said: a line the daemon says a moment after it serves is waited for.
saidtest() {
	(
		SRC="$T/src"
		OUT="$T/out"
		PROGRAMS="$T/programs"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		sleep() { :; }
		n=0
		daemon_said() {
			n=$((n + 1))
			[ "$n" -ge 4 ] && [ "$1" = "the line" ]
		}
		bad=0
		wait_said "the line" || bad=$((bad + 1))
		n=0
		wait_said "another line" && bad=$((bad + 1))
		echo "$bad $n"
	)
}
[ "$(saidtest "$lib")" = "0 100" ] && pass "wait_said: a line that comes after three looks is found, and one that never comes is looked for a hundred times and not found" || fail "wait_said: $(saidtest "$lib")"
saidcaught() {
	if mutate "$lib" "$T/mutant-lib.sh"; then
		[ "$(saidtest "$T/mutant-lib.sh")" != "0 100" ] && pass "wait_said mutant: caught" || fail "wait_said mutant: not caught"
	else
		fail "wait_said mutant: its text is not in the library exactly once"
	fi
}
saidcaught << 'EOF'
		daemon_said "$1" && return 0
===
		return 1
EOF

# The traps of each check: its own lines, from `installed=no` to the trap on a
# signal, run under the shell Ubuntu has as sh, with a stand-in for each
# command that changes a machine, and the run ended by a signal in the middle.
# The stand-ins log what they are asked; what the check restores must be there.
if [ -x /bin/dash ]; then under=/bin/dash; else under=sh; fi
trapsrun() {
	# trapsrun SCRIPT SIGNAL: the log of what the stand-ins were asked after the signal.
	awk '/^installed=no$/ {f = 1} f {print} /^trap .exit 130. INT TERM HUP$/ {exit}' "$1" | sed "s#/etc/guard-linux/setup.conf#$T/traps-setup.conf#g" > "$T/traps-body.sh"
	mkdir -p "$T/traps-programs" "$T/traps-out"
	printf '#!/bin/sh\n' > "$T/traps-programs/guard-setup.sh"
	chmod 755 "$T/traps-programs/guard-setup.sh"
	: > "$T/traps-setup.conf"
	: > "$T/traps.log"
	cat > "$T/traps-harness.sh" << EOF
LOG="$T/traps.log"
PROGRAMS="$T/traps-programs"
OUT="$T/traps-out"
W="$T/traps-w"
S="$T/traps-s"
M="$T/traps-m"
UID1=
pkill() { echo "pkill \$*" >> "\$LOG"; }
sleep() { :; }
id() { return 0; }
userdel() { echo "userdel \$*" >> "\$LOG"; }
rm() { echo "rm \$*" >> "\$LOG"; }
rmdir() { echo "rmdir \$*" >> "\$LOG"; }
losetup() { :; }
umount() { echo "umount \$*" >> "\$LOG"; }
mountpoint() { return 0; }
sh() { echo "sh \$*" >> "\$LOG"; }
. "$T/traps-body.sh"
installed=yes
kill -$2 \$\$
echo "survived the signal" >> "\$LOG"
EOF
	$under "$T/traps-harness.sh" > /dev/null 2>&1
	cat "$T/traps.log"
}
trapsmet() {
	# trapsmet SCRIPT: the count of what the trap should have done and did not, for each signal.
	tm_bad=0
	for sig in TERM INT HUP; do
		log=$(trapsrun "$1" "$sig")
		case $log in *"sh $T/traps-programs/guard-setup.sh uninstall"*) ;; *) tm_bad=$((tm_bad + 1)) ;; esac
		case $log in *"userdel -r"*) ;; *) tm_bad=$((tm_bad + 1)) ;; esac
		case $log in *"survived"*) tm_bad=$((tm_bad + 1)) ;; esac
	done
	echo "$tm_bad"
}
for f in "$input" "$volume"; do
	[ "$(trapsmet "$f")" = 0 ] && pass "$(basename "$f"): killed by TERM, INT or HUP in the middle of its run, in $(basename "$under"), it uninstalls what it installed, removes its account and goes no further" || fail "$(basename "$f"): its traps: $(trapsmet "$f") unmet"
done
trapscaught() {
	tc_name=$1
	tc_file=$2
	if mutate "$tc_file" "$T/mutant-check.sh"; then
		[ "$(trapsmet "$T/mutant-check.sh")" != 0 ] && pass "traps mutant $tc_name: caught" || fail "traps mutant $tc_name: not caught"
	else
		fail "traps mutant $tc_name: its text is not in the check exactly once"
	fi
}
trapscaught "the volume check's trap on a signal is gone" "$volume" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapscaught "the volume check's trap on exit is gone" "$volume" << 'EOF'
trap on_exit EXIT
===
true
EOF
trapscaught "the input check's trap on a signal is gone" "$input" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapscaught "the input check no longer uninstalls on exit" "$input" << 'EOF'
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
===
		true
EOF

# The volume check's pair for --volume-own: a volume named by --volume alone,
# through its bind mount, is told, which shows it is judged; named own by its
# other mount point it is not. Dropping the flag, or the control, must fail
# this: the pair is what makes the own cases able to fail.
[ "$(grep -c '^arm ownctl --volumes told --volume "\$M/a" --volume "\$M/bb"$' "$volume")" = 1 ] && [ "$(grep -c '^arm own --volumes told --volume "\$M/a" --volume "\$M/bb" --volume-own "\$M/b"$' "$volume")" = 1 ] && pass "the volume check's own arm names its volume own and its control does not, both naming its bind mount by --volume" || fail "the volume check's pair for --volume-own is not as it should be"
own_ctl=$(awk '/^arm ownctl / {f = 1} /^arm own / {f = 0} f {print}' "$volume")
own_arm=$(awk '/^arm own / {f = 1} /^arm off / {f = 0} f {print}' "$volume")
printf '%s\n' "$own_ctl" | grep -q 'wait_records "\$from" 1 rule=R-036 would=log arg0=write "path=\$M/b"' && printf '%s\n' "$own_arm" | grep -q 'records "\$from" rule=R-036 "path=\$M/b")" = 0' && pass "the control expects the volume told, and the own arm expects it not told" || fail "the pair's expectations are not as they should be"
# Each case that says a use was not told shows first that it was made.
[ "$(grep -o 'wrote agent\|wrote developer' "$volume" | wc -l | tr -d ' ')" -ge 5 ] && pass "the volume check's negative cases write through wrote, which says the file is there" || fail "the volume check's negative cases do not all write through wrote"
grep -q '\[ "\$(cat "\$M/a/proj/f" 2> /dev/null)" = mine \]' "$volume" && grep 'agent_in "\$M/a/proj"' "$volume" | grep -q 'echo mine > \$M/a/proj/f;.*echo exit' && pass "the project's case has the session write, ends well and shows what it wrote is there" || fail "the project's case shows no write"
# Every install is marked first, so that an install that went through and did
# not serve is uninstalled at exit: `installed=yes` comes before it.
before_install() {
	awk -v pat="$2" '$0 ~ pat && prev != "installed=yes" && prev != "\tinstalled=yes" {bad++} {prev = $0} END {print bad + 0}' "$1"
}
[ "$(before_install "$input" 'install_as (told|refused|off)')" = 0 ] && pass "the input check marks itself installed before each of its installs" || fail "the input check's installs: one is not preceded by installed=yes"
arm_installed=$(awk '/^arm\(\) \{/ {f = 1} f {print} f && /^}/ {exit}' "$volume" | awk '/installed=yes/ {y = NR} /install_as/ {i = NR} END {print (y > 0 && y < i) ? "yes" : "no"}')
[ "$arm_installed" = yes ] && pass "the volume check's arm marks itself installed before it installs" || fail "the volume check's arm installs before it marks itself installed"


# The network check: each of its starts of guardd-linux names a mode, since
# one that names none prints its usage and ends, and attached_cleanly, by its
# own text over a stand-in log, passes for a daemon that started and runs
# and gave no new warning, and for no other.
network=$here/network-check.sh
modes=$(awk '/nohup "\$D\/guardd-linux"/ {n++; if ($0 ~ / --(enforce|observe) /) m++} END {print n + 0, m + 0}' "$network")
[ "$modes" = "4 4" ] && pass "each start of guardd-linux in the network check names a mode" || fail "the network check's starts of guardd-linux, and those that name a mode: $modes"
grep -A 12 '^# --observe with --network on' "$network" | grep -q 'guardd-linux" --observe .*' && pass "the network check's observe mode is asked for" || fail "the network check does not ask for observe mode"
cleanly() {
	# cleanly SCRIPT STARTS PID WARNINGS: attached_cleanly's answer, where one
	# start and no warning came before.
	(
		W=$T/net
		mkdir -p "$W"
		: > "$W/guardd.log"
		cl_i=0
		while [ $cl_i -lt "$2" ]; do echo "guardd-linux: started in 5 ms" >> "$W/guardd.log"; cl_i=$((cl_i + 1)); done
		[ "$4" = 0 ] || echo "guardd-linux: $4" >> "$W/guardd.log"
		gpid=$3 sg_before=1
		lines_with() { grep -c -F -- "$2" "$1"; }
		eval "$(sed -n '/^attached_cleanly() {$/,/^}$/p' "$1")"
		attached_cleanly "0 0" && echo yes || echo no
	)
}
sh -c 'exit 0' &
gone=$!
wait $gone
nettest() {
	echo "$(cleanly "$1" 2 $$ 0) $(cleanly "$1" 1 $$ 0) $(cleanly "$1" 2 $gone 0) $(cleanly "$1" 2 $$ 'NOT JUDGED') $(cleanly "$1" 2 $$ 'NOT IN PLACE')"
}
[ "$(nettest "$network")" = "yes no no no no" ] && pass "attached_cleanly passes for a daemon that started, runs and gave no warning, and for no other" || fail "attached_cleanly: $(nettest "$network")"
grep -v 'kill -0 "\$gpid" 2> /dev/null || return 1' "$network" > "$T/net-mutant.sh"
[ "$(nettest "$T/net-mutant.sh")" = "yes yes yes no no" ] && pass "attached_cleanly without its look at the daemon: caught" || fail "attached_cleanly's mutant: $(nettest "$T/net-mutant.sh")"

done_with
