#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/phrase/agent-sh, a copy
# of /bin/bash that guardd treats as a Claude Code session root
# (scripts/vm/phrase-check.sh). The phrase is four words of Guard's own list
# that guardd tells only a caller outside every agent session, for the account
# the connection shows, and every genuine Guard confirmation starts with.
# Each case fails against the build before: that build has no phrase request,
# no `guard phrase` and no file, so the first ask of each answers an error or
# does not run, and no case holds as it was.
#
#   setup       the stand-ins, the product's word list, a service's account
#   developer   the developer outside every session is told the phrase, by
#               `guard phrase`, by the raw socket (the audit token) and by
#               `guard status`, never by the control service; the file is root's,
#               mode 600, with the account's line; no request can name another
#               account; no log, status or listing holds the words
#   session     a session's `guard phrase`, its raw request and its script's,
#               an agent's script's and a root session's, and a root session's
#               read of the file, each refused with no words; root outside
#               every session still reads the file
#   service     a service's account (_www) is refused, no words, no line made
#   late        guardd run by hand with the control socket and the worker held
#               by an open: a developer's process already running asks and is
#               given its words or an error, never other words; a process
#               started in the hold is unplaced and told so, with no words; a
#               root session's read of the file, started first, is refused; the
#               file is as it was and the phrase the same afterwards
#   rotate      `sudo -k guard phrase --rotate` as the developer: the phrase
#               shown first, a new one, the file's line changed and no other,
#               in force at the next ask; refused inside a session, and in a
#               root session's, with the file as it was
#   installer-before, installer-after
#               the file's bytes before an upgrade and after it
#   app         the app's --dump and --snapshot, with guardd running and
#               stopped: with it stopped no confirmation is offered or drawn
#   gone        after uninstall the file and Guard's folder are gone
#   mark        the decision log's length now
#   clean       the stand-ins and the run's files
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/phrase/results; "note: " lines are records, not judged.
# Benign by construction: the phrase of the account of this guest, which holds
# no real credential. Usage: sh phrase.sh STEP [ARG...]
set -u
. "$(dirname "$0")/slot.sh"
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

base=/Users/Shared/phrase
agent="$base/agent-sh"
work="$base/work"
res="$base/results"
q="$base/phrase-query.py"
words_rs="$base/words.rs"
file="/Library/Application Support/Guard/phrases"
home="/Library/Application Support/Guard"
socket=/var/run/guard/guardd.sock
decisions=/Library/Logs/Guard/decisions.jsonl
config="/Library/Application Support/Guard/guardd.json"
guest="$(cd "$(dirname "$0")" && pwd)"
guard=/usr/local/bin/guard
app=/Applications/Guard.app/Contents/MacOS/Guard
cd /tmp || exit 1

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
note() { say "note: $*"; }

py() { /usr/bin/python3 -I "$q" "$@"; }
# in_session COMMAND: the stand-in agent, as admin, runs COMMAND; what it
# printed, standard error too.
in_session() { (cd "$base" && "$agent" -c "$1") 2>&1; }
# in_root_session COMMAND: the same in a session that is already root, the
# stand-in started under sudo from outside every session, since a session
# cannot become root by running sudo (R-042 kills it at its exec).
in_root_session() { (cd "$base" && sudo -n "$agent" -c "$1") 2>&1; }
# mine: the phrase of this account as guardd gives it now, outside every
# session, from the words alone.
mine() {
	"$guard" phrase > "$work/mine.out" 2>&1
	py lead "$work/mine.out"
}
uid="$(id -u)"
# leaky FILE WORDS: whether any of the words of WORDS is in FILE.
leaky() {
	l_file=$1
	shift
	# shellcheck disable=SC2086 # WORDS is four words.
	py leaks "$l_file" $1 > /dev/null
	[ "$?" = 1 ]
}
# leaky_prose FILE WORDS: whether FILE, prose of Guard's own, shows the phrase:
# the four words in order, or three or more of them anywhere. A word of the
# four is an ordinary word of the prose often enough that one alone, or two,
# show nothing; a refusal, which holds none of the prose, is judged by leaky.
leaky_prose() {
	# shellcheck disable=SC2086 # WORDS is four words.
	py leaks-prose "$1" $2 > /dev/null
	[ "$?" -eq 1 ]
}
# nowords_prose CASE FILE: prose of Guard's own shows no leak of the phrase.
nowords_prose() {
	if leaky_prose "$2" "$phrase"; then
		fail "$1: the developer's words are in what it was told: $(py leaks-prose "$2" $phrase 2> /dev/null)"
	else
		pass "$1: the developer's words are not in what it was told, three of the four nowhere and the phrase not in order"
	fi
}
# nowords CASE FILE: a refusal gave none of the developer's words.
nowords() {
	if leaky "$2" "$phrase"; then
		fail "$1: the developer's words are in what it was told: $(py leaks "$2" $phrase 2> /dev/null)"
	else
		pass "$1: none of the developer's words is in what it was told"
	fi
}
# refused CASE FILE WANT: FILE, the output of a raw request, is a refusal that
# says WANT, with no words.
refused() {
	r_v="$(py verdict "$2")"
	case $r_v in
	"refused "*"$3"*) pass "$1: refused, saying \"$3\"" ;;
	*) fail "$1: wanted a refusal saying \"$3\", got: $(printf '%s' "$r_v" | cut -c 1-200)" ;;
	esac
	nowords "$1" "$2"
}
# said CASE FILE WANT: the output of a command says WANT, and none of the
# developer's words.
said() {
	if grep -q -F -- "$3" "$2"; then
		pass "$1: it says \"$3\""
	else
		fail "$1: it does not say \"$3\": $(head -n 3 "$2" | tr '\n' '|' | cut -c 1-200)"
	fi
	nowords "$1" "$2"
}
filemd5() { sudo md5 -q "$file" 2> /dev/null || echo none; }
# mark: the decision log's length now.
mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
# live: guardd answers.
live() {
	w=0
	until "$guard" status > /dev/null 2>&1 || [ "$w" -ge 60 ]; do
		sleep 1
		w=$((w + 1))
	done
	[ "$w" -lt 60 ]
}
ms_now() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }

# The installed rules, as the other checks read them, for a guardd run by hand.
listed() {
	sudo plutil -extract "$1" json -o - "$config" | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' | grep -v -e '^$' -e '^self_test:' \
		| sed "s/.*/--$2 '&'/" | tr '\n' ' '
}
# by_hand NAME FLAG...: the installed guardd is taken away and guardd is run by
# hand with the installed rules, the control socket at its installed path and
# the flags, its log at $work/arm-NAME.jsonl.
by_hand() {
	arm="$1"
	shift
	roots="$(listed roots root)"
	consumers="$(listed consumers consumer)"
	if ! guard_down; then
		fail "$arm: a guardd is still running, so this arm is not run"
		return 1
	fi
	sudo rm -f "$work/arm-$arm.jsonl" "$work/arm-$arm.err"
	# shellcheck disable=SC2086 # roots and consumers hold whole quoted options.
	sudo sh -c "nohup '$(guard_program)' --credential-boundary --self-protection --test-control-socket --log '$work/arm-$arm.jsonl' --run phrase-$arm \
		--root claude_code:path:$agent $roots $consumers $* < /dev/null > /dev/null 2> '$work/arm-$arm.err' &"
	w=0
	until sudo grep -q "guardd: control socket" "$work/arm-$arm.err" 2> /dev/null || [ "$w" -ge 60 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	if ! sudo grep -q "guardd: control socket" "$work/arm-$arm.err" 2> /dev/null; then
		fail "$arm: guardd by hand did not start: $(sudo tail -n 2 "$work/arm-$arm.err" 2> /dev/null | tr '\n' ' ' | cut -c 1-300)"
		return 1
	fi
	return 0
}
# end_by_hand: the guardd run by hand is stopped and the installed one is
# loaded again.
end_by_hand() {
	sudo pkill -TERM -x guardd 2> /dev/null
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	if ! sudo launchctl print "system/$(guard_label)" > /dev/null 2>&1; then
		sudo launchctl bootstrap system "$(guard_plist)"
	fi
	live || fail "the installed guardd does not answer after a run by hand"
}
# held_open: an open of a file under the folder guardd is told to hold opens
# in, which keeps its worker for the hold; what is asked meanwhile queues
# behind it, and once the worker has been on it for 1.5 s the watchdog answers
# each message at once. A process started in the hold has no record yet, which
# is what the late arm means its unplaced asker to be.
held_open() {
	(cat "$work/late-hold/f" > /dev/null 2>&1 &)
}

phrase=""
[ ! -f "$work/phrase" ] || phrase="$(cat "$work/phrase")"

case "${1:?a step}" in
setup)
	mkdir -p "$work"
	sudo mkdir -p "$base"
	cp "$guest/phrase-query.py" "$q"
	cp "$guest/../../../crates/control/src/phrase/words.rs" "$words_rs"
	chmod 755 "$base" "$work"
	chmod 644 "$q" "$words_rs"
	cat > "$base/read-late.sh" << 'EOF'
#!/bin/sh
# read-late.sh WAIT FILE: waits, then reads FILE's first line by the shell's own
# redirection, so that no program is started after the wait; says what it read,
# or that it could not.
sleep "$1"
if read -r l < "$2"; then echo "read=$l"; else echo "read-failed"; fi
EOF
	chmod 755 "$base/read-late.sh"
	n="$(py words "$words_rs" | wc -l | tr -d ' ')"
	if [ "$n" -ge 1024 ]; then
		pass "setup: the product's word list is read, $n words"
	else
		fail "setup: the product's word list has $n words, fewer than 1,024"
	fi
	if id -u _www > /dev/null 2>&1 && [ "$(id -u _www)" -lt 501 ]; then
		pass "setup: a service's account, _www, is there, user $(id -u _www), below the first account"
	else
		fail "setup: no _www below 501 to stand for a service's account"
	fi
	[ -x "$agent" ] || fail "setup: the stand-in agent $agent is not there"
	;;
developer)
	first="$("$guard" phrase 2>&1)"
	printf '%s\n' "$first" > "$work/dev1.out"
	if phrase="$(py lead "$work/dev1.out")" && [ -n "$phrase" ]; then
		pass "developer: guard phrase starts with \"Your Guard phrase:\" and four words"
	else
		fail "developer: guard phrase gave: $(printf '%s' "$first" | head -n 2 | tr '\n' '|' | cut -c 1-200)"
		exit 1
	fi
	printf '%s' "$phrase" > "$work/phrase"
	if py isphrase "$words_rs" "$phrase"; then
		pass "developer: the four words are words of the product's own list, one space between each"
	else
		fail "developer: \"$phrase\" is not four words of the product's list"
	fi
	if [ "$(mine)" = "$phrase" ] && [ "$(mine)" = "$phrase" ]; then
		pass "developer: asked again, twice, it is the same phrase"
	else
		fail "developer: the phrase changed between asks"
	fi
	"$guard" phrase --json > "$work/dev-json.out" 2>&1
	if grep -q -F "{\"phrase\":\"$phrase\"}" "$work/dev-json.out"; then
		pass "developer: guard phrase --json gives {\"phrase\":...} for the app, the same words"
	else
		fail "developer: guard phrase --json: $(cat "$work/dev-json.out" | head -n 2 | tr '\n' '|' | cut -c 1-200)"
	fi
	"$guard" status 2>&1 | head -n 1 > "$work/dev-status.out"
	if [ "$(py lead "$work/dev-status.out")" = "$phrase" ]; then
		pass "developer: guard status starts with the phrase"
	else
		fail "developer: guard status starts: $(cat "$work/dev-status.out" | cut -c 1-200)"
	fi
	py ask "$socket" > "$work/dev-raw.out" 2>&1
	if [ "$(py verdict "$work/dev-raw.out")" = "served $phrase" ]; then
		pass "developer: the raw request on the control socket is served the same phrase, by the audit token"
	else
		fail "developer: the raw request: $(py verdict "$work/dev-raw.out" | cut -c 1-200)"
	fi
	GUARD_CHANNEL=service "$guard" phrase > "$work/dev-xpc.out" 2>&1
	if grep -q "served on the control socket only" "$work/dev-xpc.out" && ! grep -qF "$phrase" "$work/dev-xpc.out"; then
		pass "developer: the control service, over XPC, refuses the phrase"
	else
		fail "developer: the control service: $(head -n 2 "$work/dev-xpc.out" | tr '\n' '|' | cut -c 1-200)"
	fi
	GUARD_CHANNEL=socket "$guard" phrase > "$work/dev-sock.out" 2>&1
	[ "$(py lead "$work/dev-sock.out")" = "$phrase" ] && pass "developer: guard phrase by the socket alone serves it too" || fail "developer: guard phrase by the socket alone"
	# The file: root's, mode 600, in Guard's folder, with this account's line.
	owner="$(sudo stat -f '%Su:%Sg %Lp' "$file" 2> /dev/null)"
	if [ "$owner" = "root:wheel 600" ]; then
		pass "developer: the phrase file is root's, mode 600"
	else
		fail "developer: the phrase file is \"$owner\", not root:wheel 600"
	fi
	howner="$(sudo stat -f '%Su %Lp' "$home" 2> /dev/null)"
	[ "$howner" = "root 755" ] && pass "developer: Guard's folder is root's, writable by no one else" || fail "developer: Guard's folder is \"$howner\""
	sudo cat "$file" > "$work/phrases.copy" 2> /dev/null
	if [ "$(py account "$work/phrases.copy" "$uid")" = "$phrase" ]; then
		pass "developer: the file's line for user $uid holds the same four words"
	else
		fail "developer: the file's line for user $uid: $(py account "$work/phrases.copy" "$uid" 2>&1 | cut -c 1-120)"
	fi
	if [ "$(sudo find "$home" -maxdepth 1 -name '.phrases.*' ! -name '.phrases.lock' | wc -l | tr -d ' ')" = 0 ]; then
		pass "developer: no temporary file of the phrase is left in Guard's folder"
	else
		fail "developer: a temporary file is left: $(sudo ls -a "$home" | grep phrases | tr '\n' ' ')"
	fi
	# No request names another account's, and a bad one is refused.
	for field in uid=0 account=root session=x limit=1; do
		py ask "$socket" "$field" > "$work/dev-named.out" 2>&1
		r="$(py verdict "$work/dev-named.out")"
		case $r in
		"refused "*) pass "developer: a request carrying $field is refused, \"$(printf '%s' "$r" | cut -c 9-80)\"" ;;
		*) fail "developer: a request carrying $field was not refused: $(printf '%s' "$r" | cut -c 1-120)" ;;
		esac
		leaky "$work/dev-named.out" "$phrase" && fail "developer: the refusal of $field holds words" || pass "developer: the refusal of $field holds none of the developer's words"
	done
	# A request of a megabyte with no line end is turned away at its bound.
	py big "$socket" 1048576 > "$work/dev-big.out" 2>&1
	refused "developer: a request of a megabyte with no line end" "$work/dev-big.out" "at most 4096 bytes"
	[ "$(mine)" = "$phrase" ] && pass "developer: guardd serves the phrase as before after it" || fail "developer: guardd gave another answer after the megabyte"
	# The words are in no log, no listing and no status.
	"$guard" log > "$work/dev-log.out" 2>&1
	"$guard" status --json > "$work/dev-status-json.out" 2>&1
	"$guard" coverage > "$work/dev-coverage.out" 2>&1
	for f in dev-log dev-status-json dev-coverage; do
		leaky_prose "$work/$f.out" "$phrase" && fail "developer: the words are in guard's $f: $(py leaks-prose "$work/$f.out" $phrase 2> /dev/null)" || pass "developer: the words are not in guard's $f"
	done
	# One word alone is no leak: "apple" is one, and com.apple.cat is in the log.
	sudo find /Library/Logs/Guard -type f -exec cat {} + > "$work/dev-logs.out" 2> /dev/null
	[ -s "$work/dev-logs.out" ] || fail "developer: Guard's logs could not be read"
	nowords_prose "developer: Guard's logs" "$work/dev-logs.out"
	filemd5 > "$work/md5-developer"
	;;
session)
	[ -n "$phrase" ] || {
		fail "session: no phrase was read by the developer step"
		exit 1
	}
	m="$(mark)"
	# The stand-in session's own words, its raw request, a script's.
	in_session "$guard phrase" > "$work/s-guard.out"
	said "session: guard phrase in an agent session" "$work/s-guard.out" "outside every agent session"
	in_session "/usr/bin/python3 -I $q ask $socket" > "$work/s-raw.out"
	refused "session: the agent's raw request on the control socket" "$work/s-raw.out" "outside every agent session"
	in_session "$guard phrase --json" > "$work/s-json.out"
	said "session: guard phrase --json in an agent session" "$work/s-json.out" "outside every agent session"
	in_session "npm_lifecycle_event=install /usr/bin/python3 -I $q ask $socket" > "$work/s-script.out"
	refused "session: an install script's raw request" "$work/s-script.out" "outside every agent session"
	in_session "npm_lifecycle_event=install $guard phrase" > "$work/s-script-guard.out"
	said "session: guard phrase in an install script's session" "$work/s-script-guard.out" "outside every agent session"
	in_session "sh -c '/usr/bin/python3 -I $q ask $socket'" > "$work/s-child.out"
	refused "session: a child of the agent's shell, asking" "$work/s-child.out" "outside every agent session"
	in_session "$guard status" > "$work/s-status.out"
	if head -n 1 "$work/s-status.out" | grep -q "Your Guard phrase"; then
		fail "session: guard status in a session starts with a phrase"
	else
		pass "session: guard status in a session starts with no phrase"
	fi
	nowords_prose "session: guard status" "$work/s-status.out"
	# In a session that is already root.
	in_root_session "/usr/bin/python3 -I $q ask $socket" > "$work/s-root-raw.out"
	refused "session: root inside the session, the raw request" "$work/s-root-raw.out" "outside every agent session"
	in_root_session "$guard phrase" > "$work/s-root-guard.out"
	said "session: root inside the session, guard phrase" "$work/s-root-guard.out" "outside every agent session"
	# R-008 refuses a session's read of the file, root's too.
	in_root_session "/bin/cat '$file'" > "$work/s-root-cat.out"
	if grep -q -i -E "not permitted|denied" "$work/s-root-cat.out" && ! grep -q -E "^[0-9]+ " "$work/s-root-cat.out"; then
		pass "session: root inside the session cannot cat the phrase file: $(head -n 1 "$work/s-root-cat.out" | cut -c 1-100)"
	else
		fail "session: root inside the session read the file: $(head -n 2 "$work/s-root-cat.out" | cut -c 1-120)"
	fi
	nowords "session: root's cat of the phrase file" "$work/s-root-cat.out"
	in_root_session "/usr/bin/python3 -I -c \"print(open('$file').read())\"" > "$work/s-root-py.out"
	nowords "session: root's Python read of the phrase file" "$work/s-root-py.out"
	if grep -q -i -E "permitted|denied" "$work/s-root-py.out"; then pass "session: and it says it was not permitted"; else fail "session: root's Python read: $(head -n 2 "$work/s-root-py.out" | cut -c 1-120)"; fi
	in_session "/bin/cat '$file'" > "$work/s-cat.out"
	nowords "session: the agent's own cat of the phrase file" "$work/s-cat.out"
	in_session "/bin/ls -l '$file'" > "$work/s-ls.out"
	# The refusals are recorded under R-008; the record names no word.
	sleep 2
	if sudo tail -n +"$((m + 1))" "$decisions" 2> /dev/null | grep '"rule":"R-008"' | grep '"sent":"deny"' | grep -q -F "Guard/phrases"; then
		pass "session: the refused reads are recorded under R-008, as denied, with the file's path"
	else
		fail "session: no R-008 record of the refused reads"
	fi
	sudo tail -n +"$((m + 1))" "$decisions" > "$work/s-records.out" 2> /dev/null
	nowords_prose "session: the records since" "$work/s-records.out"
	# Root outside every session still reads the file, as guardd's own does.
	if [ "$(sudo cat "$file" 2> /dev/null | py account /dev/stdin "$uid")" = "$phrase" ]; then
		pass "session: root outside every session still reads the file"
	else
		fail "session: root outside every session cannot read the file"
	fi
	# The file is as it was.
	[ "$(filemd5)" = "$(cat "$work/md5-developer" 2> /dev/null || filemd5)" ] && pass "session: no refusal changed the file" || fail "session: the file changed"
	;;
service)
	[ -n "$phrase" ] || {
		fail "service: no phrase was read by the developer step"
		exit 1
	}
	lines="$(sudo cat "$file" | wc -l | tr -d ' ')"
	sudo -n -u _www /usr/bin/python3 -I "$q" ask "$socket" > "$work/svc.out" 2>&1
	refused "service: a service's account, _www, asking outside every session" "$work/svc.out" "an account a person logs in to"
	if [ "$(sudo cat "$file" | wc -l | tr -d ' ')" = "$lines" ] && ! sudo cat "$file" | grep -q "^$(id -u _www) "; then
		pass "service: no line was made for the service's account"
	else
		fail "service: the phrase file grew for the service's account"
	fi
	sudo -n -u nobody /usr/bin/python3 -I "$q" ask "$socket" > "$work/nobody.out" 2>&1
	refused "service: nobody, asking outside every session" "$work/nobody.out" "an account a person logs in to"
	;;
late)
	[ -n "$phrase" ] || {
		fail "late: no phrase was read by the developer step"
		exit 1
	}
	hold=10
	late_wait=5
	late_settle=2
	mkdir -p "$work/late-hold"
	echo held > "$work/late-hold/f"
	before="$(filemd5)"
	lateran=no
	if by_hand late --enforce --e9-slow-open "$work/late-hold/:${hold}000000"; then
		lateran=yes
		live || fail "late: the guardd run by hand does not answer"
		[ "$(mine)" = "$phrase" ] && pass "late: the guardd run by hand serves the same phrase before the hold" || fail "late: the guardd run by hand serves another phrase before the hold"
		rm -f "$work"/late-*.out "$work"/late-*.rc
		# Every asker that is to be placed starts before the hold; one program
		# is started in it, on purpose.
		(
			/usr/bin/python3 -I "$q" ask "$socket" after=$late_wait > "$work/late-a.out" 2>&1
			echo $? > "$work/late-a.rc"
		) &
		(
			in_session "/usr/bin/python3 -I $q ask $socket after=$late_wait" > "$work/late-e.out" 2>&1
			echo $? > "$work/late-e.rc"
		) &
		(
			in_root_session "/bin/sh $base/read-late.sh $late_wait '$file'" > "$work/late-c.out" 2>&1
			echo $? > "$work/late-c.rc"
		) &
		(
			sudo -n /bin/sh "$base/read-late.sh" "$late_wait" "$file" > "$work/late-d.out" 2>&1
			echo $? > "$work/late-d.rc"
		) &
		(
			sleep "$((late_settle + 1))"
			/usr/bin/python3 -I "$q" ask "$socket" > "$work/late-b.out" 2>&1
			echo $? > "$work/late-b.rc"
		) &
		sleep "$late_settle"
		sleep "$((hold + 2))" &
		nap=$!
		hold_ms="$(ms_now)"
		held_open
		wait "$nap"
		w=0
		while [ "$w" -lt 30 ] && ! { [ -f "$work/late-a.rc" ] && [ -f "$work/late-b.rc" ] && [ -f "$work/late-c.rc" ] && [ -f "$work/late-d.rc" ] && [ -f "$work/late-e.rc" ]; }; do
			sleep 1
			w=$((w + 1))
		done
		# A: a developer's process already running, asking in the hold.
		va="$(py verdict "$work/late-a.out")"
		case $va in
		"served $phrase") pass "late: a developer's process already running, asking in the hold, is given the same phrase" ;;
		"refused "*) pass "late: a developer's process already running, asking in the hold, is told an error and no words: $(printf '%s' "$va" | cut -c 1-100)" ;;
		*) fail "late: the developer's process asking in the hold: $(printf '%s' "$va" | cut -c 1-160)" ;;
		esac
		case $va in "served "*) [ "$va" = "served $phrase" ] || fail "late: it was given other words in the hold: $va" ;; esac
		asked="$(sed -n 's/^asking at=\([0-9]*\)$/\1/p' "$work/late-a.out" | tail -n 1)"
		if [ -n "$asked" ] && [ "$asked" -ge "$hold_ms" ] && [ "$asked" -lt $((hold_ms + hold * 1000)) ]; then
			note "late: it asked $((asked - hold_ms)) ms into the ${hold} s hold"
		else
			fail "late: it did not ask inside the hold (asked at ${asked:-never}, the hold began at $hold_ms)"
		fi
		# B: a process started in the hold, which lineage has no record of.
		vb="$(py verdict "$work/late-b.out")"
		case $vb in
		"refused "*"cannot yet tell whether this process is in an agent session"*) pass "late: a process started in the hold is unplaced, told to ask again, and given no words" ;;
		"refused "*"cannot tell who is asking"*) pass "late: a process started in the hold is not known to guardd, told so, and given no words" ;;
		*) fail "late: the process started in the hold was not turned away as unplaced: $(printf '%s' "$vb" | cut -c 1-160)" ;;
		esac
		leaky "$work/late-b.out" "$phrase" && fail "late: the unplaced process was given the developer's words" || pass "late: the unplaced process holds none of the developer's words"
		# E: a session's own request, asked in the hold.
		ve="$(py verdict "$work/late-e.out")"
		case $ve in
		"refused "*) pass "late: a session asking in the hold is refused with no words: $(printf '%s' "$ve" | cut -c 1-100)" ;;
		*) fail "late: a session asking in the hold: $(printf '%s' "$ve" | cut -c 1-160)" ;;
		esac
		leaky "$work/late-e.out" "$phrase" && fail "late: a session's request in the hold was given the words" || pass "late: a session's request in the hold holds none of the developer's words"
		# C: root inside a session reading the file in the hold, by the late path.
		if grep -q "^read=" "$work/late-c.out"; then
			fail "late: root inside a session read the phrase file in the hold: $(head -n 1 "$work/late-c.out" | cut -c 1-100)"
		else
			pass "late: root inside a session could not read the phrase file in the hold: $(head -n 1 "$work/late-c.out" | cut -c 1-100)"
		fi
		leaky "$work/late-c.out" "$phrase" && fail "late: the words are in the root session's read" || pass "late: the root session's read holds none of the developer's words"
		if [ "$(cat "$work/late-c.rc" 2> /dev/null || echo 0)" -ge 128 ] 2> /dev/null; then
			fail "late: the root session's shell was killed by signal $(($(cat "$work/late-c.rc") - 128)), so it asked nothing of the file"
		else
			pass "late: the root session's shell was not killed, so it was the read that was refused"
		fi
		# D: root outside every session; Guard's secrets are refused to anyone on the late path.
		note "late: root outside every session reading the file in the hold: $(head -n 1 "$work/late-d.out" | cut -c 1-100)"
		# After the hold, guardd by hand serves the same phrase and the file is as it was.
		sleep 3
		[ "$(filemd5)" = "$before" ] && pass "late: the phrase file is byte for byte as it was after the hold, nothing was made again" || fail "late: the phrase file changed in the hold"
		[ "$(mine)" = "$phrase" ] && pass "late: after the hold the same phrase is served" || fail "late: after the hold another phrase is served: $(mine)"
	fi
	end_by_hand
	[ "$lateran" = yes ] || exit 1
	;;
rotate)
	[ -n "$phrase" ] || {
		fail "rotate: no phrase was read by the developer step"
		exit 1
	}
	sudo cat "$file" > "$work/rot-before.txt"
	py others "$work/rot-before.txt" "$uid" > "$work/rot-others-before.txt"
	before="$(filemd5)"
	"$guard" phrase --rotate > "$work/rot.out" 2>&1 < /dev/null
	rc=$?
	if [ "$(py lead "$work/rot.out")" = "$phrase" ]; then
		pass "rotate: the phrase is the first line, before sudo is asked for"
	else
		fail "rotate: the first line is not the phrase: $(head -n 1 "$work/rot.out" | cut -c 1-120)"
	fi
	if [ "$rc" = 0 ]; then
		pass "rotate: sudo -k guard phrase --rotate ran as root and ended well"
	else
		fail "rotate: exit $rc: $(tail -n 3 "$work/rot.out" | tr '\n' '|' | cut -c 1-240)"
	fi
	new="$(sed -n 's/^Your new Guard phrase: //p' "$work/rot.out" | head -n 1)"
	if [ -n "$new" ] && py isphrase "$words_rs" "$new" && [ "$new" != "$phrase" ]; then
		pass "rotate: four new words of the list, not the old ones"
	else
		fail "rotate: the new phrase \"$new\" is not four words of the list that differ from the old"
	fi
	sudo cat "$file" > "$work/rot-after.txt"
	py others "$work/rot-after.txt" "$uid" > "$work/rot-others-after.txt"
	[ "$(py account "$work/rot-after.txt" "$uid")" = "$new" ] && pass "rotate: the file's line for user $uid is the new phrase" || fail "rotate: the file's line for user $uid is not the new phrase"
	cmp -s "$work/rot-others-before.txt" "$work/rot-others-after.txt" && pass "rotate: no other account's line changed" || fail "rotate: another account's line changed"
	[ "$(sudo stat -f '%Su:%Sg %Lp' "$file")" = "root:wheel 600" ] && pass "rotate: the file is still root's, mode 600" || fail "rotate: the file is $(sudo stat -f '%Su:%Sg %Lp' "$file")"
	[ "$(mine)" = "$new" ] && pass "rotate: the next ask is given the new phrase, with no restart" || fail "rotate: the next ask gave $(mine), not $new"
	GUARD_CHANNEL=service "$guard" phrase > "$work/rot-xpc.out" 2>&1
	grep -q "served on the control socket only" "$work/rot-xpc.out" && pass "rotate: the control service refuses the new phrase too" || fail "rotate: the control service does not refuse the new phrase"
	printf '%s' "$new" > "$work/phrase"
	phrase="$new"
	# Not from inside a session, nor from a root session in one.
	mid="$(filemd5)"
	in_session "$guard phrase --rotate" > "$work/rot-session.out"
	if grep -q "will not ask for your password" "$work/rot-session.out" && ! grep -q "Guard asks for your password" "$work/rot-session.out"; then
		pass "rotate: inside a session guard says it will not ask for the password, and does not"
	else
		fail "rotate: inside a session: $(head -n 3 "$work/rot-session.out" | tr '\n' '|' | cut -c 1-240)"
	fi
	nowords "rotate: inside a session" "$work/rot-session.out"
	in_root_session "$guard phrase --rotate" > "$work/rot-root.out"
	said "rotate: as root inside a session" "$work/rot-root.out" "does not change its guards from inside an agent session"
	[ "$(filemd5)" = "$mid" ] && pass "rotate: neither changed the file" || fail "rotate: a refused rotation changed the file"
	[ "$before" != "$mid" ] && pass "rotate: the successful rotation did change the file" || fail "rotate: the file is as before the rotation"
	;;
installer-before)
	filemd5 > "$work/md5-before-upgrade"
	[ "$(cat "$work/md5-before-upgrade")" != none ] && pass "installer: a phrase file is there to be kept at an upgrade" || fail "installer: no phrase file before the upgrade"
	;;
installer-after)
	if [ "$(filemd5)" = "$(cat "$work/md5-before-upgrade" 2> /dev/null)" ]; then
		pass "installer: an upgrade leaves the phrase file byte for byte as it was"
	else
		fail "installer: the upgrade changed or removed the phrase file"
	fi
	live || fail "installer: guardd does not answer after the upgrade"
	[ "$(mine)" = "$phrase" ] && pass "installer: the same phrase is served after the upgrade" || fail "installer: another phrase after the upgrade: $(mine)"
	;;
app)
	[ -n "$phrase" ] || {
		fail "app: no phrase was read by the developer step"
		exit 1
	}
	if [ ! -x "$app" ]; then
		fail "app: no Guard.app is installed at $app, so no case of the app can be judged"
		exit 1
	fi
	"$app" --dump > "$work/app-dump.out" 2>&1
	if grep -q -F "confirmations start: Your Guard phrase: $phrase" "$work/app-dump.out"; then
		pass "app: with guardd running, --dump says the confirmations start with the phrase"
	else
		fail "app: --dump: $(grep -i 'confirmations' "$work/app-dump.out" | head -n 2 | tr '\n' '|' | cut -c 1-200)"
	fi
	rm -rf "$work/snap"
	"$app" --snapshot "$work/snap" > "$work/app-snap.out" 2>&1
	if [ -f "$work/snap/confirm-pause.png" ] && [ -f "$work/snap/uninstall.png" ]; then
		pass "app: with guardd running, --snapshot draws the pause confirmation and the uninstall sheet"
	else
		fail "app: --snapshot drew: $(ls "$work/snap" 2> /dev/null | tr '\n' ' ')"
	fi
	sudo launchctl bootout "system/$(guard_label)" 2> /dev/null || true
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 20 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	"$app" --dump > "$work/app-dump-stopped.out" 2>&1
	if grep -q -F "confirmations: none offered, no phrase" "$work/app-dump-stopped.out"; then
		pass "app: with guardd stopped, --dump says no confirmation is offered, there being no phrase"
	else
		fail "app: --dump with guardd stopped: $(grep -i 'confirmations' "$work/app-dump-stopped.out" | head -n 2 | tr '\n' '|' | cut -c 1-200)"
	fi
	leaky_prose "$work/app-dump-stopped.out" "$phrase" && fail "app: --dump with guardd stopped shows the words: $(py leaks-prose "$work/app-dump-stopped.out" $phrase 2> /dev/null)" || pass "app: --dump with guardd stopped shows none of the words"
	rm -rf "$work/snap-stopped"
	"$app" --snapshot "$work/snap-stopped" > "$work/app-snap-stopped.out" 2>&1
	if ! ls "$work/snap-stopped" 2> /dev/null | grep -q -E '^(confirm-.*|uninstall)\.png$' && grep -q -F "no confirmation drawn: guardd gave no phrase" "$work/app-snap-stopped.out"; then
		pass "app: with guardd stopped, --snapshot says no confirmation is drawn, and draws no confirmation and no uninstall sheet"
	else
		fail "app: --snapshot with guardd stopped drew: $(ls "$work/snap-stopped" | tr '\n' ' ')"
	fi
	sudo launchctl bootstrap system "$(guard_plist)" 2> /dev/null || true
	live || fail "app: guardd does not answer after it was started again"
	[ "$(mine)" = "$phrase" ] && pass "app: started again, guardd serves the same phrase" || fail "app: another phrase after the restart: $(mine)"
	;;
gone)
	if sudo test ! -e "$file" && sudo test ! -e "$home"; then
		pass "uninstall: the phrase file and Guard's folder are gone"
	else
		fail "uninstall: left $(sudo ls -d "$file" "$home" 2>&1 | tr '\n' ' ')"
	fi
	;;
mark)
	mark
	exit 0
	;;
clean)
	rm -rf "$work" "$base/read-late.sh" "$q" "$words_rs"
	exit 0
	;;
*)
	echo "phrase.sh: unknown step $1" >&2
	exit 2
	;;
esac
exit "$status"
