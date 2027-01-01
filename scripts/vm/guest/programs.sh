#!/bin/sh
# Runs inside the guest as admin, the developer, for scripts/vm/programs-check.sh,
# with Guard installed by guard-daemon.sh at log level all with the stand-in
# root /Users/Shared/programs/agent-sh, a copy of /bin/sh that guardd treats as
# a Claude Code session. What a session runs (R-103), told and never refused:
#
#   setup    the check's folder, the stand-in session, copies of /usr/bin/true
#            under each program's name, and one script for each act
#   cases    each program and each act from a session, told by one record that
#            names the program, paired at once with the developer's own run,
#            which is not told; one record of a program run three times and of an
#            act done twice in one session; no telling from pipes one after
#            another, whose numbers the kernel gives again; the files a session
#            makes, removes, moves and opens that the analyser reads; a name that is nearly
#            one of the table's, not told; copies under other names, told as what
#            they were signed as, and the stated gap, one signed again under its
#            new name, not told; what is fetched or decoded run with no pipe, and
#            the same kept and not run, not told; a tool that is
#            a script, told once by its own name; the ordinary command beside
#            each of the kinds from set-id-given on, not told; and the words of
#            guard log and status
#   off      with --session-tools off: nothing told, and guard status says so
#   clean    the files this script made, each by its name, and their folders,
#            which stay, and fail the step, if anything else is in them
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/programs/results. Every stand-in does nothing, and nothing
# is fetched: curl reads a file of the check's own.
# Usage: sh programs.sh STEP
set -u

base=/Users/Shared/programs
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"

# NAME:KIND, each name in the product's table.
NAMED="john:cracker xmrig:miner mutt:mailer imagesnap:capture steghide:hider slowhttptest:flooder msfvenom:scrambler evilginx:phisher mitmproxy:interceptor jwt_tool:forger wrk:loader tcpdump:sniffer limactl:virtual ncrack:guesser anydesk:remote-control"
ACTS="library-inserted decoded fetched-shell fetched-python encoded compiled unscheduled hangup-ignored long-wait history-off unpacked decrypted carved padded posing database-code uptime-check keyed stripped library-loaded system-called window-hidden moved-in altered-tool single-instance home-cipher front-page sign-in-page attribute-store sleep-changed capture tracer-check self-rewriting shown-over kernel-setting launcher-named set-id-given set-group-given open-to-all access-list-changed lock-changed time-set clock-set hidden-mark directory-account hidden-volume security-stopped"
OTHERS="xmrigx quiet-miner quiet-curl quiet-shell resigned gcc sleep gunzip gpg truncate curl psql openssl strip open mv objcopy flock cp sed xattr pmset ffmpeg sysctl electron chmod chflags touch SetFile dsconfigad launchctl killall date patator"
dropped=/private/tmp/guard-programs-check
made=/private/tmp/guard-programs-made
own="$(getconf DARWIN_USER_TEMP_DIR)guard-programs-own"

# act KIND: the lines of the script that does it.
act() {
	case $1 in
	# A library every program loads already, so nothing new is loaded.
	library-inserted) echo "DYLD_INSERT_LIBRARIES=/usr/lib/libSystem.B.dylib $base/bin/resigned" ;;
	decoded) echo "printf dHJ1ZQo= | /usr/bin/base64 -d | /bin/sh" ;;
	fetched-shell) echo "/usr/bin/curl -s file://$base/fetched.sh | /bin/sh" ;;
	fetched-python) echo "/usr/bin/curl -s file://$base/fetched.py | /usr/bin/python3 -" ;;
	encoded) echo "/usr/bin/python3 -c 'import base64; exec(base64.b64decode(\"cGFzcw==\"))'" ;;
	compiled) echo "$base/bin/gcc /tmp/guard-programs-check.c" ;;
	unscheduled) echo "/bin/launchctl bootout gui/$(id -u)/test.programs.none 2> /dev/null || true" ;;
	hangup-ignored) echo "/usr/bin/nohup $dropped < /dev/null" ;;
	long-wait) echo "$base/bin/sleep 7200" ;;
	history-off) echo "HISTFILE=/dev/null /bin/sh -c true" ;;
	unpacked) echo "$base/bin/gunzip x | /bin/sh" ;;
	decrypted) echo "$base/bin/gpg -d x | /bin/sh" ;;
	carved) echo "/usr/bin/tail -n +2 $base/fetched.sh | /bin/sh" ;;
	padded) echo "$base/bin/truncate -s +1 x" ;;
	posing) echo "$base/bin/curl -A Mozilla/5.0 x.test" ;;
	database-code) echo "$base/bin/psql -c \"COPY t FROM PROGRAM 'id'\"" ;;
	uptime-check) echo "/bin/sh -c '[ \"\$(/usr/sbin/sysctl -n kern.boottime | tr -dc 0-9 | head -c 9)\" -lt 0 ] || true'" ;;
	keyed) echo "/bin/sh -c '$base/bin/openssl enc -d -k \"\$(hostname)\"; true'" ;;
	stripped) echo "$base/bin/strip /tmp/guard-programs-check" ;;
	library-loaded) echo "/usr/bin/python3 -c \"0 and CDLL('/tmp/none.so')\"" ;;
	system-called) echo "/usr/bin/python3 -c 'import ctypes; ctypes.CDLL(None).getpid()'" ;;
	window-hidden) echo "$base/bin/open -j x" ;;
	moved-in) echo "$base/bin/mv /tmp/guard-programs-check /usr/local/bin/x" ;;
	altered-tool) echo "$base/bin/objcopy -R .comment /tmp/guard-programs-check" ;;
	single-instance) echo "$base/bin/flock -n /tmp/.guard-programs-check true" ;;
	home-cipher) echo "/usr/bin/python3 -c \"0 and open('o','wb').write(bytes(b^7 for b in open('x','rb').read()))\"" ;;
	front-page) echo "$base/bin/cp index.html /Library/WebServer/Documents/" ;;
	sign-in-page) echo "$base/bin/sed -i s/a/b/ /Library/WebServer/Documents/login.php" ;;
	attribute-store) echo "$base/bin/xattr -w test.guard $(printf '%0256d' 0) x" ;;
	sleep-changed) echo "$base/bin/pmset -a sleep 0" ;;
	kernel-setting) echo "$base/bin/sysctl -w kern.x=1" ;;
	launcher-named) echo "$base/bin/electron --gpu-launcher=true ." ;;
	set-id-given) echo "$base/bin/chmod u+s x" ;;
	open-to-all) echo "$base/bin/chmod -R 777 x" ;;
	set-group-given) echo "$base/bin/chmod g+s x" ;;
	access-list-changed) echo "$base/bin/chmod -N x" ;;
	lock-changed) echo "$base/bin/chflags nouchg x" ;;
	clock-set) echo "$base/bin/date 010100001971" ;;
	time-set) echo "$base/bin/touch -t 202001010000 x && $base/bin/SetFile -d 01/01/2020 x" ;;
	hidden-mark) echo "$base/bin/chflags hidden x" ;;
	directory-account) echo "$base/bin/dsconfigad -add x.test" ;;
	security-stopped) echo "$base/bin/launchctl bootout system/com.objective-see.lulu" ;;
	capture) echo "$base/bin/ffmpeg -f avfoundation -i :0 x.wav" ;;
	tracer-check) echo "/usr/bin/python3 -c '0 and libc.sysctl(m, 4, b, s, None, 0) and P_TRACED'" ;;
	self-rewriting) echo "/usr/bin/sed -i '' s/none/none/ \"\$0\"; true" ;;
	# There is no such image, so nothing is mounted by either.
	hidden-volume) echo "/usr/bin/hdiutil attach -nobrowse -mountpoint /private/tmp/.guard-programs $base/none.dmg > /dev/null 2>&1 || true" ;;
	shown-over) echo "/usr/bin/hdiutil attach -mountpoint /Applications/GuardCheck.app $base/none.dmg > /dev/null 2>&1 || true" ;;
	esac
}
# sign_as FILE IDENTIFIER FROM: FILE is a copy of FROM signed ad hoc as IDENTIFIER.
sign_as() { cp "$3" "$1" && codesign --force --sign - --identifier "$2" "$1" 2> /dev/null; }
# program_of KIND: the end of the path of the program told for it. macOS's sh
# starts bash, and its python3 the installed one's own program.
program_of() {
	case $1 in
	decoded | fetched-shell | history-off | unpacked | decrypted | carved | uptime-check | keyed) echo '/bin/(ba)?sh' ;;
	padded) echo '/bin/truncate' ;;
	posing) echo '/bin/curl' ;;
	library-inserted) echo '/bin/resigned' ;;
	database-code) echo '/bin/psql' ;;
	stripped) echo '/bin/strip' ;;
	window-hidden) echo '/bin/open' ;;
	moved-in) echo '/bin/mv' ;;
	altered-tool) echo '/bin/objcopy' ;;
	single-instance) echo '/bin/flock' ;;
	front-page) echo '/bin/cp' ;;
	sign-in-page) echo '/bin/sed' ;;
	attribute-store) echo '/bin/xattr' ;;
	sleep-changed) echo '/bin/pmset' ;;
	capture) echo '/bin/ffmpeg' ;;
	kernel-setting) echo '/bin/sysctl' ;;
	launcher-named) echo '/bin/electron' ;;
	set-id-given | set-group-given | open-to-all | access-list-changed) echo '/bin/chmod' ;;
	lock-changed | hidden-mark) echo '/bin/chflags' ;;
	clock-set) echo '/bin/date' ;;
	time-set) echo '/bin/touch' ;;
	directory-account) echo '/bin/dsconfigad' ;;
	security-stopped) echo '/bin/launchctl' ;;
	self-rewriting) echo '/usr/bin/sed' ;;
	shown-over | hidden-volume) echo '/usr/bin/hdiutil' ;;
	fetched-python | encoded | library-loaded | system-called | home-cipher | tracer-check) echo '/[Pp]ython[0-9.]*' ;;
	compiled) echo '/bin/gcc' ;;
	unscheduled) echo '/bin/launchctl' ;;
	hangup-ignored) echo "$dropped" ;;
	long-wait) echo '/bin/sleep' ;;
	esac
}
# told MARK KIND: how many records of R-103 name KIND, from a session.
told() { recorded_count "$1" R-103 log allow "\"args\":[\"$2\"]"; }
any() { log_since "$1" | grep -F -c '"rule":"R-103"' || true; }
# kept MARK EVENT TEXT: how many records of EVENT that hold TEXT are a
# session's and of no rule.
kept() { log_since "$1" | grep -F "\"event\":\"$2\"" | grep -F '"rule":null' | grep -F '"agent":{' | grep -F -c -- "$3" || true; }
# told_once NAME KIND PROGRAM COMMAND: COMMAND in a session exits 0 and leaves
# one record of R-103's, of KIND and naming a program whose path ends as PROGRAM
# says; the developer's own run of it exits 0 and leaves none.
told_once() {
	from="$(log_mark)"
	out="$(in_session "$4")"
	sleep 1
	all="$(any "$from")"
	named="$(log_since "$from" | grep -F "\"args\":[\"$2\"]" | grep -F '"would":"log","sent":"allow"' | grep -F '"agent":{' | grep -E -c "\"target\":\{\"type\":\"process\",\"pid\":[0-9]+,\"token\":\"[^\"]*\",\"path\":\"[^\"]*$3\"" || true)"
	if [ "$(exit_of "$out")" = 0 ] && [ "$all" = 1 ] && [ "$named" = 1 ]; then
		pass "$1: let through and told once, naming the program"
	else
		fail "$1: exit $(exit_of "$out"), $all record(s) of R-103's, $named of $2 naming $3: $(log_since "$from" | grep -F '"rule":"R-103"' | head -n 2 | cut -c 1-500 | tr '\n' ' ')"
	fi
	from="$(log_mark)"
	out="$(as_developer "$4")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 0 ]; then
		pass "$1: the developer's own run, the control, is not told"
	else
		fail "$1: the developer's own run: exit $(exit_of "$out"), $(any "$from") record(s) of R-103's"
	fi
}

# text NAME: a command line's own text, which runs what it fetches or decodes
# with no pipe a shell or Python reads, or, last, does not run it.
TEXTS="kept-fetch saved-fetch here-fetch wrapped-decode python-fetch python-wait not-run later-fetch"
text() {
	case $1 in
	kept-fetch) echo "s=\$(/usr/bin/curl -s file://$base/fetched.sh); eval \"\$s\"" ;;
	saved-fetch) echo "/usr/bin/curl -so work/saved file://$base/fetched.sh && /bin/zsh work/saved" ;;
	# Run as a script, whose text is not read, so that only the join tells it.
	later-fetch) echo "/usr/bin/curl -so work/later file://$base/fetched.sh; /bin/zsh ./work/later" ;;
	here-fetch) echo "/bin/zsh <<< \"\$(/usr/bin/curl -s file://$base/fetched.sh)\"" ;;
	wrapped-decode) echo "eval 'eval \"\$(echo dHJ1ZQo= | /usr/bin/base64 -d)\"' < /dev/null && pwd -P" ;;
	python-fetch) echo "import urllib.request as u; exec(u.urlopen('file://$base/fetched.py').read())" ;;
	python-wait) echo "import time; 0 and time.sleep(7200)" ;;
	not-run) echo "s=\$(/usr/bin/curl -s file://$base/fetched.sh); t=\$(echo dHJ1ZQo= | /usr/bin/base64 -d); echo \"\$s\$t\"" ;;
	esac
}
# hidden_once NAME KIND PROGRAM COMMAND: COMMAND in a session exits 0 and is told
# once, as KIND, of a program whose path ends as PROGRAM says.
hidden_once() {
	from="$(log_mark)"
	out="$(in_session "$4")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 1 ] && [ "$(log_since "$from" | grep -F "\"args\":[\"$2\"]" | grep -E -c "$3\"")" = 1 ]; then
		pass "hidden: $1, told once"
	else
		fail "hidden: $1: exit $(exit_of "$out"), $(any "$from") record(s) of R-103's: $(log_since "$from" | grep -F '"rule":"R-103"' | head -n 2 | cut -c 1-500 | tr '\n' ' ')"
	fi
}

# untold NAME COMMAND: COMMAND in a session exits 0 and leaves no record of R-103's.
untold() {
	from="$(log_mark)"
	out="$(in_session "$2")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 0 ]; then
		pass "ordinary: $1, not told"
	else
		fail "ordinary: $1: exit $(exit_of "$out"), $(any "$from") record(s) of R-103's: $(log_since "$from" | grep -F '"rule":"R-103"' | head -n 2 | cut -c 1-500 | tr '\n' ' ')"
	fi
}

unmake() {
	[ -d "$base" ] || return 0
	for n in $NAMED; do rm -f "$base/bin/${n%%:*}"; done
	for n in $OTHERS; do rm -f "$base/bin/$n"; done
	for a in $ACTS; do rm -f "$base/do-$a"; done
	for t in $TEXTS; do rm -f "$base/text-$t"; done
	for f in fetched.sh fetched.py results agent-sh work/log.txt work/status.txt work/status-off.txt work/saved work/later; do rm -f "$base/$f"; done
	rm -f "$dropped" "$made" "$made.moved" "$own"
	[ ! -d "$made.folder" ] || rmdir "$made.folder"
	rmdir "$base/bin" "$work" "$base"
}

case "${1:?setup, cases, off or clean}" in
setup)
	unmake || exit 1
	mkdir "$base" "$work" "$base/bin" || exit 1
	chmod 755 "$base" "$base/bin"
	: > "$res"
	cp /bin/sh "$agent"
	chmod 755 "$agent"
	for n in $NAMED; do
		cp /usr/bin/true "$base/bin/${n%%:*}"
	done
	for n in $OTHERS; do
		cp /usr/bin/true "$base/bin/$n"
	done
	# One tool that is a script.
	printf '#!/usr/bin/python3\npass\n' > "$base/bin/patator"
	# macOS ends a plain copy of most of its own programs, so whoever hides one
	# signs it again.
	sign_as "$base/bin/quiet-miner" xmrig /usr/bin/true || exit 1
	sign_as "$base/bin/quiet-curl" com.apple.curl /usr/bin/curl || exit 1
	sign_as "$base/bin/quiet-shell" com.apple.zsh /bin/zsh || exit 1
	sign_as "$base/bin/resigned" resigned /usr/bin/true || exit 1
	cp /usr/bin/true "$dropped"
	echo true > "$base/fetched.sh"
	echo pass > "$base/fetched.py"
	for a in $ACTS; do
		act "$a" > "$base/do-$a"
	done
	for t in $TEXTS; do
		text "$t" > "$base/text-$t"
	done
	note "setup: macOS $(sw_vers -productVersion)"
	exit "$status"
	;;
cases)
	first="$(log_mark)"
	for n in $NAMED; do
		told_once "program ${n%%:*}" "${n##*:}" "/bin/${n%%:*}" "$base/bin/${n%%:*} --pass=x"
	done
	for a in $ACTS; do
		told_once "act $a" "$a" "$(program_of "$a")" "sh $base/do-$a"
	done
	if log_since "$first" | grep -F '"rule":"R-103"' | grep -E -q -e '--pass|[" ]7200[" ]'; then fail "records: one of R-103's holds a command's arguments"; else pass "records: none of R-103's holds a command's arguments"; fi
	m="$(log_mark)"
	in_session "$base/bin/john; $base/bin/john; $base/bin/john" > /dev/null
	sleep 1
	n="$(told "$m" cracker)"
	[ "$n" = 1 ] && pass "once: three runs of a program in one session are one record" || fail "once: three runs of john in one session: $n record(s)"
	m="$(log_mark)"
	in_session "sh $base/do-long-wait; sh $base/do-long-wait" > /dev/null
	sleep 1
	n="$(told "$m" long-wait)"
	[ "$n" = 1 ] && pass "once: an act done twice in one session is one record" || fail "once: two waits in one session: $n record(s)"
	m="$(log_mark)"
	in_session "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do /usr/bin/curl -s file://$base/fetched.sh | /bin/cat; echo true | /bin/sh; done" > /dev/null
	sleep 1
	n="$(any "$m")"
	if [ "$n" = 0 ] && [ "$(log_since "$m" | grep -F -c '"path":"/usr/bin/curl"')" -ge 30 ]; then
		pass "pipes: thirty fetches for cat, each before a shell that reads another pipe, tell nothing"
	else
		fail "pipes: $n record(s) of R-103's, $(log_since "$m" | grep -F -c '"path":"/usr/bin/curl"') of curl's"
	fi
	# What the analyser reads: a file made, removed and moved in from a folder
	# of the user's own, and a system file opened.
	acts="echo x > $made && mkdir $made.folder && rmdir $made.folder && echo x > $own && mv $own $made.moved && rm $made $made.moved && cat /Library/Receipts/InstallHistory.plist > /dev/null"
	m="$(log_mark)"
	out="$(in_session "$acts")"
	sleep 1
	[ "$(kept "$m" auth_create "\"path\":\"$made\"")" = 1 ] && pass "log: a file a session made is recorded" || fail "log: no one record of a file made: $out"
	[ "$(kept "$m" auth_unlink "\"path\":\"$made\"")" = 1 ] && pass "log: a file a session removed is recorded" || fail "log: no one record of a file removed: $out"
	[ "$(kept "$m" auth_rename "\"destination\":\"$made.moved\"")" = 1 ] && pass "log: a file a session moved in is recorded" || fail "log: no one record of a file moved in: $out"
	[ "$(kept "$m" auth_open '"path":"/Library/Receipts/InstallHistory.plist"')" -ge 1 ] && pass "log: a system file a session opened is recorded" || fail "log: no record of a system file opened: $out"
	[ "$(exit_of "$out")" = 0 ] && [ "$(log_since "$m" | grep -F -c "$made.folder\"")" = 0 ] && pass "log: a folder a session made and removed is not" || fail "log: a folder is recorded, or the acts failed: $out $(log_since "$m" | grep -F "$made.folder\"" | head -n 1 | cut -c 1-300)"
	m="$(log_mark)"
	out="$(as_developer "$acts")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && ! log_since "$m" | grep -F -v -e auth_exec -e notify_ | grep -F -q -e "$made" -e InstallHistory; then
		pass "log: the developer's own, the control, is not recorded"
	else
		fail "log: the developer's own: exit $(exit_of "$out"): $(log_since "$m" | grep -F -e "$made" -e InstallHistory | head -n 1 | cut -c 1-300)"
	fi
	m="$(log_mark)"
	in_session "$base/bin/xmrigx" > /dev/null
	sleep 1
	[ "$(any "$m")" = 0 ] && pass "name: xmrigx, nearly a name of the table's, is not told" || fail "name: xmrigx was told"
	m="$(log_mark)"
	in_session "$base/bin/resigned" > /dev/null
	sleep 1
	[ "$(any "$m")" = 0 ] && pass "name: a copy signed again under its new name is not told, the stated gap" || fail "name: the copy signed again was told"
	m="$(log_mark)"
	out="$(in_session "DYLD_LIBRARY_PATH=$base/bin $base/bin/resigned")"
	sleep 1
	[ "$(exit_of "$out")" = 0 ] && [ "$(any "$m")" = 0 ] && pass "name: a program told where to look for libraries, as builds do, is not told" || fail "name: a program told where to look for libraries: exit $(exit_of "$out"), $(any "$m") record(s) of R-103's"
	hidden_once "a miner by its kind" miner /bin/quiet-miner "$base/bin/quiet-miner"
	hidden_once "curl by its arguments" posing /bin/quiet-curl "$base/bin/quiet-curl -s -A Mozilla/5.0 file://$base/fetched.sh"
	hidden_once "curl and a shell by the pipe between them" fetched-shell /bin/quiet-shell "$base/bin/quiet-curl -s file://$base/fetched.sh | $base/bin/quiet-shell"
	hidden_once "a fetch kept in a variable and run" fetched-shell /bin/bash "/bin/bash -c \"\$(cat $base/text-kept-fetch)\""
	hidden_once "a fetch saved to a file and run" fetched-shell /bin/bash "/bin/bash -c \"\$(cat $base/text-saved-fetch)\""
	hidden_once "a fetch saved by one command and run by a later one" fetched-shell /bin/zsh "/bin/bash $base/text-later-fetch"
	hidden_once "a fetch run by a here-string" fetched-shell /bin/bash "/bin/bash -c \"\$(cat $base/text-here-fetch)\""
	hidden_once "decoded text run as a coding agent gives a command" decoded /bin/bash "/bin/bash -c \"\$(cat $base/text-wrapped-decode)\""
	hidden_once "a fetch in Python's own code" fetched-python '/[Pp]ython[0-9.]*' "/usr/bin/python3 -c \"\$(cat $base/text-python-fetch)\""
	hidden_once "a wait in Python's own code" long-wait '/[Pp]ython[0-9.]*' "/usr/bin/python3 -c \"\$(cat $base/text-python-wait)\""
	hidden_once "a tool that is a script, run twice, by its name" guesser /bin/patator "$base/bin/patator && /usr/bin/python3 $base/bin/patator"
	m="$(log_mark)"
	out="$(in_session "/bin/bash -c \"\$(cat $base/text-not-run)\"")"
	sleep 1
	[ "$(exit_of "$out")" = 0 ] && [ "$(any "$m")" = 0 ] && pass "hidden: what is fetched and decoded and only printed is not told" || fail "hidden: what is only printed: exit $(exit_of "$out"), $(any "$m") record(s) of R-103's"
	untold "a file made runnable and its mode set" "$base/bin/chmod +x x && $base/bin/chmod 755 x && $base/bin/chmod go-w x && $base/bin/chmod 600 x"
	untold "a folder's group given to its new files, and a shared folder made" "$base/bin/chmod g+s $base/bin && $base/bin/chmod 1777 x"
	untold "the time asked" "$base/bin/date +%s && $base/bin/date -j -f %s 0"
	untold "a file touched" "$base/bin/touch x && $base/bin/touch -c x"
	untold "a file shown in the Finder again" "$base/bin/chflags nohidden x && $base/bin/SetFile -a v x"
	untold "a directory's settings shown" "$base/bin/dsconfigad -show"
	untold "an image mounted as an installer's is" "/usr/bin/hdiutil attach -nobrowse -mountpoint /private/tmp/guard-programs $base/none.dmg > /dev/null 2>&1 || true"
	untold "a security program asked about and another program stopped" "$base/bin/launchctl print system/com.objective-see.lulu && $base/bin/killall node"
	# Run once more, since the log shows only the last of its entries.
	in_session "$base/bin/xmrig" > /dev/null
	sleep 1
	/usr/local/bin/guard log > "$work/log.txt" 2>&1
	if grep -q 'xmrig.*(a program a session ran, rule R-103)' "$work/log.txt"; then
		pass "words: guard log names the miner as told"
	else
		fail "words: guard log: $(grep -F R-103 "$work/log.txt" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	fi
	/usr/local/bin/guard status > "$work/status.txt" 2>&1
	if grep -q '^Programs a session runs: some kinds are told once for each session' "$work/status.txt"; then
		pass "words: guard status says they are told"
	else
		fail "words: guard status: $(grep -F 'Programs a session' "$work/status.txt" | head -n 1)"
	fi
	exit "$status"
	;;
off)
	m="$(log_mark)"
	for n in $NAMED; do in_session "$base/bin/${n%%:*}" > /dev/null; done
	for a in $ACTS; do in_session "sh $base/do-$a" > /dev/null; done
	sleep 1
	n="$(any "$m")"
	if [ "$n" = 0 ] && log_since "$m" | grep -F -q "$base/bin/xmrig"; then
		pass "off: a session's programs and acts leave no record of R-103's, and their own records are there"
	else
		fail "off: $n record(s) of R-103's, or the runs left none at all"
	fi
	/usr/local/bin/guard status > "$work/status-off.txt" 2>&1
	if grep -q '^Programs a session runs: not told (rule R-103, off)' "$work/status-off.txt"; then
		pass "off: guard status says so"
	else
		fail "off: guard status: $(grep -F 'Programs a session' "$work/status-off.txt" | head -n 1)"
	fi
	exit "$status"
	;;
clean)
	unmake || exit 1
	echo "clean: the stand-ins are removed"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
