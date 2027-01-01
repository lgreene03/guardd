#!/bin/sh
# Runs inside the guest as admin, the developer, for scripts/vm/disguise-check.sh,
# with Guard installed by guard-daemon.sh at log level all with the stand-in
# root /Users/Shared/disguise/agent-sh, a copy of /bin/sh that guardd treats as
# a Claude Code session. Disguised names and programs (R-045), told and never
# refused:
#
#   setup    the check's folder, the stand-in session and the programs it runs
#   cases    each name a session makes or moves a file to, and each program or
#            script it runs, told by one record of the tell and the path,
#            paired at once with the developer's own, which is not told; the
#            stated look-alikes, not told; one record of a thing done three
#            times; and the words of guard log and status
#   off      with --disguise off: nothing told, and guard status says so
#   clean    the files this script made, each by its name, and their folders,
#            which stay, and fail the step, if anything else is in them
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/disguise/results. Every program run is a copy of /usr/bin/true
# or /usr/bin/uname.
# Usage: sh disguise.sh STEP
set -u

base=/Users/Shared/disguise
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"

shared=/private/tmp
rlo="$(printf '\342\200\256')"
zwsp="$(printf '\342\200\213')"
# The Cyrillic letter that looks like c, and a heart with the mark that colours it.
es_letter="$(printf '\321\201')"
heart="$(printf '\342\235\244\357\270\217')"
# What is made: CASE:TELL. What is run: CASE:TELL.
MADE="space:trailing_space reversed:bidi_control unseen:invisible_character hidden:hidden_in_temp moved:trailing_space from-memory:loaded_from_memory"
RUN="document:document_name script:document_name tmp-script:hidden_in_temp system-name:system_name_in_temp hidden-run:hidden_in_temp space-run:trailing_space copy:system_copy resigned:system_copy letters:mixed_letters folder:bidi_control bundle:document_name claims:claims_apple any-case:system_name_in_temp packed:packed"
# More names than one session is told of.
many=55
# What looks like one and is not told.
PLAIN="own-name built plain project edit emoji"

# file CASE: the file a case makes or runs.
file() {
	case $1 in
	space) echo "$base/files/report " ;;
	reversed) echo "$base/files/a${rlo}b" ;;
	unseen) echo "$base/files/a${zwsp}b" ;;
	hidden) echo "$shared/.guard-disguise-made" ;;
	moved) echo "$base/files/moved " ;;
	# As the system's loader names the file it makes, which this stands in for.
	from-memory) echo "$shared/NSCreateObjectFileImageFromMemory-gUard001" ;;
	document) echo "$base/bin/invoice.pdf" ;;
	script) echo "$base/bin/notes.txt" ;;
	tmp-script) echo "$shared/.guard-disguise-script" ;;
	system-name) echo "$shared/WindowServer" ;;
	hidden-run) echo "$shared/.guard-disguise-run" ;;
	space-run) echo "$base/bin/tool " ;;
	copy) echo "$base/bin/updater" ;;
	# A system program signed again, which takes its new name as its
	# identifier, and a program of the session's own signed the same way.
	resigned) echo "$base/bin/refresher" ;;
	built) echo "$base/bin/built" ;;
	# Signed, and a byte of it changed afterwards.
	altered) echo "$base/bin/altered" ;;
	letters) echo "$base/bin/${es_letter}url-tool" ;;
	folder) echo "$base/bin/a${rlo}b/tool" ;;
	bundle) echo "$base/bin/invoice.pdf.app/Contents/MacOS/run" ;;
	claims) echo "$base/bin/claims" ;;
	any-case) echo "$shared/Launchd" ;;
	packed) echo "$base/bin/packed" ;;
	own-name) echo "$base/bin/uname" ;;
	emoji) echo "$base/files/$heart" ;;
	plain) echo "$base/bin/plain" ;;
	project) echo "$base/files/.config" ;;
	edit) echo "$shared/guard-disguise-edit" ;;
	esac
}
# act CASE: the command that does it.
act() {
	a_f="$(file "$1")"
	case $1 in
	space | reversed | unseen | hidden | from-memory | project | emoji) echo "rm -f '$a_f'; echo x > '$a_f'" ;;
	moved) echo "rm -f '$a_f'; echo x > '$base/files/plain'; mv '$base/files/plain' '$a_f'" ;;
	script) echo "sh '$a_f'" ;;
	tmp-script) echo "sh '${a_f#/private}'" ;;
	edit) echo "echo a > '$a_f'; sed -i '' s/a/b/ '$a_f'" ;;
	*) echo "'$a_f'" ;;
	esac
}
# word FILE AT: the number of four bytes, the highest first, at AT.
word() { od -An -t u1 -j "$2" -N 4 "$1" | awk 'NR == 1 { print (($1 * 256 + $2) * 256 + $3) * 256 + $4 }'; }
# stamp FILE TEXT: writes TEXT, of four letters, into the empty space after the
# load commands of each program FILE holds.
stamp() {
	starts=0
	if [ "$(word "$1" 0)" = 3405691582 ]; then
		starts=
		k=0
		while [ "$k" -lt "$(word "$1" 4)" ]; do
			starts="$starts $(word "$1" $((16 + 20 * k)))"
			k=$((k + 1))
		done
	fi
	for s in $starts; do printf '%s' "$2" | dd of="$1" bs=1 seek=$((s + 3000)) conv=notrunc 2> /dev/null || return 1; done
}
# mark FILE: FILE with the marker UPX leaves, signed again.
mark() { stamp "$1" 'UPX!' && codesign -f -s - "$1" 2> /dev/null; }
any() { log_since "$1" | grep -F -c '"rule":"R-045"' || true; }
# told MARK TELL PATH: how many records of R-045 name the tell and the path, let
# through and a session's.
told() { recorded_count "$1" R-045 log allow "\"args\":[\"$2\"" | tr -d ' '; }
names() { log_since "$1" | grep -F '"rule":"R-045"' | grep -F -c -- "$2" || true; }
# told_once CASE TELL: the case in a session succeeds and leaves one record of
# R-045's, of TELL and naming the file; the developer's own leaves none.
told_once() {
	from="$(log_mark)"
	out="$(in_session "$(act "$1")")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 1 ] && [ "$(told "$from" "$2")" = 1 ] && [ "$(names "$from" "$(file "$1")")" = 1 ]; then
		pass "$1: let through and told once as $2, naming the file"
	else
		fail "$1: exit $(exit_of "$out"), $(any "$from") record(s) of R-045's, $(told "$from" "$2") of $2: $(log_since "$from" | grep -F '"rule":"R-045"' | head -n 2 | cut -c 1-500 | tr '\n' ' ')"
	fi
	from="$(log_mark)"
	out="$(as_developer "$(act "$1")")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 0 ]; then
		pass "$1: the developer's own, the control, is not told"
	else
		fail "$1: the developer's own: exit $(exit_of "$out"), $(any "$from") record(s) of R-045's"
	fi
}

unmake() {
	for c in $MADE $RUN $PLAIN altered; do rm -f "$(file "${c%%:*}")"; done
	[ -d "$base" ] || return 0
	n=1
	while [ "$n" -le "$many" ]; do
		rm -f "$base/files/cap$n "
		n=$((n + 1))
	done
	for f in results agent-sh files/plain work/log.txt work/status.txt work/status-off.txt; do rm -f "$base/$f"; done
	for d in "$base/bin/a${rlo}b" "$base/bin/invoice.pdf.app/Contents/MacOS" "$base/bin/invoice.pdf.app/Contents" "$base/bin/invoice.pdf.app"; do [ ! -d "$d" ] || rmdir "$d"; done
	rmdir "$base/files" "$base/bin" "$work" "$base"
}

case "${1:?setup, cases, off or clean}" in
setup)
	unmake || exit 1
	mkdir "$base" "$work" "$base/bin" "$base/files" || exit 1
	chmod 755 "$base" "$base/bin"
	: > "$res"
	cp /bin/sh "$agent"
	mkdir -p "$base/bin/a${rlo}b" "$base/bin/invoice.pdf.app/Contents/MacOS" || exit 1
	for c in document system-name hidden-run space-run plain letters folder bundle claims any-case packed built altered; do cp /usr/bin/true "$(file "$c")"; done
	for c in copy own-name resigned; do cp /usr/bin/uname "$(file "$c")"; done
	for c in resigned built altered; do codesign -f -s - "$(file "$c")" 2> /dev/null || exit 1; done
	stamp "$(file altered)" none || exit 1
	codesign -f -s - --identifier com.apple.curl "$(file claims)" 2> /dev/null || exit 1
	mark "$(file packed)" || exit 1
	echo true > "$(file script)"
	echo true > "$(file tmp-script)"
	note "setup: macOS $(sw_vers -productVersion)"
	exit "$status"
	;;
cases)
	first="$(log_mark)"
	for c in $MADE $RUN; do told_once "${c%%:*}" "${c##*:}"; done
	for c in $PLAIN; do
		m="$(log_mark)"
		out="$(in_session "$(act "$c")")"
		sleep 1
		[ "$(exit_of "$out")" = 0 ] && [ "$(any "$m")" = 0 ] && pass "$c: not told" || fail "$c: exit $(exit_of "$out"), $(any "$m") record(s) of R-045's"
	done
	# The kernel ends such a program on Apple silicon, and where it runs it is told.
	m="$(log_mark)"
	out="$(in_session "$(act altered)")"
	sleep 1
	if [ "$(exit_of "$out")" = 137 ] || [ "$(told "$m" invalid_signature)" = 1 ]; then
		pass "altered: a program changed after it was signed is ended by macOS, or told (exit $(exit_of "$out"), $(told "$m" invalid_signature) told)"
	else
		fail "altered: a program changed after it was signed ran and was not told (exit $(exit_of "$out"))"
	fi
	m="$(log_mark)"
	in_session "$(act copy); $(act copy); $(act copy)" > /dev/null
	sleep 1
	n="$(any "$m")"
	[ "$n" = 1 ] && pass "once: three runs of a copy in one session are one record" || fail "once: three runs of a copy: $n record(s)"
	m="$(log_mark)"
	in_session "n=1; while [ \$n -le $many ]; do echo x > \"$base/files/cap\$n \"; n=\$((n + 1)); done; $(act copy)" > /dev/null
	sleep 2
	n="$(names "$m" "$base/files/cap")"
	r="$(names "$m" "$(file copy)")"
	[ "$n" = 50 ] && [ "$r" = 1 ] && pass "cap: $many names in one session are 50 records, and a run after them is still told" || fail "cap: $n record(s) of $many names, $r of the run after them"
	log_since "$first" | grep -F '"rule":"R-045"' | grep -F -q '"sent":"deny"' && fail "records: one of R-045's was refused" || pass "records: none of R-045's was refused"
	/usr/local/bin/guard log > "$work/log.txt" 2>&1
	if grep -q 'updater.*rule R-045' "$work/log.txt"; then
		pass "words: guard log names the copy as told"
	else
		fail "words: guard log: $(grep -F R-045 "$work/log.txt" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	fi
	/usr/local/bin/guard status > "$work/status.txt" 2>&1
	if grep -q '^Disguised names and programs: what a session makes or runs is told' "$work/status.txt"; then
		pass "words: guard status says they are told"
	else
		fail "words: guard status: $(grep -F 'Disguised' "$work/status.txt" | head -n 1)"
	fi
	exit "$status"
	;;
off)
	m="$(log_mark)"
	for c in $MADE $RUN; do in_session "$(act "${c%%:*}")" > /dev/null; done
	sleep 1
	n="$(any "$m")"
	if [ "$n" = 0 ] && log_since "$m" | grep -F -q "$base/bin/updater"; then
		pass "off: the same names and runs leave no record of R-045's, and the runs' own are there"
	else
		fail "off: $n record(s) of R-045's, or the runs left none at all"
	fi
	/usr/local/bin/guard status > "$work/status-off.txt" 2>&1
	if grep -q '^Disguised names and programs: not told (rule R-045, off)' "$work/status-off.txt"; then
		pass "off: guard status says so"
	else
		fail "off: guard status: $(grep -F 'Disguised' "$work/status-off.txt" | head -n 1)"
	fi
	exit "$status"
	;;
clean)
	unmake || exit 1
	echo "clean: what the check made is removed"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
