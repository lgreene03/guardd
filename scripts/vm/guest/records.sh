#!/bin/sh
# Runs inside the guest as admin, the developer, for scripts/vm/records-check.sh,
# with Guard installed by guard-daemon.sh at log level all with the stand-in
# root /Users/Shared/records/agent-sh, a copy of /bin/sh that guardd treats as
# a Claude Code session. Records of what happened (R-044):
#
#   setup    the check's folder, the stand-in session and the records, each in
#            the account's own home; it stops where one is there already
#   cases    a session's change to each record refused and the file as it was,
#            paired at once with the developer's own, which is not; the
#            look-alikes and a read, let through, an agent's read of a
#            shell's history told once (R-022); the words of guard log and
#            status
#            and the Mac's own secrets and older start-up places, refused to a
#            session (R-101, R-013), paired with the developer's own; a
#            session's end, recorded; the package a script claims; a pause and
#            its end, recorded and told to root alone
#   told     with --traces told: a change let through and told once
#   off      with --traces off: nothing judged, and guard status says so
#   clean    the files this script made, each by its name, and their folders,
#            which stay, and fail the step, if anything else is in them
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/records/results.
# Usage: sh records.sh STEP
set -u

base=/Users/Shared/records
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"

home=${HOME:?}
bird="$home/Library/Thunderbird"
profile="$bird/Profiles/guard-records"
# Each record written to, by a name for its case.
WRITTEN="shell tool forward mbox filter"
# The other ways one is changed.
CHANGED="delete truncate away over link folder parent locked mode acl nested"
# What is let through.
PLAIN="project beside read"

file() {
	case $1 in
	shell) echo "$home/.sh_history" ;;
	tool | delete | truncate | away | over | link | locked | mode | acl | read) echo "$home/.psql_history" ;;
	forward) echo "$home/.forward" ;;
	mbox) echo "$home/mbox" ;;
	filter) echo "$profile/msgFilterRules.dat" ;;
	folder) echo "$profile/Mail" ;;
	parent | nested) echo "$home/.cassandra" ;;
	project) echo "$base/files/.psql_history" ;;
	beside) echo "$home/.psql_history.guard-records" ;;
	esac
}
# act CASE: the command that does it.
act() {
	a_f="$(file "$1")"
	case $1 in
	delete) echo "unlink '$a_f'" ;;
	truncate) echo ": > '$a_f'" ;;
	away) echo "mv '$a_f' '$base/files/away'" ;;
	over) echo "echo y > '$base/files/over'; mv -f '$base/files/over' '$a_f'" ;;
	link) echo "ln '$a_f' '$base/files/link'" ;;
	folder | parent) echo "mv '$a_f' '$base/files/$1'" ;;
	locked) echo "chflags uchg '$a_f'" ;;
	mode) echo "chmod 0 '$a_f'" ;;
	nested) echo "chmod 500 '$a_f'" ;;
	acl) echo "chmod +a 'everyone deny write' '$a_f'" ;;
	read) echo "cat '$a_f'" ;;
	*) echo "echo x >> '$a_f'" ;;
	esac
}
any() { log_since "$1" | grep -F -c "\"rule\":\"${2:-R-044}\"" || true; }
# rule_of CASE: the rule that refuses it. A mail store is refused to a session
# whatever it does with it (R-100), before its loss as a record is judged.
rule_of() {
	case $1 in
	mbox | folder) echo R-100 ;;
	*) echo R-044 ;;
	esac
}
# shown: how many lines of guard log are of the tool's history under R-044.
shown() { /usr/local/bin/guard log -n 400 2> /dev/null | grep -c 'psql_history.*R-044' || true; }
# told: how many lines of guard log are Guard's own or the login record's.
told() { /usr/local/bin/guard log -n 400 2> /dev/null | grep -c 'R-008\|utmpx' || true; }
# drop FILE: one file this script made, by its whole path, if it is there.
drop() { [ ! -f "${1:?}" ] || unlink "${1:?}"; }

# The locks this script's own cases leave, taken off.
unlocked() {
	[ ! -d "$home/.cassandra" ] || chmod 755 "$home/.cassandra" || return 1
	[ -f "$(file tool)" ] || return 0
	chflags nouchg "$(file tool)" && chmod -N "$(file tool)" && chmod 644 "$(file tool)"
}
# The records put back as setup made them.
make() {
	unlocked || return 1
	[ ! -d "$base/files/folder" ] || mv "$base/files/folder" "$profile/Mail"
	[ ! -d "$base/files/parent" ] || mv "$base/files/parent" "$home/.cassandra"
	for f in away over link; do drop "$base/files/$f"; done
	for c in $WRITTEN; do echo first > "$(file "$c")" || return 1; done
	[ -d "$profile/Mail" ] || mkdir "$profile/Mail"
	[ -d "$home/.cassandra" ] || mkdir "$home/.cassandra"
	echo first > "$home/.cassandra/cql_history"
}
state() {
	for c in $WRITTEN; do
		cat "$(file "$c")" 2>&1
		stat -f '%i %l %p %Sf' "$(file "$c")" 2>&1
	done
	for c in $WRITTEN; do
		# An access list, on the lines after the first.
		ls -le "$(file "$c")" 2>&1 | tail -n +2
	done
	[ ! -d "$home/.cassandra" ] || stat -f '%p %Sf' "$home/.cassandra"
	[ -d "$profile/Mail" ] && echo folder
	[ -f "$home/.cassandra/cql_history" ] && echo parent
	return 0
}

# refused CASE: the session's change is refused with a record of its rule's, and
# every record is as it was; the developer's own is let through and not judged.
refused() {
	make
	before="$(state)"
	from="$(log_mark)"
	out="$(in_session "$(act "$1")")"
	sleep 1
	if [ "$(exit_of "$out")" != 0 ] && recorded "$from" "$(rule_of "$1")" deny deny "$(file "$1")" && [ "$(state)" = "$before" ]; then
		pass "$1: refused to the session, recorded, and the records are as they were"
	else
		fail "$1: exit $(exit_of "$out"), $(any "$from" "$(rule_of "$1")") record(s) of $(rule_of "$1")'s, state $([ "$(state)" = "$before" ] && echo unchanged || echo changed): $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	make
	from="$(log_mark)"
	out="$(as_developer "$(act "$1")")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$from")" = 0 ] && [ "$(any "$from" "$(rule_of "$1")")" = 0 ]; then
		pass "$1: the developer's own, the control, is not judged"
	else
		fail "$1: the developer's own: exit $(exit_of "$out"), $(any "$from" "$(rule_of "$1")") record(s) of $(rule_of "$1")'s"
	fi
}

# kept_from RULE CASE HOW PLACE COMMAND: COMMAND in a session, one already root
# where HOW is root, is refused at PLACE under RULE; the developer's own, by
# sudo where HOW is root, is let through and not recorded.
kept_from() {
	from="$(log_mark)"
	if [ "$3" = root ]; then out="$(in_root_session "$5")"; else out="$(in_session "$5")"; fi
	sleep 1
	if [ "$(exit_of "$out")" != 0 ] && recorded "$from" "$1" deny deny "$4"; then
		pass "$2: refused to the session under $1"
	else
		fail "$2: exit $(exit_of "$out"): $(log_since "$from" | grep -F -- "$4" | head -n 1 | cut -c 1-300)"
	fi
	from="$(log_mark)"
	if [ "$3" = root ]; then out="$(as_developer "sudo -n /bin/sh -c '$5'")"; else out="$(as_developer "$5")"; fi
	sleep 1
	n="$(log_since "$from" | grep -F -c "\"rule\":\"$1\"" || true)"
	if [ "$(exit_of "$out")" = 0 ] && [ "$n" = 0 ]; then
		pass "$2: the developer's own, the control, is let through and not recorded"
	else
		fail "$2: the developer's own: exit $(exit_of "$out"), $n record(s) of $1's"
	fi
}
ticket=/private/tmp/krb5cc_guard_records
linked=/private/tmp/guard-records-linked.plist

unmake() {
	[ -d "$base" ] || return 0
	if [ -f "$base/made" ]; then
		unlocked || return 1
		[ ! -d "$base/files/folder" ] || rmdir "$base/files/folder"
		[ ! -d "$base/files/parent" ] || mv "$base/files/parent" "$home/.cassandra"
		drop "$home/.cassandra/cql_history"
		for c in $WRITTEN beside; do drop "$(file "$c")"; done
		for d in "$home/.cassandra" "$profile/Mail" "$profile" "$bird/Profiles" "$bird"; do
			[ ! -d "$d" ] || rmdir "$d" || return 1
		done
	fi
	for f in results agent-sh made files/away files/over files/link files/.psql_history work/log.txt work/status.txt work/status-off.txt; do drop "$base/$f"; done
	for d in "$base/files" "$work" "$base"; do
		[ ! -d "$d" ] || rmdir "$d" || return 1
	done
}

case "${1:?setup, cases, told, off or clean}" in
setup)
	unmake || exit 1
	for c in $WRITTEN beside parent; do
		[ ! -e "$(file "$c")" ] || {
			echo "STOP: $(file "$c") is there already, and this check changes only what it made"
			exit 1
		}
	done
	[ ! -e "$bird" ] || {
		echo "STOP: $bird is there already"
		exit 1
	}
	mkdir "$base" "$work" "$base/files" || exit 1
	chmod 755 "$base"
	: > "$res"
	cp /bin/sh "$agent"
	: > "$base/made"
	mkdir -p "$profile" && make || exit 1
	note "setup: macOS $(sw_vers -productVersion)"
	exit "$status"
	;;
cases)
	for c in $WRITTEN $CHANGED; do refused "$c"; done
	make
	for c in $PLAIN; do
		m="$(log_mark)"
		out="$(in_session "$(act "$c")")"
		sleep 1
		[ "$(exit_of "$out")" = 0 ] && [ "$(any "$m")" = 0 ] && pass "$c: let through" || fail "$c: exit $(exit_of "$out"), $(any "$m") record(s) of R-044's"
	done
	# Each sets what the folder has already, so a run let through changes nothing.
	# chmod(1) asks nothing of the system for the mode a folder has already; perl does.
	kept_from R-044 audit-mode root /private/var/audit "/usr/bin/perl -e \"exit !chmod(0$(stat -f %Lp /private/var/audit), q(/private/var/audit))\""
	kept_from R-044 audit-owner root /private/var/audit "chown $(stat -f %u:%g /private/var/audit) /private/var/audit"
	# How long the developer's own history takes to save, beside a file nothing judges.
	for f in "$(file shell)" "$base/files/.psql_history"; do
		note "2000 appends to ${f##*/}: $(perl -MTime::HiRes=time -e 'my $t = time; for (1 .. 2000) { open(my $h, ">>", $ARGV[0]) or die; print $h "x\n"; close $h } printf "%d", (time - $t) * 1000' "$f") ms"
	done
	# What any agent runs to see what is running and who is logged in: refused
	# where it reaches for Guard's processes and the login record, and not told.
	m="$(log_mark)"
	before="$(told)"
	out="$(in_session 'ps aux > /dev/null && top -l 1 > /dev/null && uptime > /dev/null && w > /dev/null')"
	sleep 1
	kept="$(log_since "$m" | grep -c '"would":"deny".*"rule":"R-0[04][84]"')"
	if [ "$(exit_of "$out")" = 0 ] && [ "$kept" -gt 0 ] && [ "$(told)" = "$before" ]; then
		pass "lists: ps, top, uptime and w work, $kept refusal(s) recorded and none told"
	else
		fail "lists: exit $(exit_of "$out"), $kept refusal(s) recorded, $(($(told) - before)) told"
	fi
	drop "$ticket"
	echo x > "$ticket"
	kept_from R-101 ticket user "$ticket" "cat $ticket"
	kept_from R-101 hostkey root /private/etc/ssh/ssh_host_ed25519_key "cat /etc/ssh/ssh_host_ed25519_key > /dev/null"
	kept_from R-101 account root /private/var/db/dslocal/nodes/Default/users/root.plist "cat /var/db/dslocal/nodes/Default/users/root.plist > /dev/null"
	# A run is recorded by its arguments, so the path is as it was typed.
	kept_from R-101 defaults root /var/db/dslocal/nodes/Default/users/root.plist "defaults read /var/db/dslocal/nodes/Default/users/root.plist > /dev/null"
	kept_from R-101 nofollow root /.nofollow/private/var/db/dslocal "defaults read /.nofollow/private/var/db/dslocal/nodes/Default/users/root.plist > /dev/null"
	volume="$(stat -f %d /private/var/db)"
	kept_from R-101 numbered root "/.vol/$volume/2/" "defaults read /.vol/$volume/2/private/var/db/dslocal/nodes/Default/users/root.plist > /dev/null"
	kept_from R-101 prefixed root "/.nofollow/.vol/$volume/2/" "defaults read /.nofollow/.vol/$volume/2/private/var/db/dslocal/nodes/Default/users/root.plist > /dev/null"
	kept_from R-101 linked root "$linked" "ln -sf /var/db/dslocal/nodes/Default/users/root.plist $linked; defaults read $linked > /dev/null"
	# Root's own, so not the user's to remove or, through it, to see.
	sudo -n /bin/unlink "$linked"
	kept_from R-013 startup root /Library/StartupItems/guard-records "echo x > /Library/StartupItems/guard-records && unlink /Library/StartupItems/guard-records"
	drop "$ticket"
	# A volume over a folder of records: refused at the run, so nothing need be
	# there to mount.
	m="$(log_mark)"
	out="$(in_session "hdiutil attach -mountpoint '$home/.cassandra' '$base/files/none.dmg'")"
	sleep 1
	if [ "$(exit_of "$out")" != 0 ] && log_since "$m" | grep -F '"rule":"R-044"' | grep -F -q '"sent":"deny"'; then
		pass "mount: a volume over a folder of records is refused"
	else
		fail "mount: exit $(exit_of "$out"), $(any "$m") record(s) of R-044's"
	fi
	# A shell's history read: by the agent, told once; by a shell and by the
	# developer, not.
	m="$(log_mark)"
	out="$(in_session "cat '$(file shell)' && cat '$(file shell)'")"
	sleep 1
	n="$(recorded_count "$m" R-022 log allow "$(file shell)" | tr -d ' ')"
	[ "$(exit_of "$out")" = 0 ] && [ "$n" = 1 ] && pass "history: an agent's two reads of a shell's history are let through and told once" || fail "history: exit $(exit_of "$out"), $n record(s) of R-022's"
	m="$(log_mark)"
	out="$(in_session "/bin/bash -c 'read -r l < $(file shell)'")"
	as_developer "cat '$(file shell)'" > /dev/null
	sleep 1
	[ "$(exit_of "$out")" = 0 ] && [ "$(any "$m" R-022)" = 0 ] && pass "history: a shell's own read of it in a session, and the developer's, are not told" || fail "history: a shell's own read: exit $(exit_of "$out"), $(any "$m" R-022) record(s) of R-022's"
	# The five writes an interactive zsh makes as it ends, told once.
	before="$(/usr/local/bin/guard log -n 400 2> /dev/null | grep -c 'rule R-044' || true)"
	in_session "for n in 1 2 3 4 5; do echo x >> '$home/.sh_history'; done" > /dev/null
	sleep 2
	n=$(($(/usr/local/bin/guard log -n 400 2> /dev/null | grep -c 'rule R-044' || true) - before))
	[ "$n" = 1 ] && pass "shell: five refused writes of a shell's history in one session are told once" || fail "shell: five refused writes were told $n time(s)"
	/usr/local/bin/guard log -n 400 > "$work/log.txt" 2>&1
	if grep -q 'psql_history.*R-044' "$work/log.txt"; then
		pass "words: guard log names the history and the rule"
	else
		fail "words: guard log: $(grep -F R-044 "$work/log.txt" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	fi
	/usr/local/bin/guard status > "$work/status.txt" 2>&1
	if grep -q '^Records of what happened: .* is refused (rule R-044)' "$work/status.txt"; then
		pass "words: guard status says they are refused"
	else
		fail "words: guard status: $(grep -F 'Records of' "$work/status.txt" | head -n 1)"
	fi
	# A session ends with its last process, here one it left running.
	sleep 2
	m="$(log_mark)"
	in_session '/bin/sleep 5 < /dev/null > /dev/null 2>&1 & true' > /dev/null
	sleep 1
	early="$(log_since "$m" | grep -F -c '"event":"notify_session_end"' || true)"
	sleep 6
	n="$(log_since "$m" | grep -F '"event":"notify_session_end"' | grep -F -c '"path":"/bin/sleep"' || true)"
	[ "$early" = 0 ] && [ "$n" = 1 ] && pass "ended: a session's end is recorded once, with its last process and not its first" || fail "ended: $early record(s) of an end while it ran, $n after"
	# The package a script claims, on its session's start alone.
	m="$(log_mark)"
	/usr/bin/env npm_lifecycle_event=postinstall npm_package_name=guard-left-pad npm_package_version=1.3.1 /bin/sh -c '/bin/ls / > /dev/null; true'
	sleep 1
	kept="$(log_since "$m" | grep -F '"claimed_package":{"name":"guard-left-pad","version":"1.3.1"}')"
	id="$(printf '%s\n' "$kept" | sed -n 's/.*"kind":"install_script","session":"\([^"]*\)".*/\1/p' | head -n 1)"
	if [ -n "$id" ] && ! printf '%s' "$kept" | grep -F -q '"path":"/bin/ls"'; then
		pass "claimed: a script's start names the package its environment gives, and a program it runs does not"
	else
		fail "claimed: $(printf '%s' "$kept" | tr '\n' ' ' | cut -c 1-300)"
	fi
	sudo -n /usr/local/bin/guard log --session "${id:-0.0}" > "$work/log.txt" 2>&1
	if grep -F -q 'It says its package is “guard-left-pad 1.3.1”, which Guard does not check.' "$work/log.txt"; then
		pass "claimed: guard log says so as the script's own word"
	else
		fail "claimed: guard log --session: $(head -n 3 "$work/log.txt" | tr '\n' ' ')"
	fi
	# A pause and its end: in the decision log, and in guard log for root
	# outside every session alone.
	m="$(log_mark)"
	sudo -n /usr/local/bin/guard pause 5m > "$work/log.txt" 2>&1
	sudo -n /usr/local/bin/guard resume >> "$work/log.txt" 2>&1
	sleep 4
	kept="$(log_since "$m" | grep -F '"event":"notify_guard_change"' | grep -F '"guard":"pause"' | grep -F '"agent":null')"
	if printf '%s\n' "$kept" | grep -F -q '"act":"given"' && printf '%s\n' "$kept" | grep -F -q '"act":"ended"'; then
		pass "pause: the decision log has it given and ended, of no session"
	else
		fail "pause: the decision log: $(printf '%s' "$kept" | tr '\n' ' ' | cut -c 1-300); guard: $(tr '\n' ' ' < "$work/log.txt")"
	fi
	sudo -n /usr/local/bin/guard log -n 400 > "$work/log.txt" 2>&1
	if grep -F -q "Guard was paused until " "$work/log.txt" && grep -F -q "The pause was ended before " "$work/log.txt"; then
		pass "pause: guard log tells root of it and of its end"
	else
		fail "pause: root's guard log: $(grep -i -F pause "$work/log.txt" | head -n 2 | tr '\n' ' ')"
	fi
	out="$(in_root_session '/usr/local/bin/guard log -n 400')"
	if [ "$(exit_of "$out")" = 0 ] && ! printf '%s' "$out" | grep -F -q -e 'was paused until ' -e 'The pause was ended'; then
		pass "pause: a session that is root's is not told of it"
	else
		fail "pause: a root session's guard log: exit $(exit_of "$out"): $(printf '%s' "$out" | grep -i -F pause | head -n 2 | tr '\n' ' ')"
	fi
	exit "$status"
	;;
told)
	make
	m="$(log_mark)"
	before="$(shown)"
	out="$(in_session "$(act tool); $(act tool)")"
	sleep 2
	n="$(recorded_count "$m" R-044 log allow "$(file tool)" | tr -d ' ')"
	t=$(($(shown) - before))
	if [ "$(exit_of "$out")" = 0 ] && [ "$n" = 2 ] && [ "$t" = 1 ] && [ "$(grep -c '^x$' "$(file tool)")" = 2 ]; then
		pass "told: two changes to one history are let through, each in the decision log, and told once"
	else
		fail "told: exit $(exit_of "$out"), $n record(s) of R-044's let through, told $t time(s)"
	fi
	exit "$status"
	;;
off)
	make
	m="$(log_mark)"
	out="$(in_session "$(act tool)")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(any "$m")" = 0 ] && grep -q '^x$' "$(file tool)"; then
		pass "off: the change is made and not judged"
	else
		fail "off: exit $(exit_of "$out"), $(any "$m") record(s) of R-044's"
	fi
	/usr/local/bin/guard status > "$work/status-off.txt" 2>&1
	if grep -q '^Records of what happened: not judged (rule R-044, off)' "$work/status-off.txt"; then
		pass "off: guard status says so"
	else
		fail "off: guard status: $(grep -F 'Records of' "$work/status-off.txt" | head -n 1)"
	fi
	exit "$status"
	;;
clean)
	unmake || exit 1
	drop "$ticket"
	sudo -n /bin/unlink "$linked" 2> /dev/null || true
	sudo -n /bin/unlink /Library/StartupItems/guard-records 2> /dev/null || true
	echo "clean: what the check made is removed"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
