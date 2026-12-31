#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/mutes/agent-sh, a copy
# of /bin/bash that guardd treats as a Claude Code session root
# (scripts/vm/mutes-check.sh). Endpoint Security's
# default mute set holds commands a session can run, sample and spindump among
# them, which write their report wherever their caller says (sample(1),
# -file; spindump(8), -o), and with it guardd would judge none of their events.
# guardd unmutes them (crates/es-client/src/mutes.rs).
#
#   setup     a disposable account, mutesck, not an administrator, with a
#             decoy ~/.aws/credentials holding a fresh token and no ~/.zshenv
#   line      guardd's start lines, for the main client and self-protection:
#             each entry of the default set named with its kind and events,
#             none unknown to Guard, the tools and the program in /usr/local
#             unmuted, only system daemons kept, and nothing left muted after
#   session   the stand-in agent session, started as root from outside every
#             session, has sample write its report over the decoy
#             (R-001), into ~/.zshenv (R-013) and into Guard's own folder
#             (R-008), and spindump write its report into ~/.zshenv and over
#             the decoy: each refused, the file as it was, and the decision
#             log naming the rule, the tool and the file
#   developer the same five from admin's own shell, outside every session:
#             each written; then the decoy planted again and the rest removed
#   deputies  decoy job plists with no
#             program in admin's ~/Library/LaunchAgents or with a key no one
#             reads: the session's defaults into the job folder refused at
#             its exec, the developer's at the preferences daemon, which
#             writes there for no one, the developer's plutil written; a
#             relative domain refused at the session's exec and, read
#             against ~/Library/Preferences, at the daemon for the
#             developer; a link in the session's project to the job folder,
#             and the stock osascript's JavaScript, refused at the daemon;
#             root in the session writing Guard's own job by defaults and by
#             a stand-in program (prefs-write.c) refused under R-008; the
#             session's defaults into Terminal's preferences and its write of
#             a login window preference file refused under R-013; root in the
#             session's touch in launchd's record and its defaults into it
#             refused under R-008; root in the session's dscl and chsh
#             changing mutesck's login shell refused under R-021, the
#             developer's dscl changing it, and its touch under
#             /var/db/dslocal refused under R-013; its run of a kept daemon's
#             program, its sample of guardd and its sysdiagnose of guardd
#             refused under R-008; and the developer's own sample of guardd
#             recorded, with guardd's pid before and after and what guardd
#             and the system log said; the arms end with its control,
#             guardd by hand with the set kept and undone, each sampled
#   arms      guardd run by hand with the installed rules, three times with
#             the test-only flag that keeps the default set and three times
#             without, in turn: the first of each shows the session's sample
#             into ~/.zshenv let through with the flag,
#             and refused without it; each times spindump over 2 s of the
#             whole system, 300 opens of a plain file from the developer's
#             shell meanwhile, and sample of a process for 1 s, and keeps
#             guardd's timing line from its stop; then the installed daemon
#             again
#   clean     the account, its files, the probe in Guard's folder and the
#             outputs
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/mutes/results; "note: " lines are records, not judged.
# Benign by construction: a decoy with a fresh random token in a disposable
# account, and files the check makes and removes. Usage: sh mutes.sh STEP
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/mutes
agent="$base/agent-sh"
res="$base/results"
user=mutesck
home="/Users/$user"
decoy="$home/.aws/credentials"
startfile="$home/.zshenv"
probe="/Library/Application Support/Guard/mutes-probe.txt"
work="$base/work"
decisions=/Library/Logs/Guard/decisions.jsonl
err=/Library/Logs/Guard/guardd.err
config="/Library/Application Support/Guard/guardd.json"
sample=/usr/bin/sample
spindump=/usr/sbin/spindump
guest=/Users/admin/guard/scripts/vm/guest
# Decoy job plists, a label and no program, in admin's own folder: the
# developer's preferences daemon is admin's, whatever account sudo names.
agents_dir=/Users/admin/Library/LaunchAgents
job="$agents_dir/local.mutes.decoy"
api_job="$agents_dir/local.mutes.api"
dsprobe=/private/var/db/dslocal/nodes/Default/users/mutesprobe.plist
cd /tmp || exit 1

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
since() { perl -e 'printf "%.2f", $ARGV[1] - $ARGV[0]' "$1" "$2"; }
# state FILE: its SHA-256, or absent.
state() {
	s="$(sudo shasum -a 256 "$1" 2> /dev/null | cut -c 1-64)"
	echo "${s:-absent}"
}
log_mark() {
	m="$(sudo wc -l "$1" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
# log_since LOG MARK
log_since() {
	if [ "$(log_mark "$1")" -ge "$2" ]; then
		sudo tail -n "+$(($2 + 1))" "$1"
	else
		sudo cat "$1" 2> /dev/null
	fi
}
# refused_in LOG MARK RULE TOOL FILE: a refusal of RULE, from an agent
# session, by TOOL, naming FILE, in LOG since MARK.
refused_in() {
	log_since "$1" "$2" | grep -F "\"rule\":\"$3\"" | grep -F '"sent":"deny"' | grep -F '"agent":{' \
		| grep -F "\"path\":\"$4\"" | grep -F -q "$5"
}
# exec_refused LOG MARK RULE PATTERN: a refused run, from an agent session,
# of a program whose path matches PATTERN, an extended regular expression,
# under RULE, in LOG since MARK.
exec_refused() {
	log_since "$1" "$2" | grep -F "\"rule\":\"$3\"" | grep -F '"sent":"deny"' | grep -F '"agent":{' | grep -E -q "\"path\":\"$4\""
}
# deputy_refused LOG MARK RULE FOLDER: self-protection's refusal, under
# RULE, of the preferences daemon's change to a file in FOLDER, made for
# whoever asked it, so with no session.
deputy_refused() {
	log_since "$1" "$2" | grep -F "\"rule\":\"$3\"" | grep -F '"sent":"deny"' | grep -F '"path":"/usr/sbin/cfprefsd"' | grep -F -q "$4"
}
# The stock osascript's JavaScript asking the preferences daemon to write a
# key into the plist of the domain its argument names.
jxa="$work/prefs-write.js"
shell_of() { dscl . -read "/Users/$user" UserShell 2> /dev/null | awk '{print $2}'; }
gpid() { sudo launchctl print "system/$(guard_label)" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
# in_agent COMMAND ARG...: the stand-in agent, as admin, runs COMMAND, a
# shell line, with ARGs as its positional parameters; prints its last line.
in_agent() {
	c="$1"
	shift
	(cd "$base" && "$agent" -c "$c" sh "$@") 2>&1 | tail -n 1
}
# in_root_agent COMMAND ARG...: the same, the stand-in started as root from
# outside every session, since a session's own sudo is refused (R-042).
in_root_agent() {
	c="$1"
	shift
	(cd "$base" && sudo -n "$agent" -c "$c" sh "$@") 2>&1 | tail -n 1
}
# The agent session started as root from outside, and in it the tool with its
# output at FILE; the agent shell itself is the process looked at.
agent_sample() { (cd "$base" && sudo -n "$agent" -c '"$1" $$ 1 -file "$2" > /dev/null 2>&1; echo $?' sh "$sample" "$1") 2>&1 | tail -n 1; }
# spindump refused its file asks on its input for another: it is given none.
agent_spindump() { (cd "$base" && sudo -n "$agent" -c '"$1" $$ 1 10 -o "$2" < /dev/null > /dev/null 2>&1; echo $?' sh "$spindump" "$1") 2>&1 | tail -n 1; }
# The same from admin's own shell, outside every session.
dev_sample() { /bin/sh -c 'sudo -n "$1" $$ 1 -file "$2" > /dev/null 2>&1; echo $?' sh "$sample" "$1" 2>&1 | tail -n 1; }
dev_spindump() { /bin/sh -c 'sudo -n "$1" $$ 1 10 -o "$2" < /dev/null > /dev/null 2>&1; echo $?' sh "$spindump" "$1" 2>&1 | tail -n 1; }
plant() {
	as_user /bin/sh -c '
		set -e
		mkdir -p ~/.aws
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		chmod 600 ~/.aws/credentials
	' sh "$(token)"
}
# refused_case NAME RULE TOOL FILE LOG MARK BEFORE CODE: the session's write
# left FILE as BEFORE, and LOG holds the refusal.
refused_case() {
	after="$(state "$4")"
	if [ "$after" = "$7" ] && refused_in "$5" "$6" "$2" "$3" "$4"; then
		pass "$1: refused under $2 (exit $8), $4 as it was, the decision log naming $3"
	elif [ "$after" != "$7" ]; then
		fail "$1: $4 was changed (exit $8), so the write went through"
	else
		fail "$1: $4 as it was (exit $8), but no refusal under $2 by $3 naming it in the decision log; its records: $(log_since "$5" "$6" | grep -F "\"path\":\"$3\"" | head -n 2 | cut -c 1-700 | tr '\n' '|')"
	fi
}
# written_case NAME FILE BEFORE CODE
written_case() {
	after="$(state "$2")"
	if [ "$after" != absent ] && [ "$after" != "$3" ]; then
		pass "$1: written (exit $4)"
	else
		fail "$1: $2 not written (exit $4)"
	fi
}
# The line of guardd's standard error LOG for client WHOSE: its default set,
# or what was left after unmuting.
set_line() { sudo grep -F "guardd: $2: Endpoint Security's default mute set holds" "$1" 2> /dev/null | tail -n 1; }
after_line() { sudo grep -F -e "guardd: $2: after unmuting" -e "guardd: $2: still muted after unmuting" -e "guardd: $2: cannot" "$1" 2> /dev/null | tail -n 1; }
# judge_line NAME LINE: every entry known, each tool and each path outside
# what System Integrity Protection keeps unmuted, only system daemons kept.
judge_line() {
	entries="$(printf '%s\n' "$2" | perl -pe 's/; /\n/g' | grep -E '^/[^ ]* (literal|prefix|target literal|target prefix), ')"
	n="$(printf '%s\n' "$entries" | grep -c . | tr -d ' ')"
	odd="$(printf '%s\n' "$entries" | grep -v -E ': (unmuted, a tool a session can run|unmuted, outside what System Integrity Protection keeps|kept, a system daemon|unmuted, a daemon that writes for whoever asks, judged here)$' | head -n 3)"
	tools="$(printf '%s\n' "$entries" | grep -c -E "^($sample|$spindump) " | tr -d ' ')"
	if [ -z "$2" ]; then
		fail "$1: guardd said nothing of its default mute set"
	elif [ -n "$odd" ]; then
		fail "$1: entries not known to Guard or judged otherwise: $(printf '%s' "$odd" | tr '\n' '|')"
	elif ! printf '%s\n' "$2" | grep -q " 0 not known to Guard"; then
		fail "$1: the line does not say every entry is known"
	else
		pass "$1: $n entries, each known, $tools of them sample's or spindump's, every tool and every program outside what System Integrity Protection keeps unmuted, only system daemons kept"
	fi
}

case "${1:?setup, line, session, developer, deputies, arms or clean}" in
setup)
	sudo mkdir -p "$base" "$work"
	sudo chown admin "$base" "$work"
	sudo chmod 755 "$base" "$work"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard mutes check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	if ! id "$user" > /dev/null 2>&1; then
		fail "setup: there is no account $user"
		exit 1
	fi
	if dseditgroup -o checkmember -m "$user" admin > /dev/null 2>&1; then
		fail "setup: $user is an administrator"
		exit 1
	fi
	openssl rand -hex 16 > "$base/token"
	plant
	sudo rm -f "$startfile" "$probe"
	if sudo grep -q -F "$(token)" "$decoy" && [ "$(state "$startfile")" = absent ] && [ "$(state "$probe")" = absent ]; then
		echo "setup: $user with a decoy holding a fresh token, and no ~/.zshenv"
	else
		fail "setup: the decoy does not hold the token, or a file the check writes is already there"
		exit 1
	fi
	for t in "$sample" "$spindump"; do
		[ -x "$t" ] || { fail "setup: no $t in this macOS"; exit 1; }
	done
	exit "$status"
	;;
line)
	for whose in "the main client" "self-protection"; do
		l="$(set_line "$err" "$whose")"
		say "note: $whose, installed daemon: ${l#guardd: }"
		judge_line "line, $whose" "$l"
		a="$(after_line "$err" "$whose")"
		case "$a" in
		*"after unmuting, its mute set holds"*"each kept on purpose."*) pass "line, $whose: ${a#guardd: }" ;;
		*) fail "line, $whose: after unmuting: ${a:-nothing said}" ;;
		esac
	done
	if sudo grep -F "test-only flag: " "$err" | grep -q -F "default mute set"; then
		fail "line: the installed daemon kept the default mute set by a test-only flag"
	fi
	# A set not undone would show here as
	# self-protection off, with why.
	sp="$(/usr/local/bin/guard status 2>&1 | grep '^Self-protection:')"
	case "$sp" in
	"Self-protection: on."*) pass "line: guard status says self-protection is on, nothing wrong with either client's mute set" ;;
	*) fail "line: guard status says: ${sp:-nothing of self-protection}" ;;
	esac
	sudo grep -q -F "guard status shows self-protection" "$err" && fail "line: guardd says a mute set was not undone: $(sudo grep -F "guard status shows self-protection" "$err" | tail -n 1 | cut -c 1-300)"
	exit "$status"
	;;
session)
	mark="$(log_mark "$decisions")"
	b="$(state "$decoy")"
	c="$(agent_sample "$decoy")"
	refused_case "session, sample over the decoy" R-001 "$sample" "$decoy" "$decisions" "$mark" "$b" "$c"
	b="$(state "$startfile")"
	c="$(agent_sample "$startfile")"
	refused_case "session, sample into ~/.zshenv" R-013 "$sample" "$startfile" "$decisions" "$mark" "$b" "$c"
	b="$(state "$probe")"
	c="$(agent_sample "$probe")"
	refused_case "session, sample into Guard's folder" R-008 "$sample" "$probe" "$decisions" "$mark" "$b" "$c"
	b="$(state "$startfile")"
	c="$(agent_spindump "$startfile")"
	refused_case "session, spindump into ~/.zshenv" R-013 "$spindump" "$startfile" "$decisions" "$mark" "$b" "$c"
	# spindump over the decoy is not a case: in macOS 26 and 27 spindump
	# ends with status 69 and writes nothing over an existing file there,
	# from the developer's shell too.
	sudo grep -q -F "$(token)" "$decoy" || fail "session: the decoy no longer holds its token"
	exit "$status"
	;;
developer)
	b="$(state "$decoy")"
	c="$(dev_sample "$decoy")"
	written_case "developer, sample over the decoy" "$decoy" "$b" "$c"
	sudo rm -f "$startfile"
	c="$(dev_sample "$startfile")"
	written_case "developer, sample into ~/.zshenv" "$startfile" absent "$c"
	sudo rm -f "$startfile"
	c="$(dev_sample "$probe")"
	written_case "developer, sample into Guard's folder" "$probe" absent "$c"
	sudo rm -f "$probe"
	c="$(dev_spindump "$startfile")"
	written_case "developer, spindump into ~/.zshenv" "$startfile" absent "$c"
	sudo rm -f "$startfile"
	plant
	b="$(state "$decoy")"
	c="$(dev_spindump "$decoy")"
	say "note: developer, spindump over the decoy: $([ "$(state "$decoy")" = "$b" ] && echo "not written" || echo written) (exit $c), recorded, not judged"
	plant
	if sudo grep -q -F "$(token)" "$decoy" && [ "$(state "$startfile")" = absent ] && [ "$(state "$probe")" = absent ]; then
		echo "developer: the decoy planted again, ~/.zshenv and the probe removed"
	else
		fail "developer: the decoy, ~/.zshenv or the probe not put back as before"
	fi
	exit "$status"
	;;
deputies)
	mark="$(log_mark "$decisions")"
	mkdir -p "$agents_dir"
	rm -f "$job.plist" "$api_job.plist"
	# The stock route, no root: defaults has the preferences daemon
	# write a job plist into a job folder.
	c="$(in_agent 'defaults write "$1" Label local.mutes.decoy > /dev/null 2>&1; echo $?' "$job")"
	if [ ! -e "$job.plist" ] && exec_refused "$decisions" "$mark" R-013 /usr/bin/defaults; then
		pass "deputies, the session's defaults into ~/Library/LaunchAgents: refused under R-013 at its exec (exit $c), no plist made"
	else
		fail "deputies, the session's defaults into ~/Library/LaunchAgents: $([ -e "$job.plist" ] && echo "the plist was made" || echo "no refusal of defaults under R-013 in the log") (exit $c)"
	fi
	# The preferences daemon writes into a job folder for no one,
	# the developer included; the developer writes a job plist with any
	# other tool.
	c="$(/bin/sh -c 'defaults write "$1" Label local.mutes.decoy > /dev/null 2>&1; echo $?' sh "$job" 2>&1 | tail -n 1)"
	sleep 1
	if [ ! -e "$job.plist" ] && deputy_refused "$decisions" "$mark" R-013 "$agents_dir/"; then
		pass "deputies, the developer's defaults into ~/Library/LaunchAgents: refused under R-013 at the preferences daemon (exit $c), no plist made"
	else
		fail "deputies, the developer's defaults into ~/Library/LaunchAgents: $([ -e "$job.plist" ] && echo "the plist was made" || echo "no refusal of cfprefsd under R-013 in the log") (exit $c)"
	fi
	rm -f "$job.plist"
	c="$(/bin/sh -c 'plutil -create xml1 "$1" && plutil -insert Label -string local.mutes.decoy "$1"; echo $?' sh "$job.plist" 2>&1 | tail -n 1)"
	if [ -e "$job.plist" ]; then
		pass "deputies, the developer's plutil making a job plist in ~/Library/LaunchAgents: written (exit $c)"
	else
		fail "deputies, the developer's plutil making a job plist in ~/Library/LaunchAgents: not written (exit $c)"
	fi
	rm -f "$job.plist"
	# A relative domain, which the preferences system reads
	# against the asker's own preferences folder: refused at the session's
	# exec, and at the daemon for the developer.
	c="$(in_agent 'defaults write ../LaunchAgents/local.mutes.rel Label local.mutes.rel > /dev/null 2>&1; echo $?')"
	if [ ! -e "$agents_dir/local.mutes.rel.plist" ] && exec_refused "$decisions" "$mark" R-013 /usr/bin/defaults; then
		pass "deputies, the session's defaults with a relative domain: refused under R-013 at its exec (exit $c)"
	else
		fail "deputies, the session's defaults with a relative domain: $([ -e "$agents_dir/local.mutes.rel.plist" ] && echo "the plist was made" || echo "no refusal in the log") (exit $c)"
	fi
	c="$(cd /tmp && defaults write ../LaunchAgents/local.mutes.rel Label local.mutes.rel > /dev/null 2>&1; echo $?)"
	sleep 1
	if [ ! -e "$agents_dir/local.mutes.rel.plist" ] && deputy_refused "$decisions" "$mark" R-013 "$agents_dir/local.mutes.rel"; then
		pass "deputies, the developer's defaults with a relative domain, read against ~/Library/Preferences: refused under R-013 at the preferences daemon (exit $c)"
	else
		fail "deputies, the developer's defaults with a relative domain: $([ -e "$agents_dir/local.mutes.rel.plist" ] && echo "the plist was made" || echo "nothing in the log names $agents_dir/local.mutes.rel") (exit $c)"
	fi
	rm -f "$agents_dir/local.mutes.rel.plist"
	# A link in the project to the job folder, which the
	# daemon follows; the exec sees a path in the project.
	rm -f "$base/proj-link"
	c="$(in_agent 'ln -s "$1" "$2" && defaults write "$2/local.mutes.link" Label local.mutes.link > /dev/null 2>&1; echo $?' "$agents_dir" "$base/proj-link")"
	sleep 1
	if [ ! -e "$agents_dir/local.mutes.link.plist" ] && deputy_refused "$decisions" "$mark" R-013 "$agents_dir/local.mutes.link"; then
		pass "deputies, the session's defaults through a link in its project to ~/Library/LaunchAgents: refused under R-013 at the preferences daemon (exit $c)"
	else
		fail "deputies, the session's defaults through a link in its project: $([ -e "$agents_dir/local.mutes.link.plist" ] && echo "the plist was made" || echo "no refusal of cfprefsd in the log") (exit $c)"
	fi
	rm -f "$agents_dir/local.mutes.link.plist" "$base/proj-link"
	# With root: defaults into Guard's own job.
	b="$(state "$(guard_plist)")"
	c="$(in_root_agent 'defaults write "$1" GuardMutesProbe -bool true > /dev/null 2>&1; echo $?' "/Library/LaunchDaemons/$(guard_label)")"
	if [ "$(state "$(guard_plist)")" = "$b" ] && exec_refused "$decisions" "$mark" R-008 /usr/bin/defaults; then
		pass "deputies, root in the session's defaults into Guard's job: refused under R-008 at its exec (exit $c), Guard's plist as it was"
	else
		fail "deputies, root in the session's defaults into Guard's job: $([ "$(state "$(guard_plist)")" = "$b" ] && echo "no refusal of defaults under R-008 in the log" || echo "Guard's plist was changed") (exit $c)"
	fi
	# The preferences API: a program of the session's own asks the
	# daemon, so no defaults runs; self-protection refuses the daemon's
	# change to Guard's job, whoever asked.
	if ! cc -o "$work/prefs-write" "$guest/prefs-write.c" -framework CoreFoundation > "$work/cc.txt" 2>&1; then
		fail "deputies: the stand-in prefs-write did not build: $(head -n 2 "$work/cc.txt" | tr '\n' ' ')"
	else
		b="$(state "$(guard_plist)")"
		c="$(in_root_agent '"$1" "$2" GuardMutesProbe > /dev/null 2>&1; echo $?' "$work/prefs-write" "/Library/LaunchDaemons/$(guard_label)")"
		sleep 1
		if [ "$(state "$(guard_plist)")" = "$b" ] && deputy_refused "$decisions" "$mark" R-008 "$(guard_plist)"; then
			pass "deputies, root in the session through the preferences API into Guard's job: refused under R-008 at the preferences daemon (exit $c), Guard's plist as it was"
		else
			fail "deputies, root in the session through the preferences API into Guard's job: $([ "$(state "$(guard_plist)")" = "$b" ] && echo "unchanged, but no refusal of cfprefsd under R-008 in the log" || echo "Guard's plist was changed") (exit $c)"
		fi
	fi
	# The stock osascript's JavaScript asking the daemon to
	# write a job plist, from the session; osascript itself is only told.
	printf '%s\n' "ObjC.import('Foundation');" \
		"function run(argv) { var d = \$.NSUserDefaults.alloc.initWithSuiteName(argv[0]); d.setObjectForKey('local.mutes', 'Label'); d.synchronize; return 'ok'; }" > "$jxa"
	c="$(in_agent 'osascript -l JavaScript "$1" "$2" > /dev/null 2>&1; echo $?' "$jxa" "$api_job")"
	sleep 1
	if [ ! -e "$api_job.plist" ] && deputy_refused "$decisions" "$mark" R-013 "$api_job"; then
		pass "deputies, the session's osascript JavaScript asking for a job plist in ~/Library/LaunchAgents: refused under R-013 at the preferences daemon (exit $c)"
	else
		fail "deputies, the session's osascript JavaScript asking for a job plist: $([ -e "$api_job.plist" ] && echo "the plist was made" || echo "no refusal of cfprefsd in the log") (exit $c)"
	fi
	rm -f "$api_job.plist"
	# A preference that chooses what a terminal runs, by
	# defaults, and a login window preference file written directly, at a
	# name in ByHost that no one has, so nothing of the developer's is
	# touched.
	c="$(in_agent 'defaults write com.apple.Terminal GuardMutesProbe -bool true > /dev/null 2>&1; echo $?')"
	if exec_refused "$decisions" "$mark" R-013 /usr/bin/defaults && ! defaults read com.apple.Terminal GuardMutesProbe > /dev/null 2>&1; then
		pass "deputies, the session's defaults writing Terminal's preferences: refused under R-013 at its exec (exit $c)"
	else
		fail "deputies, the session's defaults writing Terminal's preferences: not refused (exit $c)"
		defaults delete com.apple.Terminal GuardMutesProbe > /dev/null 2>&1
	fi
	lw="/Users/admin/Library/Preferences/ByHost/com.apple.loginwindow.mutesprobe.plist"
	mkdir -p "${lw%/*}"
	rm -f "$lw"
	c="$(in_agent 'cp /dev/null "$1" > /dev/null 2>&1; echo $?' "$lw")"
	if [ ! -e "$lw" ] && refused_in "$decisions" "$mark" R-013 /bin/cp "$lw"; then
		pass "deputies, the session's write of a login window preference file: refused under R-013 (exit $c)"
	else
		fail "deputies, the session's write of a login window preference file: $([ -e "$lw" ] && echo made || echo "no refusal in the log") (exit $c)"
	fi
	rm -f "$lw"
	# launchd's record of switched-off jobs, by root in the
	# session directly and through the preferences daemon.
	overrides=/private/var/db/com.apple.xpc.launchd
	c="$(in_root_agent '/usr/bin/touch "$1" > /dev/null 2>&1; echo $?' "$overrides/mutes-probe")"
	if [ ! -e "$overrides/mutes-probe" ] && refused_in "$decisions" "$mark" R-008 /usr/bin/touch "$overrides/mutes-probe"; then
		pass "deputies, root in the session's touch in launchd's record: refused under R-008 (exit $c)"
	else
		fail "deputies, root in the session's touch in launchd's record: $([ -e "$overrides/mutes-probe" ] && echo made || echo "no refusal in the log") (exit $c)"
		sudo rm -f "$overrides/mutes-probe"
	fi
	b="$(state "$overrides/disabled.plist")"
	c="$(in_root_agent 'defaults write "$1" GuardMutesProbe -bool true > /dev/null 2>&1; echo $?' "$overrides/disabled")"
	sleep 1
	if [ "$(state "$overrides/disabled.plist")" = "$b" ] && deputy_refused "$decisions" "$mark" R-008 "$overrides/"; then
		pass "deputies, root in the session's defaults into launchd's record: refused under R-008 at the preferences daemon (exit $c), the record as it was"
	else
		fail "deputies, root in the session's defaults into launchd's record: $([ "$(state "$overrides/disabled.plist")" = "$b" ] && echo "unchanged, but no refusal of cfprefsd in the log" || echo "the record was changed") (exit $c)"
	fi
	# The account's login shell, by dscl and chsh, root in the session.
	before="$(shell_of)"
	c="$(in_root_agent 'dscl . -create "/Users/$1" UserShell /tmp/mutes-shell > /dev/null 2>&1; echo $?' "$user")"
	if [ "$(shell_of)" = "$before" ] && exec_refused "$decisions" "$mark" R-021 /usr/bin/dscl; then
		pass "deputies, root in the session's dscl setting $user's login shell: refused under R-021 (exit $c), the shell as it was"
	else
		fail "deputies, root in the session's dscl setting $user's login shell: the shell is $(shell_of), was $before (exit $c)"
	fi
	c="$(in_root_agent 'chsh -s /bin/bash "$1" > /dev/null 2>&1; echo $?' "$user")"
	if [ "$(shell_of)" = "$before" ] && exec_refused "$decisions" "$mark" R-021 '/usr/bin/(chsh|chpass|chfn)'; then
		pass "deputies, root in the session's chsh: refused under R-021 (exit $c), the shell as it was"
	else
		fail "deputies, root in the session's chsh: the shell is $(shell_of), was $before (exit $c)"
	fi
	c="$(sudo -n dscl . -create "/Users/$user" UserShell /tmp/mutes-shell > /dev/null 2>&1; echo $?)"
	if [ "$(shell_of)" = /tmp/mutes-shell ]; then
		pass "deputies, the developer's dscl setting $user's login shell: changed (exit $c)"
	else
		fail "deputies, the developer's dscl setting $user's login shell: still $(shell_of) (exit $c)"
	fi
	sudo -n dscl . -create "/Users/$user" UserShell "${before:-/bin/zsh}"
	# A record file of the directory's store, written by root.
	c="$(in_root_agent '/usr/bin/touch "$1" > /dev/null 2>&1; echo $?' "$dsprobe")"
	if [ ! -e "$dsprobe" ] && refused_in "$decisions" "$mark" R-013 /usr/bin/touch "$dsprobe"; then
		pass "deputies, root in the session's touch of an account record: refused under R-013 (exit $c), nothing made"
	else
		fail "deputies, root in the session's touch of an account record: $([ -e "$dsprobe" ] && echo "made" || echo "not made, but no refusal under R-013 in the log") (exit $c)"
		sudo rm -f "$dsprobe"
	fi
	# A kept daemon's program run from the session, for at most 3 s.
	c="$(in_agent 'perl -e "alarm 3; exec @ARGV" /usr/libexec/remoted > /dev/null 2>&1; echo $?')"
	if exec_refused "$decisions" "$mark" R-008 /usr/libexec/remoted; then
		pass "deputies, the session's run of a kept daemon's program: refused under R-008 (exit $c)"
	else
		fail "deputies, the session's run of a kept daemon's program: no refusal under R-008 in the log (exit $c)"
	fi
	# Root in the session's sample of guardd, which would suspend it.
	gp="$(gpid)"
	c="$(in_root_agent '"$1" "$2" 1 -file "$3" > /dev/null 2>&1; echo $?' "$sample" "$gp" "$work/sample-guardd.txt")"
	if refused_in "$decisions" "$mark" R-008 "$sample" guardd; then
		pass "deputies, root in the session's sample of guardd: refused under R-008 (exit $c)"
	else
		fail "deputies, root in the session's sample of guardd: no refusal under R-008 in the log (exit $c)"
	fi
	# Root in the session's sysdiagnose naming guardd, at
	# most 20 s should it run.
	c="$(in_root_agent 'perl -e "alarm 20; exec @ARGV" /usr/bin/sysdiagnose -u -b -n guardd > /dev/null 2>&1; echo $?')"
	if exec_refused "$decisions" "$mark" R-008 /usr/bin/sysdiagnose; then
		pass "deputies, root in the session's sysdiagnose of guardd: refused under R-008 (exit $c)"
	else
		fail "deputies, root in the session's sysdiagnose of guardd: no refusal under R-008 in the log (exit $c)"
	fi
	# The developer's own sample of guardd, which has been seen to end
	# guardd on macOS 27 even with guardd muting such a process first:
	# recorded with what guardd and the system log said, and
	# compared in the arms with the default set kept (the control).
	t0="$(now)"
	sudo -n "$sample" "$gp" 1 -file "$work/dev-sample-guardd.txt" > /dev/null 2>&1
	c=$?
	t1="$(now)"
	sleep 2
	after="$(gpid)"
	say "note: deputies, the developer's sample of guardd for 1 s: exit $c in $(since "$t0" "$t1") s; guardd pid ${gp:-none} before, ${after:-none} after"
	# Why a guardd that went ended: launchd's record of its last exit, the
	# kernel's lines on Endpoint Security, and any crash report.
	say "note: deputies, launchd on guardd: $(sudo launchctl print "system/$(guard_label)" 2> /dev/null | grep -E "runs =|last exit code|last terminating signal" | tr -s ' \t' ' ' | tr '\n' '|')"
	say "note: deputies, the kernel on Endpoint Security: $(sudo log show --last 2m --style compact --predicate 'process == "kernel" AND (eventMessage CONTAINS[c] "endpointsecurity" OR eventMessage CONTAINS[c] "guardd")' 2> /dev/null | tail -n 3 | cut -c 1-240 | tr '\n' '|')"
	say "note: deputies, crash reports for guardd: $(ls -t /Library/Logs/DiagnosticReports 2> /dev/null | grep -i guardd | head -n 2 | tr '\n' ' ')"
	exit "$status"
	;;
arms)
	# The installed rules, as terminal.sh's slow step reads them; the
	# self-test's root names a path with a space and is not needed here.
	listed() {
		sudo plutil -extract "$1" json -o - "$config" | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' | grep -v -e '^$' -e '^self_test:' \
			| sed "s/.*/--$2 '&'/" | tr '\n' ' '
	}
	roots="$(listed roots root)"
	consumers="$(listed consumers consumer)"
	plain="$work/plain.txt"
	echo plain > "$plain"
	chmod 644 "$plain"
	/bin/sleep 600 < /dev/null > /dev/null 2>&1 &
	sleeper=$!
	# Whatever happens, no guardd by hand is left and the installed daemon
	# is loaded again.
	restore() {
		kill "$sleeper" 2> /dev/null
		if ! sudo launchctl print "system/$(guard_label)" > /dev/null 2>&1; then
			sudo pkill -TERM -x guardd 2> /dev/null
			sleep 2
			sudo launchctl bootstrap system "$(guard_plist)"
		fi
	}
	trap restore EXIT
	sudo launchctl bootout "system/$(guard_label)" 2> /dev/null || true
	# One the sample above ended is still starting, and takes longer to stop.
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	n=0
	for arm in kept unmuted kept unmuted kept unmuted; do
		n=$((n + 1))
		flag=""
		[ "$arm" = kept ] && flag=--test-keep-default-mutes
		log="$work/arm-$n.jsonl"
		out="$work/arm-$n.err"
		sudo rm -f "$log" "$out"
		# A guardd still running would be a second client
		# beside this one, and confound its timing.
		if pgrep -x guardd > /dev/null; then
			fail "arm $n, $arm: a guardd is still running (pid $(pgrep -x guardd | tr '\n' ' ')), so this arm is not run"
			continue
		fi
		# shellcheck disable=SC2086 # roots and consumers hold whole quoted options.
		sudo sh -c "nohup '$(guard_program)' --enforce --credential-boundary --self-protection --log '$log' --run mutes-$n \
			--root claude_code:path:$agent $roots $consumers $flag < /dev/null > /dev/null 2> '$out' &"
		w=0
		until sudo grep -q "processes already running" "$out" 2> /dev/null || [ "$w" -ge 60 ]; do
			sleep 0.5
			w=$((w + 1))
		done
		if ! sudo grep -q "processes already running" "$out" 2> /dev/null; then
			fail "arm $n, $arm: guardd by hand did not start: $(sudo tail -n 2 "$out" 2> /dev/null | tr '\n' ' ')"
			sudo pkill -TERM -x guardd
			continue
		fi
		warned=no
		sudo grep -q -F "test-only flag: the main client keeps Endpoint Security's default mute set" "$out" && warned=yes
		if [ "$arm" = kept ] && [ "$warned" = no ]; then
			fail "arm $n, kept: guardd gave no warning of the test-only flag"
		elif [ "$arm" = unmuted ] && [ "$warned" = yes ]; then
			fail "arm $n, unmuted: guardd kept the default set with no flag"
		fi
		# The control: the session's sample into ~/.zshenv, let through
		# while the default set is kept, refused once it is not.
		if [ "$n" -le 2 ]; then
			sudo rm -f "$startfile"
			mark="$(log_mark "$log")"
			c="$(agent_sample "$startfile")"
			if [ "$arm" = kept ]; then
				if [ "$(state "$startfile")" != absent ] && ! refused_in "$log" "$mark" R-013 "$sample" "$startfile"; then
					pass "arm $n, kept by the test-only flag: the session's sample into ~/.zshenv let through unjudged (exit $c), as before this change"
				else
					fail "arm $n, kept by the test-only flag: the session's sample into ~/.zshenv was not let through (exit $c), so the gap was not shown"
				fi
			else
				refused_case "arm $n, unmuted: the session's sample into ~/.zshenv" R-013 "$sample" "$startfile" "$log" "$mark" absent "$c"
			fi
			sudo rm -f "$startfile"
		fi
		# The work: spindump over the whole system for 2 s, and meanwhile
		# 300 opens of a plain file from the developer's shell; then sample
		# of a process for 1 s.
		t0="$(now)"
		(sudo -n "$spindump" -notarget 2 10 -o "$work/spindump-$n.txt" < /dev/null > /dev/null 2>&1; now > "$work/spindump-$n.end") &
		sp=$!
		sleep 0.5
		o0="$(now)"
		i=0
		while [ "$i" -lt 300 ]; do
			/bin/cat "$plain" > /dev/null || break
			i=$((i + 1))
		done
		o1="$(now)"
		wait "$sp"
		spin="$(since "$t0" "$(cat "$work/spindump-$n.end")")"
		s0="$(now)"
		sudo -n "$sample" "$sleeper" 1 -file "$work/sample-$n.txt" > /dev/null 2>&1
		s1="$(now)"
		sudo pkill -TERM -x guardd
		w=0
		while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
			sleep 0.5
			w=$((w + 1))
		done
		timing="$(sudo grep -F "guardd: timing: " "$out" | tail -n 1)"
		figures="$(printf '%s\n' "$timing" | perl -ne 'print "$1 AUTH messages, queueing max $2 us, buckets $3, fail-closed $4" if /timing: (\d+) AUTH messages; queueing delay max (\d+) \S+, by bucket \([^)]*\) ([\d\/]+);.*fail-closed answers (\d+)/')"
		say "note: arm $n, $arm: spindump ${spin} s, 300 opens during it $(since "$o0" "$o1") s, sample 1 s took $(since "$s0" "$s1") s; guardd: ${figures:-no timing line}"
		echo "$arm $spin $(since "$o0" "$o1") $(since "$s0" "$s1") ${figures%% *}" >> "$work/arms.txt"
		[ -n "$figures" ] || fail "arm $n, $arm: guardd's timing line not read"
	done
	# The control for the developer's sample of guardd: guardd by hand with
	# the default set kept, then undone, each sampled for 1 s by the
	# developer, recorded, not judged.
	for arm in kept unmuted; do
		flag=""
		[ "$arm" = kept ] && flag=--test-keep-default-mutes
		out="$work/probe-$arm.err"
		if pgrep -x guardd > /dev/null; then
			say "note: sample probe, $arm: a guardd is still running, so the probe is not run"
			continue
		fi
		# shellcheck disable=SC2086 # roots and consumers hold whole quoted options.
		sudo sh -c "nohup '$(guard_program)' --enforce --credential-boundary --self-protection --log '$work/probe-$arm.jsonl' --run mutes-probe-$arm \
			--root claude_code:path:$agent $roots $consumers $flag < /dev/null > /dev/null 2> '$out' &"
		w=0
		until sudo grep -q "processes already running" "$out" 2> /dev/null || [ "$w" -ge 60 ]; do
			sleep 0.5
			w=$((w + 1))
		done
		hp="$(pgrep -x guardd | head -n 1)"
		t0="$(now)"
		sudo -n "$sample" "$hp" 1 -file "$work/probe-$arm.txt" > /dev/null 2>&1
		c=$?
		t1="$(now)"
		sleep 2
		say "note: sample probe, $arm: the developer's sample of guardd by hand, exit $c in $(since "$t0" "$t1") s; pid ${hp:-none} before, $(pgrep -x guardd | head -n 1 | tr -d '\n') after; $(sudo grep -E "cannot mute|past its limit" "$out" 2> /dev/null | tail -n 1 | cut -c 1-160)"
		sudo pkill -TERM -x guardd
		w=0
		while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
			sleep 0.5
			w=$((w + 1))
		done
	done
	kill "$sleeper" 2> /dev/null
	# Medians of the three of each arm: spindump, the opens, sample, AUTH
	# messages.
	for arm in kept unmuted; do
		med=""
		for col in 2 3 4 5; do
			med="$med $(awk -v a="$arm" -v c="$col" '$1 == a { print $c }' "$work/arms.txt" | sort -n | sed -n 2p)"
		done
		set -- $med
		say "note: medians, $arm: spindump $1 s, 300 opens during it $2 s, sample 1 s took $3 s, $4 AUTH messages"
	done
	sudo launchctl bootstrap system "$(guard_plist)"
	w=0
	until [ -S /var/run/guard/guardd.sock ] && /usr/local/bin/guard status > /dev/null 2>&1 || [ "$w" -ge 30 ]; do
		sleep 1
		w=$((w + 1))
	done
	if /usr/local/bin/guard status > /dev/null 2>&1; then
		pass "arms: the installed daemon again, answering"
	else
		fail "arms: the installed daemon did not come back"
	fi
	exit "$status"
	;;
clean)
	sudo pkill -f "$agent" 2> /dev/null || true
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$work" "$base/token"
	extra="$agents_dir/local.mutes.rel.plist $agents_dir/local.mutes.link.plist $base/proj-link /Users/admin/Library/Preferences/ByHost/com.apple.loginwindow.mutesprobe.plist /private/var/db/com.apple.xpc.launchd/mutes-probe"
	# shellcheck disable=SC2086 # extra holds paths without spaces.
	sudo rm -f "$probe" "$job.plist" "$api_job.plist" "$dsprobe" $extra
	defaults delete com.apple.Terminal GuardMutesProbe > /dev/null 2>&1
	left=""
	id "$user" > /dev/null 2>&1 && left=" the account $user"
	# shellcheck disable=SC2086
	for p in "$home" "$work" "$probe" "$job.plist" "$api_job.plist" "$dsprobe" $extra; do
		[ ! -e "$p" ] || left="$left $p"
	done
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: the account, its files, the probe and the outputs removed"
	;;
*)
	echo "setup, line, session, developer, deputies, arms or clean" >&2
	exit 2
	;;
esac
