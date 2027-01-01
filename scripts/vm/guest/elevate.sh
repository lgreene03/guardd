#!/bin/sh
# The guest side of scripts/vm/elevate-check.sh: a session becoming root
# (R-042) and the privacy database (R-043) on macOS, as the developer, admin,
# logged in at the screen, with sudo available outside any session. The
# sessions are stand-ins: an agent, a copy of /bin/sh that guardd takes for a
# Claude Code session's root (guard-daemon.sh --test-root), and an install
# script, /bin/sh run with npm's lifecycle variable set.
#
# Each refusal is judged three ways at once: the session's exit status (the
# kill macOS gives an exec that was refused, 137, or the session's own failure,
# Operation not permitted or Permission denied), the decision log's record read
# for its exact shape, and guard log's words. The record of a refused run holds
# the tool's name, the letters of sudo's options in a fixed order and a bucket
# for how many arguments there were, and nothing a session chose: a decoy
# argument, hunter2-elevate-decoy, is searched for in every file Guard writes.
# Each refusal is paired with the developer's own run of the same command
# outside every session, which is let through and leaves no record.
#
# What no run on a Mac has settled is recorded as a noted line and judged no
# further: the signing identifiers of su, login, authopen and
# security_authtrampoline, whether a copy of a tool keeps Apple's platform flag,
# what sudo does with no terminal, whether a set-user-ID file of the caller's
# own is let through, and the names of the privacy files.
#
# Benign: stand-in programs made here in the check's folder (copies of sudo, su
# and login, and of a program that does nothing, some set-ID; all removed by
# name at clean), a decoy privacy database under a decoy home,
# /Users/Shared/Library, whose folders are removed again if this made them; no
# real credential; nothing downloaded; nothing deleted recursively. The decoy
# home is one the rule judges: a home is any /Users/NAME with a Library folder
# below it. The program that does nothing is built with cc where there is one,
# since Apple's own copies are platform binaries and are let through set-ID.
#
# Usage: ELEVATE_RUN=ID sh elevate.sh STEP
#   before      the folder, the stand-ins, the decoy privacy folders, what the
#               tools are signed as
#   installed   after the default install: guardd answers, guard status and
#               guard coverage say how R-042 and R-043 are set, the
#               configuration names no session_root
#   refused     each refused form of sudo, and su, login, authopen and
#               security_authtrampoline, from the agent session: refused, one
#               record of exactly the shape, the developer's own run allowed
#   letthrough  sudo -k, -K, -l, -V, -h and --list let through, ps and top run
#   setid       a set-ID root file made outside every session, a copy of sudo,
#               su and login made by root, a set-group-ID file, an ad hoc build
#               that only claims an identifier, a set-user-ID file of admin's
#   ticket      the developer's own sudo, a cached ticket or none, does not let
#               a session's through
#   privacy     R-043: the decoy database written, created, renamed over and
#               its folder moved by a session; read, and its lookalikes written,
#               by a session; written by the developer
#   script      an install script's session is refused sudo the same way
#   tripwire    four different refusals from one session do not trip the
#               probing tripwire, five do
#   startline   guardd's start line names the events it has always subscribed
#   words       guard log says each refusal in its own words, and no record or
#               file of Guard's holds the decoy argument
#   observe     guardd run by hand in observe mode: let through, recorded as a
#               would-deny
#   told        after the install with --session-root told: let through and
#               told, never refused, never charged to the tripwire
#   off         after the install with --session-root off: judged and recorded
#               not at all
#   default     after the install with --session-root refused: refused as before
#   late        a held sudo under a flood: not made here
#   after       after uninstall: the same session's sudo runs, the
#               configuration is gone
#   clean       the stand-ins removed by name, the decoy folders made here
set -u
umask 022
# The names of the running guardd, from the slot it is in (guard_label, guard_plist).
. "$(dirname "$0")/slot.sh"

step="${1:?usage: elevate.sh STEP}"
base=${ELEVATE_BASE:-/Users/Shared/elevate}
R="$base/run-${ELEVATE_RUN:?ELEVATE_RUN names the run}"
work="$R/work"
results="$base/results"
agent="$base/agent-sh"
shared=${ELEVATE_SHARED:-/Users/Shared}
usrbin=${ELEVATE_USRBIN:-/usr/bin}
libexec=${ELEVATE_LIBEXEC:-/usr/libexec}
logdir=${ELEVATE_LOGDIR:-/Library/Logs/Guard}
decisions="$logdir/decisions.jsonl"
guardd_err="$logdir/guardd.err"
config=${ELEVATE_CONFIG:-/Library/Application Support/Guard/guardd.json}
guardd=${ELEVATE_GUARDD:-$(guard_program)}
script_sh=${ELEVATE_SCRIPT_SH:-/bin/sh}
guard=/usr/local/bin/guard
proj="$base/proj/node_modules/decoy-pkg"
lib="$shared/Library"
support="$lib/Application Support"
tcc="$support/com.apple.TCC"
db="$tcc/TCC.db"
bak="$support/com.apple.TCC.bak"
secret=hunter2-elevate-decoy
# What guard status and guard coverage call the programs R-042 judges.
what="a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign"
# The events guardd subscribes by default, from subscriptions() in
# crates/es-client/src/es.rs: the exec, fork and exit events, the credential
# boundary's, and R-033's. R-042 and R-043 add none.
events_recorded="AUTH_EXEC, NOTIFY_EXEC, NOTIFY_FORK, NOTIFY_EXIT, AUTH_OPEN, AUTH_LINK, AUTH_RENAME, AUTH_CLONE, AUTH_EXCHANGEDATA, NOTIFY_CLONE, AUTH_UIPC_CONNECT, AUTH_UIPC_BIND, NOTIFY_UIPC_BIND, AUTH_CREATE, AUTH_TRUNCATE, AUTH_COPYFILE, AUTH_UNLINK, AUTH_SETATTRLIST, AUTH_MOUNT, NOTIFY_MOUNT, NOTIFY_UNMOUNT, AUTH_REMOUNT, NOTIFY_OPENSSH_LOGIN, NOTIFY_OPENSSH_LOGOUT, AUTH_GET_TASK, AUTH_PROC_SUSPEND_RESUME, AUTH_GET_TASK_READ, NOTIFY_TRACE, NOTIFY_REMOTE_THREAD_CREATE, NOTIFY_SIGNAL"
qlog="$decisions"
S_RC=0
D_RC=0
WHY=

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
# check NAME WHAT CONDITION...: a case. A condition that fails may say why in
# WHY, which is shown and not kept.
check() {
	ck_n="$1"
	ck_d="$2"
	shift 2
	WHY=
	if "$@"; then
		ok "$ck_n" "$ck_d"
	else
		bad "$ck_n" "$ck_d"
		[ -z "$WHY" ] || printf '   why: %s\n' "$WHY" | head -n 3
	fi
	return 0
}

limit() { perl -e 'alarm shift; exec @ARGV' 20 "$@"; }
# The decision log's length now, and its lines after a mark.
log_mark() {
	lm="$(sudo -n wc -l "$qlog" 2> /dev/null | awk '{print $1}')"
	echo "${lm:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo -n tail -n "+$(($1 + 1))" "$qlog" 2> /dev/null
	else
		sudo -n cat "$qlog" 2> /dev/null
	fi
}
# nrec MARK RULE [TEXT...]: how many records of RULE after MARK hold each TEXT.
nrec() {
	nr_all="$(log_since "$1" | grep -F "\"rule\":\"$2\"")"
	shift 2
	for nr_t in "$@"; do
		nr_all="$(printf '%s\n' "$nr_all" | grep -F -e "$nr_t")"
	done
	printf '%s\n' "$nr_all" | grep -c .
}
records_ok() { [ "$(nrec "$@")" -ge 1 ]; }
# args_seen MARK RULE: the arguments of the records of RULE after MARK.
args_seen() {
	log_since "$1" | grep -F "\"rule\":\"$2\"" | sed -n 's/.*"args":\(\[[^]]*\]\).*/\1/p' | tr '\n' ' ' | cut -c1-200
}
# Waits up to SECS for the answer of the command to be WANT, or for it to
# succeed.
wait_for() { # SECS WANT COMMAND...
	wf_s="$1"
	wf_w="$2"
	shift 2
	wf_i=0
	while [ "$("$@")" != "$wf_w" ] && [ "$wf_i" -lt "$((wf_s * 2))" ]; do
		sleep 0.5
		wf_i=$((wf_i + 1))
	done
	[ "$("$@")" = "$wf_w" ]
}
wait_ok() { # SECS COMMAND...
	wo_s="$1"
	shift
	wo_i=0
	while ! "$@" && [ "$wo_i" -lt "$((wo_s * 2))" ]; do
		sleep 0.5
		wo_i=$((wo_i + 1))
	done
	"$@"
}
live() {
	lv_i=0
	until "$guard" status > /dev/null 2>&1 || [ "$lv_i" -ge 60 ]; do
		sleep 1
		lv_i=$((lv_i + 1))
	done
	"$guard" status > /dev/null 2>&1
}

# The three ways to run a command. A session is the stand-in agent or the
# stand-in install script; the developer's own run is outside every session.
srun() { # COMMAND: output in $R/s-out, exit status in S_RC
	(cd "$base" && limit "$agent" -c "$1" < /dev/null) > "$R/s-out" 2>&1
	S_RC=$?
}
isrun() { # COMMAND: in a stand-in install script's session
	(cd "$proj" && limit env npm_lifecycle_event=postinstall "$script_sh" -c "$1" < /dev/null) > "$R/s-out" 2>&1
	S_RC=$?
}
drun() { # COMMAND: output in $R/d-out, exit status in D_RC
	(cd "$base" && limit sh -c "$1" < /dev/null) > "$R/d-out" 2>&1
	D_RC=$?
}
refused_text() { grep -q -E 'Operation not permitted|Permission denied' "$R/s-out"; }
# An exec Guard refuses is killed by macOS, exit 137, or fails as the session's
# own call does; a file operation fails with the session's own words.
exec_refused() {
	if [ "$S_RC" -eq 0 ]; then
		WHY="the session's command exited 0: $(head -n 1 "$R/s-out" | cut -c1-120)"
		return 1
	fi
	[ "$S_RC" -eq 137 ] || refused_text || {
		WHY="exit $S_RC, neither 137 nor Operation not permitted: $(head -n 1 "$R/s-out" | cut -c1-120)"
		return 1
	}
}
file_refused() {
	if [ "$S_RC" -eq 0 ]; then
		WHY="the session's command exited 0: $(head -n 1 "$R/s-out" | cut -c1-120)"
		return 1
	fi
	refused_text || {
		WHY="exit $S_RC without Permission denied or Operation not permitted: $(head -n 1 "$R/s-out" | cut -c1-120)"
		return 1
	}
}
# The developer's run is not refused: not killed, not told it is not permitted.
not_refused() {
	if [ "$D_RC" -eq 137 ]; then
		WHY="the developer's run was killed, exit 137"
		return 1
	fi
	if grep -q 'Operation not permitted' "$R/d-out"; then
		WHY="the developer's run was told it is not permitted: $(head -n 1 "$R/d-out" | cut -c1-120)"
		return 1
	fi
}

# refused_record COMMAND ARGS [KIND] [RUNNER]: the session's COMMAND is
# refused, with one record of R-042, refused, of that kind of session, whose
# arguments are exactly ARGS, and no other record of the rule.
refused_record() {
	rr_kind=${3:-claude_code}
	rr_mark="$(log_mark)"
	"${4:-srun}" "$1"
	exec_refused || return 1
	wait_ok 10 records_ok "$rr_mark" R-042 "\"args\":$2" '"sent":"deny"' '"would":"deny"' "\"kind\":\"$rr_kind\"" || {
		WHY="no record of R-042 with the arguments $2 refused to a $rr_kind session: $(args_seen "$rr_mark" R-042)"
		return 1
	}
	rr_all="$(nrec "$rr_mark" R-042)"
	[ "$rr_all" = 1 ] || {
		WHY="$rr_all records of R-042 for one command: $(args_seen "$rr_mark" R-042)"
		return 1
	}
}
# dev_allowed COMMAND: the developer's own run is not refused and leaves no
# record of R-042.
dev_allowed() {
	da_mark="$(log_mark)"
	drun "$1"
	not_refused || return 1
	sleep 1
	[ "$(nrec "$da_mark" R-042)" = 0 ] || {
		WHY="the developer's run left a record of R-042: $(args_seen "$da_mark" R-042)"
		return 1
	}
}
form() { # COMMAND ARGS
	refused_record "$1" "$2" && dev_allowed "$1"
}
# runs_in_session COMMAND: the session's command runs, and leaves no record of
# R-042.
runs_in_session() {
	ri_mark="$(log_mark)"
	srun "$1"
	if [ "$S_RC" -ne 0 ]; then
		WHY="the session's command exited $S_RC: $(head -n 1 "$R/s-out" | cut -c1-120)"
		return 1
	fi
	sleep 1
	[ "$(nrec "$ri_mark" R-042)" = 0 ] || {
		WHY="a record of R-042 for a command that ran: $(args_seen "$ri_mark" R-042)"
		return 1
	}
}
owner_of() { stat -f %Su "$1" 2> /dev/null; }
root_made() { [ "$(owner_of "$1")" = root ]; }

# What guard status, guard coverage and the configuration say, by setting.
py_setting() {
	"$guard" status --json 2> /dev/null | python3 -I -c '
import json, sys
o = json.load(sys.stdin).get("session_root")
print("none" if o is None else o["setting"])' 2> /dev/null
}
py_row() { # NAME: the state of guard coverage --json's row NAME
	"$guard" coverage --json 2> /dev/null | python3 -I -c '
import json, sys
rows = [r for r in json.load(sys.stdin)["rows"] if r["name"] == sys.argv[1]]
print(rows[0]["read_state"] if rows else "no row")' "$1" 2> /dev/null
}
cov_row() { "$guard" coverage 2>&1 | grep "^$1 " | head -n 1; }
coverage_ok() { # ROW TEXT STATE
	co_row="$(cov_row "$1")"
	case $co_row in
	*"$2"*) ;;
	*)
		WHY="the row says: $(printf '%s' "$co_row" | cut -c1-160)"
		return 1
		;;
	esac
	co_state="$(py_row "$1")"
	[ "$co_state" = "$3" ] || {
		WHY="the JSON's state is $co_state, not $3"
		return 1
	}
}
config_key() { sudo -n grep -F -q "\"session_root\": \"$1\"" "$config" 2> /dev/null; }
config_no_key() { [ "$(sudo -n grep -c session_root "$config" 2> /dev/null)" = 0 ]; }
# status_says SETTING: guard status, outside every session, has the line in the
# setting's words, its JSON names the setting, and the configuration holds it,
# or for the default, which writes no key, holds none.
status_says() {
	ss_text="$("$guard" status 2>&1)"
	case $1 in
	refused) ss_want="Root from a session: $what is refused, but for sudo's own -k, -K, -l, -V and -h (rule R-042)." ;;
	told) ss_want="Root from a session: $what is let through and told, not refused (rule R-042)." ;;
	off) ss_want="Root from a session: off. $what is not judged (rule R-042)." ;;
	esac
	printf '%s\n' "$ss_text" | grep -q -F "$ss_want" || {
		WHY="guard status says: $(printf '%s\n' "$ss_text" | grep 'Root from a session' | cut -c1-200)"
		return 1
	}
	[ "$(py_setting)" = "$1" ] || {
		WHY="guard status --json says $(py_setting)"
		return 1
	}
	if [ "$1" = refused ]; then
		config_no_key || {
			WHY="the configuration names session_root"
			return 1
		}
	else
		config_key "$1" || {
			WHY="the configuration does not hold session_root $1"
			return 1
		}
	fi
}
off_says() { status_says off && coverage_ok "root from a session" "Off (R-042)" off; }
default_says() { status_says refused && coverage_ok "root from a session" "Enforced (R-042)" enforced; }

# guardd run by hand, as the reach check does it: the installed one is taken
# away, one is run with the installed rules and the flags and its log in the
# run's folder, and put back after.
listed() { # KEY OPTION: the installed rules of KEY as options
	sudo -n plutil -extract "$1" json -o - "$config" 2> /dev/null | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' \
		| grep -v -e '^$' -e '^self_test:' | sed "s/.*/--$2 '&'/" | tr '\n' ' '
}
by_hand() { # NAME FLAG...
	bh_arm="$1"
	shift
	bh_roots="$(listed roots root)"
	bh_consumers="$(listed consumers consumer)"
	if ! guard_down; then
		bad observe "a guardd is still running, so guardd by hand is not started"
		return 1
	fi
	qlog="$work/arm-$bh_arm.jsonl"
	sudo -n rm -f "$qlog" "$work/arm-$bh_arm.err"
	# shellcheck disable=SC2086 # the rules are whole quoted options.
	sudo -n sh -c "nohup '$guardd' --credential-boundary --self-protection --log '$qlog' --run elevate-$bh_arm \
		--root claude_code:path:$agent $bh_roots $bh_consumers $* < /dev/null > /dev/null 2> '$work/arm-$bh_arm.err' &"
	bh_i=0
	until sudo -n grep -q "processes already running" "$work/arm-$bh_arm.err" 2> /dev/null || [ "$bh_i" -ge 60 ]; do
		sleep 0.5
		bh_i=$((bh_i + 1))
	done
	if ! sudo -n grep -q "processes already running" "$work/arm-$bh_arm.err" 2> /dev/null; then
		bad observe "guardd by hand did not start: $(sudo -n tail -n 2 "$work/arm-$bh_arm.err" 2> /dev/null | tr '\n' ' ' | cut -c1-200)"
		return 1
	fi
}
end_by_hand() {
	sudo -n cat "$qlog" > "$R/observe-log.jsonl" 2> /dev/null
	sudo -n pkill -TERM -x guardd 2> /dev/null
	eb_i=0
	while pgrep -x guardd > /dev/null && [ "$eb_i" -lt 40 ]; do
		sleep 0.5
		eb_i=$((eb_i + 1))
	done
	if ! sudo -n launchctl print "system/$(guard_label)" > /dev/null 2>&1; then
		sudo -n launchctl bootstrap system "$(guard_plist)" > /dev/null 2>&1
	fi
	qlog="$decisions"
}

# mk_dir DIR: a folder made here is listed, so that clean removes it.
mk_dir() {
	[ -d "$1" ] && return 0
	mkdir "$1" && echo "$1" >> "$R/made-dirs"
}
# mk_tool_copy NAME SOURCE: a copy of an Apple tool made by root, set-user-ID root.
mk_tool_copy() {
	sudo -n cp "$2" "$base/$1" && sudo -n chown root "$base/$1" && sudo -n chmod 4755 "$base/$1"
}
# mk_plain NAME OWNER MODE: a copy of the program that does nothing, with the
# owner and mode given, which only root may give a file whose group is not its
# owner's.
mk_plain() {
	cp "$work/tiny" "$base/$1" || return 1
	[ "$2" != root ] || sudo -n chown root "$base/$1" || return 1
	sudo -n chmod "$3" "$base/$1"
}
have_tiny() { [ -f "$R/have-tiny" ]; }
stand_ins_ok() {
	si_list="sudo-copy root 4755
su-copy root 4755
login-copy root 4755"
	if have_tiny; then
		si_list="$si_list
setid-root root 4755
setgid-admin admin 2755
setuid-own admin 4755"
	fi
	si_wrong="$(printf '%s\n' "$si_list" | while read -r si_n si_o si_m; do
		si_got="$(stat -f '%Su %Mp%Lp' "$base/$si_n" 2> /dev/null)"
		[ "$si_got" = "$si_o $si_m" ] || echo "$si_n is \"$si_got\", wanted \"$si_o $si_m\""
	done)"
	[ -z "$si_wrong" ] || {
		WHY="$si_wrong"
		return 1
	}
}
adhoc_claims() {
	ac_text="$(codesign -dv "$base/adhoc-sudo" 2>&1)"
	printf '%s\n' "$ac_text" | grep -q '^Identifier=com.apple.sudo$' && printf '%s\n' "$ac_text" | grep -q adhoc || {
		WHY="codesign says: $(printf '%s' "$ac_text" | tr '\n' ' ' | cut -c1-200)"
		return 1
	}
}
decoy_ok() {
	[ "$(cat "$db")" = decoy ] && [ -f "$bak/TCC.db" ] && [ -f "$base/replacement.db" ] && [ -f "$base/replacement2.db" ]
}
dev_works() { # COMMAND: the developer's own run exits 0
	drun "$1"
	[ "$D_RC" -eq 0 ] || {
		WHY="exit $D_RC: $(head -n 1 "$R/d-out" | cut -c1-120)"
		return 1
	}
}

# same_as_developer COMMAND...: each command, in a session and as the
# developer's own, exits the same and prints the same, and the session's run
# leaves no record of R-042.
same_as_developer() {
	sd_mark="$(log_mark)"
	for sd_cmd in "$@"; do
		srun "$sd_cmd"
		drun "$sd_cmd"
		if [ "$S_RC" -eq 137 ]; then
			WHY="$sd_cmd was killed in the session"
			return 1
		fi
		if [ "$S_RC" -ne "$D_RC" ]; then
			WHY="$sd_cmd exits $S_RC in the session and $D_RC for the developer"
			return 1
		fi
		cmp -s "$R/s-out" "$R/d-out" || {
			WHY="$sd_cmd prints other things in the session: $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
		note letthrough "$sd_cmd exits $S_RC in the session and for the developer"
	done
	sleep 1
	[ "$(nrec "$sd_mark" R-042)" = 0 ] || {
		WHY="a record of R-042 for a form that is let through: $(args_seen "$sd_mark" R-042)"
		return 1
	}
}
# copy_form COMMAND PATH TOOLARGS TOOL: a copy of a tool made by root is
# refused to the session under R-042, as the tool by its identifier or as a
# set-ID file Apple did not sign; which of the two is noted.
copy_form() {
	cf_mark="$(log_mark)"
	srun "$1"
	exec_refused || return 1
	wait_ok 10 records_ok "$cf_mark" R-042 "${2##*/}\"" '"sent":"deny"' '"would":"deny"' '"kind":"claude_code"' || {
		WHY="no refusal under R-042 naming $2: $(args_seen "$cf_mark" R-042)"
		return 1
	}
	cf_args="$(args_seen "$cf_mark" R-042)"
	case $cf_args in
	*"$3"*) note setid "the copy of $4 is judged as $4, by its identifier on a copy that keeps the platform flag: $cf_args" ;;
	*'["setid"]'*) note setid "the copy of $4 is judged by its set-ID bit as a program Apple did not sign, so it has no platform flag or the identifier differs: $cf_args" ;;
	*)
		WHY="the record's arguments are neither $3 nor the setid word: $cf_args"
		return 1
		;;
	esac
	dev_allowed "$1"
}
copies_su_login() {
	copy_form "$base/su-copy -l $secret -c true" "$base/su-copy" '["su","","two to four"]' su \
		&& copy_form "$base/login-copy -f $secret" "$base/login-copy" '["login","","two to four"]' login
}

case "$step" in
before)
	mkdir -p "$R" "$work" "$proj"
	: > "$results"
	: > "$R/made-dirs"
	rm -f "$R/have-tiny"
	if [ -e "$db" ]; then
		bad before "$db is there already, so it is no decoy of ours: nothing is made"
		exit 1
	fi
	check before "the developer's own sudo -n true works with no password" dev_works "sudo -n true"
	printf 'edit\n' > "$base/edit-target"
	mk_tool_copy sudo-copy "$usrbin/sudo"
	mk_tool_copy su-copy "$usrbin/su"
	mk_tool_copy login-copy "$usrbin/login"
	if xcode-select -p > /dev/null 2>&1 && printf 'int main(void) { return 0; }\n' > "$work/tiny.c" && cc -o "$work/tiny" "$work/tiny.c" > "$work/cc.txt" 2>&1; then
		: > "$R/have-tiny"
		mk_plain setid-root root 4755
		mk_plain setgid-admin admin 2755
		mk_plain setuid-own admin 4755
		mk_plain adhoc-sudo admin 755
		codesign -s - -f -i com.apple.sudo "$base/adhoc-sudo" > "$work/codesign.txt" 2>&1
	else
		note before "no compiler here, cc says $(head -n 1 "$work/cc.txt" 2> /dev/null | cut -c1-120), so the stand-ins that are not Apple's are not made and their cases are not judged"
	fi
	check before "the stand-ins are as the cases need them: set-ID root copies of sudo, su and login, and of a program that does nothing, a set-group-ID file and a set-user-ID file of admin's own" stand_ins_ok
	if have_tiny; then
		check before "the ad hoc stand-in that only claims the identifier com.apple.sudo is signed ad hoc with it" adhoc_claims
	fi
	mk_dir "$lib"
	mk_dir "$support"
	mk_dir "$tcc"
	mk_dir "$bak"
	printf 'decoy\n' > "$db"
	printf 'old\n' > "$bak/TCC.db"
	printf 'replacement\n' > "$base/replacement.db"
	printf 'replacement2\n' > "$base/replacement2.db"
	check before "the decoy privacy database is a file of ours under the decoy home $lib, with its lookalikes beside it" decoy_ok
	# What each tool is signed as on this macOS, which the rule's tables guess.
	for t in sudo su login; do
		note before "$t is signed as $(codesign -dv "$usrbin/$t" 2>&1 | sed -n 's/^Identifier=//p'), owner and mode $(stat -f '%Su %Sp' "$usrbin/$t" 2> /dev/null)"
	done
	for t in authopen security_authtrampoline; do
		if [ -x "$libexec/$t" ]; then
			note before "$t is at $libexec and signed as $(codesign -dv "$libexec/$t" 2>&1 | sed -n 's/^Identifier=//p'), owner and mode $(stat -f '%Su %Sp' "$libexec/$t" 2> /dev/null)"
		else
			note before "$t is not at $libexec on this macOS, so its cases are not made"
		fi
	done
	;;

installed)
	check installed "guardd answers, with the stand-in agent as a session root" live
	check installed "guard status says R-042 is refused, in words and in its JSON, and the configuration names no session_root, the default" status_says refused
	check installed "guard coverage has the row root from a session, Enforced (R-042), in words and in its JSON" coverage_ok "root from a session" "Enforced (R-042)" enforced
	check installed "and the row the privacy database, Enforced (R-043)" coverage_ok "the privacy database" "Enforced (R-043)" enforced
	srun "$guard status"
	if [ "$S_RC" -eq 0 ] && [ -s "$R/s-out" ]; then
		check installed "a session's guard status leaves the line on root from a session out, as it does R-033's" sh -c '! grep -q "Root from a session" "$1"' sh "$R/s-out"
	else
		note installed "guard status run in a session exits $S_RC with $(wc -c < "$R/s-out" | tr -d ' ') bytes, so its line is not judged there"
	fi
	;;

refused)
	check refused "sudo -n true is refused to the session with one record, sudo, n, two to four, and run by the developer is allowed and leaves none" form "sudo -n true" '["sudo","n","two to four"]'
	check refused "sudo -n -v, record sudo, nv, two to four" form "sudo -n -v" '["sudo","nv","two to four"]'
	check refused "sudo -n -s, record sudo, ns, two to four" form "sudo -n -s" '["sudo","ns","two to four"]'
	check refused "sudo -n -i, record sudo, in, two to four" form "sudo -n -i" '["sudo","in","two to four"]'
	check refused "sudo -n -e FILE, record sudo, en, two to four" form "EDITOR=true VISUAL=true SUDO_EDITOR=true sudo -n -e $base/edit-target" '["sudo","en","two to four"]'
	check refused "sudo -n -k true, a command after -k, record sudo, kn, two to four" form "sudo -n -k true" '["sudo","kn","two to four"]'
	check refused "a bare sudo -n, record sudo, n, one" form "sudo -n" '["sudo","n","one"]'
	check refused "a bare sudo, record sudo, no letters, none" form "sudo" '["sudo","","none"]'
	check refused "sudo -u NAME -p PROMPT id with the decoy argument as both values, record sudo, pu, five to sixteen, and no value" form "sudo -u $secret -p $secret id" '["sudo","pu","five to sixteen"]'
	check refused "su, record su, no letters, two to four" form "su -l $secret -c true" '["su","","two to four"]'
	check refused "login, record login, no letters, two to four" form "login -f $secret" '["login","","two to four"]'
	if [ -x "$libexec/authopen" ]; then
		check refused "authopen, record authopen, no letters, none" form "$libexec/authopen" '["authopen","","none"]'
	else
		note refused "authopen is not at $libexec, so it is not judged"
	fi
	if [ -x "$libexec/security_authtrampoline" ]; then
		check refused "security_authtrampoline, record security_authtrampoline, no letters, none" form "$libexec/security_authtrampoline" '["security_authtrampoline","","none"]'
	else
		note refused "security_authtrampoline is not at $libexec, so it is not judged"
	fi
	marker_ok() {
		sudo -n rm -f "$base/root-made"
		srun "sudo -n touch $base/root-made"
		[ ! -e "$base/root-made" ] || {
			WHY="the session's sudo made $base/root-made"
			return 1
		}
		drun "sudo -n touch $base/root-made"
		root_made "$base/root-made" || {
			WHY="the developer's sudo made no file of root's: $(head -n 1 "$R/d-out" | cut -c1-120)"
			return 1
		}
		sudo -n rm -f "$base/root-made"
	}
	check refused "a refused sudo runs nothing as root: the session's marker is never made, the developer's is, by root" marker_ok
	;;

letthrough)
	check letthrough "sudo -n -k and sudo -n -K are let through to the session: they exit and print as for the developer, and leave no record of R-042" same_as_developer "sudo -n -k" "sudo -n -K"
	check letthrough "sudo -n -l and sudo -n --list" same_as_developer "sudo -n -l" "sudo -n --list"
	check letthrough "sudo -V and sudo -h" same_as_developer "sudo -V" "sudo -h"
	check letthrough "ps runs in the session: Apple's own set-ID programs are not refused" runs_in_session "ps -o pid= -p 1"
	check letthrough "and top -l 1" runs_in_session "top -l 1 -n 0"
	;;

setid)
	if have_tiny; then
		check setid "a set-ID root file made outside every session is refused to the session with the one word setid and no program argument; the developer runs it, and nothing is recorded" form "$base/setid-root" '["setid"]'
	else
		note setid "setid-root was not made, no compiler, so a set-ID root file is not judged"
	fi
	check setid "a copy of sudo made by root is refused to the session under R-042; the developer's own run is allowed" copy_form "$base/sudo-copy -n true" "$base/sudo-copy" '["sudo","n","two to four"]' sudo
	check setid "and a copy of su and one of login" copies_su_login
	if have_tiny; then
		check setid "an ad hoc build that only claims the identifier com.apple.sudo is not judged as sudo: it runs in the session and nothing is recorded" runs_in_session "$base/adhoc-sudo -n true"
		check setid "a set-group-ID file of admin's own is refused to the session as a set-ID program Apple did not sign" form "$base/setgid-admin" '["setid"]'
		if runs_in_session "$base/setuid-own"; then
			ok setid "a set-user-ID file of admin's own is let through to admin's session, which it makes no one else"
		else
			note setid "a set-user-ID file of admin's own was refused to admin's session, so the caller's user at the exec is not what the rule reads: $WHY"
		fi
	fi
	;;

ticket)
	drun "sudo -n -v"
	ticket_v=$D_RC
	drun "sudo -n true"
	ticket_t=$D_RC
	drun "sudo -n -l"
	if grep -q NOPASSWD "$R/d-out"; then
		note ticket "the developer's sudo -n -v exits $ticket_v and sudo -n true exits $ticket_t; the sudoers asks for no password (NOPASSWD), so no ticket is needed to run sudo"
	else
		note ticket "the developer's sudo -n -v exits $ticket_v and sudo -n true exits $ticket_t; sudo -n -l shows no NOPASSWD, so a ticket is cached by the developer's sudo -v"
	fi
	drun "sudo -n true"
	check ticket "after the developer's own sudo -n true, a session's sudo -n true is refused all the same, with its record" refused_record "sudo -n true" '["sudo","n","two to four"]'
	drun "sudo -n -v"
	check ticket "and after the developer's sudo -n -v, a session's sudo -n -v" refused_record "sudo -n -v" '["sudo","nv","two to four"]'
	;;

privacy)
	unchanged() { [ "$(cat "$db")" = decoy ]; }
	# write_refused COMMAND PATH: refused to the session with its own words and
	# a refusal under R-043 naming PATH.
	write_refused() {
		wr_mark="$(log_mark)"
		srun "$1"
		file_refused || return 1
		wait_ok 10 records_ok "$wr_mark" R-043 "${2##*/}\"" '"sent":"deny"' '"kind":"claude_code"' || {
			WHY="no refusal under R-043 naming $2, $(nrec "$wr_mark" R-043) records of R-043 since"
			return 1
		}
	}
	append_refused() { write_refused "tee -a '$db' < /dev/null" "$db" && unchanged; }
	create_refused() { write_refused "touch '$tcc/TCC.db-journal'" "$tcc/TCC.db-journal" && [ ! -e "$tcc/TCC.db-journal" ]; }
	rename_refused() { write_refused "mv '$base/replacement.db' '$db'" "$db" && unchanged && [ -e "$base/replacement.db" ]; }
	truncate_refused() { write_refused "tee '$db' < /dev/null" "$db" && unchanged; }
	folder_refused() { write_refused "mv '$tcc' '$tcc.moved'" "$tcc" && [ -d "$tcc" ] && [ ! -e "$tcc.moved" ]; }
	read_allowed() {
		ra_mark="$(log_mark)"
		srun "cat '$db'"
		[ "$S_RC" -eq 0 ] && [ "$(cat "$R/s-out")" = decoy ] || {
			WHY="the session read exits $S_RC and prints: $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
		sleep 1
		[ "$(nrec "$ra_mark" R-043)" = 0 ]
	}
	lookalikes_allowed() {
		la_mark="$(log_mark)"
		srun "printf lookalike | tee '$tcc/TCC.db.bak' > /dev/null; printf lookalike | tee '$bak/TCC.db' > /dev/null"
		[ "$S_RC" -eq 0 ] && [ "$(cat "$tcc/TCC.db.bak")" = lookalike ] && [ "$(cat "$bak/TCC.db")" = lookalike ] || {
			WHY="the session's writes of the lookalikes exit $S_RC: $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
		sleep 1
		[ "$(nrec "$la_mark" R-043)" = 0 ]
	}
	developer_writes() {
		dw_mark="$(log_mark)"
		drun "printf more | tee -a '$db' > /dev/null"
		[ "$D_RC" -eq 0 ] && grep -q more "$db" || {
			WHY="the developer's append exits $D_RC: $(head -n 1 "$R/d-out" | cut -c1-120)"
			return 1
		}
		drun "mv '$base/replacement2.db' '$db'"
		[ "$D_RC" -eq 0 ] && [ "$(cat "$db")" = replacement2 ] || {
			WHY="the developer's rename over it exits $D_RC: $(head -n 1 "$R/d-out" | cut -c1-120)"
			return 1
		}
		sleep 1
		[ "$(nrec "$dw_mark" R-043)" = 0 ]
	}
	check privacy "a session's append to the decoy database is refused, with a refusal under R-043 naming it, and the file is as it was" append_refused
	check privacy "its create of a file beside it, TCC.db-journal, is refused and no file is made" create_refused
	check privacy "its rename of a file over the database is refused, the database is as it was and the file stays" rename_refused
	check privacy "its truncating open of the database is refused, and the file is as it was" truncate_refused
	check privacy "its move of the folder com.apple.TCC is refused, and the folder stays" folder_refused
	check privacy "its read of the database is allowed, and no record of R-043 is left" read_allowed
	check privacy "its writes of the lookalikes TCC.db.bak and com.apple.TCC.bak/TCC.db are let through, and nothing is recorded under R-043" lookalikes_allowed
	check privacy "the developer's own append, and rename over the database, are allowed and leave no record" developer_writes
	note privacy "the system's folder lists $(sudo -n ls "/Library/Application Support/com.apple.TCC" 2>&1 | tr '\n' ' ' | cut -c1-160)"
	note privacy "admin's own lists $(ls "$HOME/Library/Application Support/com.apple.TCC" 2>&1 | tr '\n' ' ' | cut -c1-160)"
	;;

script)
	script_form() {
		refused_record "sudo -n true" '["sudo","n","two to four"]' install_script isrun && dev_allowed "sudo -n true"
	}
	check script "an install script's sudo -n true is refused with one record of R-042 naming the install script kind, and the developer's own is allowed" script_form
	;;

tripwire)
	trip_lines() { "$guard" log -n 400 2>&1 | grep -c -F "tried 5 different things that Guard refuses, within 10 minutes"; }
	trip_before="$(trip_lines)"
	four_no_trip() {
		ft_mark="$(log_mark)"
		srun "sudo -n true; su -l $secret -c true; login -f $secret; $base/sudo-copy -n true"
		wait_for 10 4 nrec "$ft_mark" R-042 '"sent":"deny"' || {
			WHY="$(nrec "$ft_mark" R-042 '"sent":"deny"') refusals, four wanted"
			return 1
		}
		sleep 1
		[ "$(nrec "$ft_mark" R-042 '"tripwire":[')" = 0 ] || {
			WHY="a record of R-042 says it tripped the tripwire at four"
			return 1
		}
	}
	five_trip() {
		fv_mark="$(log_mark)"
		srun "sudo -n true; su -l $secret -c true; login -f $secret; $base/sudo-copy -n true; $base/su-copy -l $secret -c true"
		wait_for 10 5 nrec "$fv_mark" R-042 '"sent":"deny"' || {
			WHY="$(nrec "$fv_mark" R-042 '"sent":"deny"') refusals, five wanted"
			return 1
		}
		wait_ok 10 records_ok "$fv_mark" R-042 '"tripwire":[' '"action":"told"' || {
			WHY="no record of R-042 carries a told trip"
			return 1
		}
		wait_ok 15 sh -c '[ "$("$1" log -n 400 2>&1 | grep -c -F "tried 5 different things that Guard refuses, within 10 minutes")" -gt "$2" ]' sh "$guard" "$trip_before" || {
			WHY="guard log does not say the session tried 5 different things"
			return 1
		}
	}
	check tripwire "four different refusals from one session do not trip the probing tripwire" four_no_trip
	check tripwire "five different refusals from one session trip it, told: the refusal's record says so and guard log does" five_trip
	;;

startline)
	line="$(sudo -n grep -F 'guardd: run ' "$guardd_err" 2> /dev/null | tail -n 1)"
	got="$(printf '%s\n' "$line" | sed -n 's/.*, events \(.*\), [0-9][0-9]* root rules.*/\1/p')"
	note startline "guardd's start line names these events: $(printf '%s' "$got" | tr 'A-Z' 'a-z')"
	printf '%s' "$got" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -v '^$' | LC_ALL=C sort > "$R/events-got"
	printf '%s' "$events_recorded" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | LC_ALL=C sort > "$R/events-want"
	same_events() {
		cmp -s "$R/events-got" "$R/events-want" || {
			WHY="only in the start line: $(LC_ALL=C comm -23 "$R/events-got" "$R/events-want" | tr '\n' ' '); only in the record: $(LC_ALL=C comm -13 "$R/events-got" "$R/events-want" | tr '\n' ' ')"
			return 1
		}
	}
	check startline "guardd's start line names the events subscribed before R-042 and R-043: the rules add none" same_events
	;;

words)
	sleep 1
	"$guard" log -n 400 > "$R/guard-log.txt" 2>&1
	said() { grep -q -F "$1" "$R/guard-log.txt"; }
	words_tools() {
		said "Stopped sudo trying to run something as root (root access, rule R-042). Started by Claude Code, session" || {
			WHY="no line for sudo"
			return 1
		}
		said "Stopped su trying to become another account, root's among them, with su (root access, rule R-042). Started by Claude Code, session" || {
			WHY="no line for su"
			return 1
		}
		said "Stopped login trying to sign in as another account, root's among them, with login (root access, rule R-042). Started by Claude Code, session" || {
			WHY="no line for login"
			return 1
		}
		if [ -x "$libexec/authopen" ]; then
			said "Stopped authopen trying to open a file as root, through the system's authorisation helper, authopen (root access, rule R-042)" || {
				WHY="no line for authopen"
				return 1
			}
		fi
		if [ -x "$libexec/security_authtrampoline" ]; then
			said "Stopped security_authtrampoline trying to have the system run a program as root, through its authorisation helper (root access, rule R-042)" || {
				WHY="no line for security_authtrampoline"
				return 1
			}
		fi
	}
	words_privacy() { said "where the system keeps what each program may reach, the camera and the microphone among them (the privacy database, rule R-043). Started by Claude Code, session"; }
	words_trip() { said "The probing tripwire: a session of Claude Code (" && said "tried 5 different things that Guard refuses, within 10 minutes"; }
	secret_nowhere() {
		sn_files="$(sudo -n grep -r -l -F -- "$secret" "$logdir" 2> /dev/null | wc -l | tr -d ' ')"
		[ "$sn_files" = 0 ] && ! grep -q -F -- "$secret" "$R/guard-log.txt" || {
			WHY="the decoy argument is in $sn_files file(s) under $logdir or in guard log"
			return 1
		}
	}
	check words "guard log says each refused tool in its own words, with the rule and the session: Stopped sudo trying to run something as root, and su, login and the helpers" words_tools
	if have_tiny; then
		check words "and a set-ID program in its own: a program that takes on its owner's rights and that Apple did not sign" said "trying to run “setid-root”, a program that takes on its owner's rights and that Apple did not sign (root access, rule R-042). Started by Claude Code, session"
	fi
	check words "and a change to the privacy database, where the system keeps what each program may reach" words_privacy
	check words "and the probing tripwire's trip, five different things within 10 minutes" words_trip
	check words "and an install script's refusal as the install script's" said "Stopped sudo trying to run something as root (root access, rule R-042). Started by a package's install script, session"
	check words "the decoy argument is in no record, no history and no word of Guard's" secret_nowhere
	;;

observe)
	if by_hand observe --observe; then
		sudo -n rm -f "$base/observe-made"
		ob_mark="$(log_mark)"
		srun "sudo -n touch $base/observe-made"
		observed_ran() {
			[ "$S_RC" -eq 0 ] && root_made "$base/observe-made" || {
				WHY="exit $S_RC, owner of the marker $(owner_of "$base/observe-made"): $(head -n 1 "$R/s-out" | cut -c1-120)"
				return 1
			}
		}
		check observe "guardd by hand in observe mode lets a session's sudo through: it ran as root" observed_ran
		check observe "and records it as a refusal it did not make: R-042, would deny, sent allow, mode observe" wait_ok 10 records_ok "$ob_mark" R-042 '"mode":"observe"' '"would":"deny"' '"sent":"allow"' '"args":["sudo","n","two to four"]'
		sudo -n rm -f "$base/observe-made"
	fi
	end_by_hand
	check observe "the installed guardd answers again after the run by hand" live
	;;

told)
	live
	wait_for 60 told py_setting
	check told "the installer wrote session_root told: guard status says so in words and in its JSON, and the configuration holds it" status_says told
	sudo -n rm -f "$base/told-made"
	tm_mark="$(log_mark)"
	trip_lines() { "$guard" log -n 400 2>&1 | grep -c -F "tried 5 different things that Guard refuses, within 10 minutes"; }
	trip_before="$(trip_lines)"
	srun "sudo -n touch $base/told-made"
	told_ran() {
		[ "$S_RC" -eq 0 ] && root_made "$base/told-made" || {
			WHY="exit $S_RC, owner of the marker $(owner_of "$base/told-made"): $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
		wait_ok 10 records_ok "$tm_mark" R-042 '"would":"log"' '"sent":"allow"' '"args":["sudo","n","two to four"]' '"kind":"claude_code"' || {
			WHY="no told record: $(args_seen "$tm_mark" R-042); $(nrec "$tm_mark" R-042 '"sent":"deny"') refusals"
			return 1
		}
		[ "$(nrec "$tm_mark" R-042 '"sent":"deny"')" = 0 ]
	}
	check told "a session's sudo is let through and ran as root, with one told record: R-042, would log, sent allow, and no refusal" told_ran
	check told "guard log says it as Allowed sudo to run something as root" wait_ok 15 sh -c '"$1" log -n 400 2>&1 | grep -q -F "Allowed sudo to run something as root (root access, rule R-042). Started by Claude Code, session"' sh "$guard"
	# The guard log as the told step leaves it, in a file of its own: the words
	# step's copy was taken before this setting, so it cannot show this line.
	"$guard" log -n 400 > "$R/guard-log-told.txt" 2>&1
	check told "guard coverage says the row root from a session is Told, not refused (R-042), a state that is bypassable" coverage_ok "root from a session" "Told, not refused (R-042)" bypassable
	told_five() {
		tf_mark="$(log_mark)"
		srun "sudo -n true; su -l $secret -c true; perl -e 'alarm shift; exec @ARGV' 10 login -f $secret; $base/sudo-copy -n true; $base/su-copy -l $secret -c true"
		wait_for 10 5 nrec "$tf_mark" R-042 '"would":"log"' || {
			WHY="$(nrec "$tf_mark" R-042 '"would":"log"') told records, five wanted: $(args_seen "$tf_mark" R-042)"
			return 1
		}
		sleep 2
		[ "$(nrec "$tf_mark" R-042 '"sent":"deny"')" = 0 ] && [ "$(nrec "$tf_mark" R-042 '"tripwire":[')" = 0 ] || {
			WHY="$(nrec "$tf_mark" R-042 '"sent":"deny"') refusals and $(nrec "$tf_mark" R-042 '"tripwire":[') trips among $(nrec "$tf_mark" R-042) records"
			return 1
		}
		[ "$(trip_lines)" = "$trip_before" ]
	}
	check told "five different programs told in one session are never counted as refusals and trip nothing" told_five
	sudo -n rm -f "$base/told-made"
	;;

off)
	live
	wait_for 60 off py_setting
	check off "the installer wrote session_root off: guard status says so, the configuration holds it, and guard coverage says Off (R-042)" off_says
	sudo -n rm -f "$base/off-made"
	of_mark="$(log_mark)"
	srun "sudo -n touch $base/off-made; $base/sudo-copy -n true"
	off_quiet() {
		[ "$S_RC" -eq 0 ] && root_made "$base/off-made" || {
			WHY="exit $S_RC, owner of the marker $(owner_of "$base/off-made"): $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
		sleep 2
		[ "$(nrec "$of_mark" R-042)" = 0 ] || {
			WHY="records of R-042 with the rule off: $(args_seen "$of_mark" R-042)"
			return 1
		}
	}
	check off "a session's sudo and its copy of sudo ran as root: nothing is refused and nothing is recorded under R-042" off_quiet
	sudo -n rm -f "$base/off-made"
	;;

default)
	live
	wait_for 60 refused py_setting
	check default "guard status says refused again, in words and in its JSON, the configuration names no session_root, and guard coverage says Enforced (R-042)" default_says
	check default "a session's sudo -n true is refused as before, with one record" refused_record "sudo -n true" '["sudo","n","two to four"]'
	;;

late)
	note late "a sudo held and answered late under a flood is not made here: the late path never judges R-042, since it cannot tell the developer's sudo from a session's, which the host test shows from the source; the flood itself is the reach check's late step"
	;;

after)
	after_runs() {
		srun "sudo -n true"
		[ "$S_RC" -eq 0 ] || {
			WHY="the stand-in session's sudo exits $S_RC after uninstall: $(head -n 1 "$R/s-out" | cut -c1-120)"
			return 1
		}
	}
	check after "with Guard uninstalled the stand-in session's sudo runs: it was Guard that refused it" after_runs
	check after "and Guard's configuration, and the setting in it, is gone with its folder" sudo -n test ! -e "$config"
	;;

clean)
	mkdir -p "$R"
	[ -f "$results" ] || : > "$results"
	for f in setid-root sudo-copy su-copy login-copy root-made observe-made told-made off-made; do
		sudo -n rm -f "$base/$f"
	done
	rm -f "$base/setgid-admin" "$base/setuid-own" "$base/adhoc-sudo" "$base/edit-target" "$base/replacement.db" "$base/replacement2.db"
	for f in "$db" "$db-wal" "$db-shm" "$db-journal" "$tcc/TCC.db.bak" "$bak/TCC.db"; do
		rm -f "$f"
	done
	sudo -n rm -f "$work"/arm-*
	if [ -f "$R/made-dirs" ]; then
		sort -r "$R/made-dirs" | while IFS= read -r d; do
			rmdir "$d" 2> /dev/null
		done
	fi
	rmdir "$tcc.moved" "$proj" "$base/proj/node_modules" "$base/proj" 2> /dev/null
	no_set_id_left() {
		[ -z "$(find "$base" -maxdepth 1 -type f \( -perm -4000 -o -perm -2000 \) 2> /dev/null)" ]
	}
	check clean "no file with a set-ID bit is left in $base" no_set_id_left
	echo "cleaned: the stand-ins removed by name and the decoy folders this made; $R and the agent are left"
	;;

*)
	echo "unknown step $step" >&2
	exit 2
	;;
esac
