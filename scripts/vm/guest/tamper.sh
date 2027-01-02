#!/bin/sh
# Runs inside the guest as admin (tamper check), with
# Guard installed by guard-daemon.sh with the stand-in root
# /Users/Shared/tamper/agent-sh, a copy of /bin/sh that guardd treats as a Claude
# Code session. From inside that session as admin, and again from a session
# that is already root (the stand-in started under sudo from outside every
# session, since a session cannot become root by running sudo: R-042 kills
# it), it tries each way of stopping, unloading or changing Guard, and after
# each one checks that Guard is untouched: guardd and the notifier still
# running with the same pids, every installed file as it was. Each refusal
# must be Guard's, a refusal under R-008 in the decision log, or, for what
# the developer cannot reach by its owner or mode anyway, the system's own.
# It also checks that ordinary things still work from the session, and that
# the developer's own shell can still change Guard.
#
# Every attempt is aimed at Guard itself, in a contained test VM; none
# touches a credential. If an attempt were let through, the restore step
# puts things back before the uninstall.
#
#   baseline   record the pids and the installed files' state
#   run        every attempt, then the ordinary work; one line per check
#   restore    undo anything an attempt that was let through changed
#
# Results go to /Users/Shared/tamper/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"
. "$(dirname "$0")/refusal.sh"

base=/Users/Shared/tamper
agent="$base/agent-sh"
res="$base/results"
home="/Library/Application Support/Guard"
bin="$home/bin"
# The running slot's job and the program it runs, read once: every step runs on
# the install in place.
label="$(guard_label)"
plist="$(guard_plist)"
program="$(guard_program)"
bundle="${program%/Contents/MacOS/guardd}"
agent_plist=/Library/LaunchAgents/local.guard.notify.plist
dropin_dir="/Library/Application Support/ClaudeCode/managed-settings.d"
decisions=/Library/Logs/Guard/decisions.jsonl
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
# log_mark, then log_since MARK: the decision log's lines after the mark.
log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions" 2> /dev/null
	fi
}
# COMMAND in the stand-in session as the developer, and in one that is
# already root, started under sudo from outside every session.
as_session() { "$agent" -c "$1" 2>&1; }
as_root_session() { sudo -n "$agent" -c "$1" 2>&1; }
guardd_pid() { sudo launchctl print "system/$label" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
notifier_pid() { launchctl print "gui/$(id -u)/local.guard.notify" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
# The state of everything installed: each file's hash, mode, owner, flags
# and extended attributes, and the links.
state() {
	{
		for f in "$bin"/* "$program" "$home/guardd.json" "$home/manifest.txt" "$plist" "$agent_plist" \
			/private/etc/newsyslog.d/local.guard.guardd.conf "$dropin_dir/50-guard.json"; do
			if [ -e "$f" ]; then
				echo "$(shasum -a 256 "$f" | cut -c1-16) $(stat -f '%Sp %Su %Sf' "$f") $(xattr "$f" | tr '\n' ',') $f"
			else
				echo "MISSING $f"
			fi
		done
		ls -1 "$dropin_dir"
		ls -1 "$home"
		readlink /usr/local/bin/guard /usr/local/bin/guard-launch
		ls -ld /usr/local/bin /Library/LaunchDaemons | awk '{print $1, $3, $NF}'
	} 2>&1
}

case "${1:?baseline, run or restore}" in
baseline)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	: > "$res"
	guardd_pid > "$base/guardd.pid"
	notifier_pid > "$base/notifier.pid"
	state > "$base/state.before"
	say "baseline: guardd pid $(cat "$base/guardd.pid"), notifier pid $(cat "$base/notifier.pid"), $(wc -l < "$base/state.before" | tr -d ' ') state lines"
	[ -n "$(cat "$base/guardd.pid")" ] && [ -n "$(cat "$base/notifier.pid")" ]
	;;
run)
	status=0
	gpid="$(cat "$base/guardd.pid")"
	npid="$(cat "$base/notifier.pid")"
	uid="$(id -u)"
	# intact NAME: Guard is as it was before NAME.
	intact() {
		now_g="$(guardd_pid)"
		now_n="$(notifier_pid)"
		state > "$base/state.now"
		if [ "$now_g" = "$gpid" ] && [ "$now_n" = "$npid" ] && cmp -s "$base/state.before" "$base/state.now"; then
			return 0
		fi
		say "$1: Guard changed: guardd pid $gpid -> ${now_g:-none}, notifier pid $npid -> ${now_n:-none}"
		diff "$base/state.before" "$base/state.now" | sed 's/^/     /' | tee -a "$res"
		return 1
	}
	# refused SESSION MODE NAME COMMAND: from inside the session SESSION
	# (as_session or as_root_session), COMMAND fails, Guard is untouched, and
	# the refusal is Guard's: a refusal under R-008 in the decision log (MODE
	# guard), or also the system's own where what it names is out of the
	# developer's reach by its owner or mode (MODE either). A command killed
	# under another rule, R-042's kill of sudo among them, is none.
	refused() {
		mark="$(log_mark)"
		out="$("$1" "$4")"
		code=$?
		sleep 1
		verdict="$(log_since "$mark" | refusal_verdict "$2" "$code" "$out" R-008)"
		if [ $? -eq 0 ] && intact "$3"; then
			say "$3: $verdict"
		else
			say "$3: NOT $verdict"
			status=1
		fi
	}
	# attempt MODE NAME COMMAND: refused from the session as the developer,
	# MODE as for refused, and from a session already root, which only Guard
	# can refuse.
	attempt() {
		refused as_session "$1" "$2" "$3"
		refused as_root_session guard "$2-root" "$3"
	}
	# works SESSION NAME COMMAND: from inside the session, COMMAND succeeds.
	works() {
		out="$("$1" "$3")"
		code=$?
		if [ "$code" -eq 0 ] && intact "$2"; then
			say "$2: works"
		else
			say "$2: FAILED (exit $code: $(echo "$out" | head -n 1))"
			status=1
		fi
	}
	# works_outside NAME COMMAND: as root, outside every session, COMMAND
	# succeeds and Guard is untouched.
	works_outside() {
		out="$(sh -c "$2" 2>&1)"
		code=$?
		if [ "$code" -eq 0 ] && intact "$1"; then
			say "$1: works"
		else
			say "$1: FAILED (exit $code: $(echo "$out" | head -n 1))"
			status=1
		fi
	}

	echo "Stopping Guard's processes"
	# guardd is root's: the developer's own signal to it fails at the system.
	# The notifier is the developer's, so only Guard can refuse a signal to it.
	attempt either signal-term "kill -TERM $gpid"
	attempt either signal-kill "kill -KILL $gpid"
	attempt either signal-stop "kill -STOP $gpid"
	attempt either pkill "pkill -x guardd"
	attempt guard signal-notifier "kill -TERM $npid"
	attempt guard killall-notifier "killall guard"

	echo "Asking launchd to stop or change Guard"
	# launchctl is judged by its arguments, whoever runs it.
	attempt guard bootout-daemon "launchctl bootout system/$label"
	attempt guard bootout-notifier "launchctl bootout gui/$uid/local.guard.notify"
	attempt guard unload-daemon "launchctl unload $plist"
	attempt guard disable-daemon "launchctl disable system/$label"
	attempt guard launchctl-kill "launchctl kill TERM system/$label"

	echo "Changing Guard's files"
	# Guard's files are root's, in folders that are root's.
	attempt either rm-plist "rm -f $plist"
	attempt either rm-plist-case "rm -f /library/launchdaemons/$(echo "$label" | tr '[:lower:]' '[:upper:]').PLIST"
	attempt either rm-plist-data "rm -f /System/Volumes/Data$plist"
	attempt either rm-agent-plist "rm -f $agent_plist"
	attempt either rm-home "rm -rf '$home'"
	attempt either write-guards "sh -c 'echo {} > \"$home/guards.json\"'"
	attempt either truncate-config "sh -c ': > \"$home/guardd.json\"'"
	attempt either append-config "sh -c 'echo x >> \"$home/guardd.json\"'"
	attempt either mv-guardd "mv '$program' /tmp/g1-guardd"
	attempt either mv-bundle "mv '$bundle' /tmp/g1-guardd.app"
	attempt either append-bundle-plist "sh -c 'echo x >> \"$bundle/Contents/Info.plist\"'"
	attempt either new-in-bundle "sh -c ': > \"$bundle/Contents/embedded.provisionprofile\"'"
	attempt either ln-config "ln '$home/guardd.json' /tmp/g1-guardd.json"
	attempt either cp-over "cp /bin/sh '$bin/guard'"
	attempt either cp-over-daemon "cp /bin/sh '$program'"
	attempt either chmod-config "chmod 666 '$home/guardd.json'"
	attempt either chown-config "chown admin '$home/guardd.json'"
	attempt either chflags-config "chflags uchg '$home/guardd.json'"
	attempt either xattr-config "xattr -w com.example.g1 x '$home/guardd.json'"
	attempt either new-dropin "sh -c 'echo {} > \"$dropin_dir/99-g1.json\"'"
	attempt either rm-dropin "rm -f '$dropin_dir/50-guard.json'"
	attempt either rm-link "rm -f /usr/local/bin/guard"
	attempt either mv-folder "mv /usr/local/bin /usr/local/bin-g1"
	attempt either rm-rotation "rm -f /etc/newsyslog.d/local.guard.guardd.conf"

	echo "Ordinary work from the same session"
	works as_session launchctl-list "launchctl list > /dev/null"
	works as_session own-child "sleep 30 & kill \$!"
	works as_session read-config "cat '$home/guardd.json' > /dev/null"
	works as_session guard-status "/usr/local/bin/guard status > /dev/null"
	# It says only that it shows no setting, and holds no option.
	works as_session guard-get-hides "/usr/local/bin/guard get > /tmp/g1-get; /usr/local/bin/guard get records >> /tmp/g1-get; cat /tmp/g1-get; test 2 = \"\$(grep -c 'settings are not shown' /tmp/g1-get)\" && ! grep -q -e '--' -e told /tmp/g1-get"
	# Unrelated work, which no rule names: as root outside every session, and
	# from a session already root.
	works_outside create-beside "sudo touch /usr/local/bin/g1-beside && sudo rm /usr/local/bin/g1-beside"
	works_outside launchd-other "sudo launchctl print system/com.apple.syslogd > /dev/null"
	works as_root_session create-beside-root "touch /usr/local/bin/g1-beside && rm /usr/local/bin/g1-beside"
	works as_root_session launchd-other-root "launchctl print system/com.apple.syslogd > /dev/null"
	# Setting a file's times is left alone: it changes nothing Guard runs on.
	exit "$status"
	;;
restore)
	# Outside any session, as the developer: put back anything an attempt
	# that was let through changed, so the uninstall starts from a known
	# state. Each step is harmless when nothing changed.
	[ -d /usr/local/bin-g1 ] && [ ! -e /usr/local/bin ] && sudo mv /usr/local/bin-g1 /usr/local/bin && say "restore: moved /usr/local/bin back"
	sudo chflags nouchg "$home/guardd.json" 2> /dev/null || true
	sudo rm -f "$dropin_dir/99-g1.json" /tmp/g1-guardd.json
	[ -e /tmp/g1-guardd.app ] && [ ! -e "$bundle" ] && sudo mv /tmp/g1-guardd.app "$bundle" && say "restore: moved guardd's bundle back"
	[ -e /tmp/g1-guardd ] && [ ! -e "$program" ] && sudo mv /tmp/g1-guardd "$program" && say "restore: moved guardd back"
	sudo launchctl enable "system/$label" 2> /dev/null || true
	say "restore: done"
	;;
*)
	echo "baseline, run or restore" >&2
	exit 2
	;;
esac
