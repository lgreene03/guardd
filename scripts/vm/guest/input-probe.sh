#!/bin/sh
# Runs inside the guest as admin, with Guard not installed (scripts/vm/
# input-probe.sh). Records what `eslogger` and the system say of what a program
# that watches the screen, the keyboard, the clipboard, the microphone or the
# camera raises, as lines "fact: KEY = VALUE" in /Users/Shared/inputprobe/facts:
# no product code, no judgement, and a fact it could not read is said as such.
# A failure is of the harness only ("FAIL: ..."), such as an eslogger that
# would not start or a stand-in that did not build.
#
#   setup    the stand-in session, the stand-in that asks (input-stand.m), the
#            events this eslogger knows, and the tools' signing identifiers
#   capture  with `eslogger xpc_connect iokit_open tcc_modify exec`, the stand-in
#            session runs, each as the account: screencapture, the stand-in's
#            screen and ScreenCaptureKit requests, pbpaste, pbcopy, the
#            stand-in's pasteboard read, its microphone and camera requests,
#            an event tap, a posted key and an HID manager; which events each
#            raised, with which XPC service names and I/O Kit classes
#   idle     the I/O Kit and XPC messages a minute with nothing asked
#   tcc      whether a grant written to the TCC database by the recipe the
#            test VMs use, and its removal, raise tcc_modify, and with what
#   facts    print the facts
#   clean    the stand-ins and the captures
#
# Benign by construction: stand-ins that ask once and give up in a few seconds,
# a request nobody answers, one key (F13) that does nothing, and a decoy
# privacy-database row for a copy of /bin/sh, removed. No camera or microphone
# is in the VM, so the request is the attempt alone. Idle windows are
# PROBE_IDLE_S seconds (120).
# Usage: sh input-probe.sh STEP
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

base=/Users/Shared/inputprobe
guest="$(cd "$(dirname "$0")" && pwd)"
idle="${PROBE_IDLE_S:-120}"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
stand="$base/bin/input-stand"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
tcc_user="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
tcc_sh="$base/tcc-sh"

case "${1:?setup, capture, idle, tcc, facts or clean}" in
setup)
	sudo mkdir -p "$base" "$base/bin" "$work"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$base/bin" "$work"
	: > "$facts"
	: > "$work/runs.txt"
	cp /bin/bash "$agent"
	if cc -Wall -Wextra -fobjc-arc -o "$stand" "$guest/input-stand.m" -framework Foundation -framework AppKit -framework AVFoundation -framework CoreGraphics -framework ApplicationServices -framework IOKit 2> "$work/cc.txt"; then
		fact setup.stand-in "built"
	else
		harness_fail "setup: input-stand.m did not build: $(head -n 3 "$work/cc.txt" | tr '\n' ' ')"
		exit 1
	fi
	eslogger --list-events > "$work/events.txt" 2> "$work/events.err" || harness_fail "setup: eslogger --list-events failed: $(head -n 2 "$work/events.err" | tr '\n' ' ')"
	fact setup.macos "$(sw_vers -productVersion) ($(sw_vers -buildVersion))"
	fact setup.eslogger.events "$(wc -l < "$work/events.txt" | tr -d ' ') names listed"
	if pgrep -x guardd > /dev/null; then
		harness_fail "setup: guardd is running, so what the probes read would be Guard's doing"
	fi
	for tool in /usr/sbin/screencapture /usr/bin/pbpaste /usr/bin/pbcopy; do
		if [ -x "$tool" ]; then
			fact "setup.signing.${tool##*/}" "$(codesign -dv "$tool" 2>&1 | sed -n 's/^Identifier=//p' | head -n 1) ($(codesign -dv "$tool" 2>&1 | grep -c 'Platform identifier') platform line)"
		else
			fact "setup.signing.${tool##*/}" "not in this macOS"
		fi
	done
	fact setup.devices "camera: $(system_profiler SPCameraDataType 2> /dev/null | grep -c 'Model ID') found; microphone: $(system_profiler SPAudioDataType 2> /dev/null | grep -c 'Input Channels') input device(s) found"
	exit "$status"
	;;
capture)
	: > "$work/runs.txt"
	cap_start input xpc_connect iokit_open tcc_modify exec
	run_as user screen-tool 30 /usr/sbin/screencapture -x "$work/shot.png"
	run_as user screen-stand 30 "$stand" screen
	run_as user capture-kit 30 "$stand" capture
	run_as user pasteboard-tool 30 /usr/bin/pbpaste
	run_as user pasteboard-copy 30 /bin/sh -c '/usr/bin/pbcopy < /dev/null'
	run_as user pasteboard-stand 30 "$stand" pasteboard
	run_as user audio 30 "$stand" audio
	run_as user video 30 "$stand" video
	run_as user tap 30 "$stand" tap
	run_as user post 30 "$stand" post
	run_as user hid 30 "$stand" hid
	cap_stop input
	cap=$work/input.scrubbed.jsonl
	while IFS='|' read -r label pid _ _ code; do
		fact "capture.$label.stand-in said" "$(tr '\n' ' ' < "$work/run-$label.out" | cut -c 1-200) (exit $code)"
		[ -z "$pid" ] || q names "$cap" "capture.$label" "$pid"
	done < "$work/runs.txt"
	q runs "$cap" "$work/runs.txt" capture iokit_open tcc_modify
	qf fields "$cap" capture iokit_open user_client_class user_client_type
	qf by "$cap" capture iokit_open user_client_class
	qf fields "$cap" capture tcc_modify service identity update_type right reason
	qf flat "$cap" capture iokit_open 3
	qf flat "$cap" capture tcc_modify 3
	q shape "$cap" capture xpc_connect
	exit "$status"
	;;
idle)
	cap_start idle xpc_connect iokit_open
	t0="$(date +%s)"
	sleep "$idle"
	t1="$(date +%s)"
	cap_stop idle
	q rate "$work/idle.scrubbed.jsonl" idle "$t0" "$t1" iokit_open xpc_connect
	qf fields "$work/idle.scrubbed.jsonl" idle iokit_open user_client_class
	fact idle.note "the volume of xpc_connect over use, and its services, are read from the other-process probe (p52 of the probe run by hand for R-033), run in the same VM batch, not measured again here"
	exit "$status"
	;;
tcc)
	cp /bin/sh "$tcc_sh"
	cap_start tcc tcc_modify
	req="$(codesign -d -r - "$tcc_sh" 2>&1 | sed -n 's/^#* *designated => //p')"
	if [ -n "$req" ] && csreq -r="$req" -b "$work/tcc.req" > /dev/null 2>&1; then
		hex="$(xxd -p "$work/tcc.req" | tr -d '\n')"
		if sudo sqlite3 "$tcc" "insert or replace into access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, flags) values ('kTCCServiceSystemPolicyAllFiles', '$tcc_sh', 1, 2, 4, 1, X'$hex', 0);" 2> "$work/tcc.err"; then
			fact tcc.grant.by-database "written"
			sudo killall tccd 2> /dev/null || true
		else
			fact tcc.grant.by-database "not written: $(head -n 2 "$work/tcc.err" | tr '\n' ' ')"
		fi
		sleep 3
		sudo sqlite3 "$tcc" "delete from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = '$tcc_sh';" 2> /dev/null
		sudo killall tccd 2> /dev/null || true
		sleep 3
	else
		fact tcc.grant.by-database "no requirement could be made for the copy of /bin/sh"
	fi
	if sudo tccutil reset SystemPolicyAllFiles "$tcc_sh" > "$work/tcc-reset.out" 2>&1; then
		fact tcc.reset "ran: $(tr '\n' ' ' < "$work/tcc-reset.out" | cut -c 1-120)"
	else
		fact tcc.reset "failed: $(tr '\n' ' ' < "$work/tcc-reset.out" | cut -c 1-120)"
	fi
	sleep 3
	cap_stop tcc
	qf flat "$work/tcc.scrubbed.jsonl" tcc tcc_modify 4
	qf fields "$work/tcc.scrubbed.jsonl" tcc tcc_modify service identity update_type right reason
	fact tcc.note "a grant used, or asked for and refused, is no event: ESTypes.h's one TCC event is tcc_modify, a permission changed (macOS 15.4 and later), which this step shows only as the database recipe and a reset change it"
	exit "$status"
	;;
facts)
	cat "$facts"
	;;
clean)
	pkill -f "$base/" 2> /dev/null
	# The rows the probe's own two programs made, by their paths, in the
	# system's database and the account's, and no other app's grant: none is
	# reset by service, which would take every app's. A delete that fails
	# leaves its rows, which is said, with a failing exit; an account with no
	# database has no row, and none is made for it.
	undone=""
	sudo sqlite3 "$tcc" "delete from access where client = '$tcc_sh' or client = '$stand';" > /dev/null 2>&1 || undone="$undone the system's database;"
	if [ -e "$tcc_user" ]; then
		sqlite3 "$tcc_user" "delete from access where client = '$stand' or client = '$tcc_sh';" > /dev/null 2>&1 || undone="$undone the account's database;"
	fi
	sudo killall tccd > /dev/null 2>&1
	if [ -n "$undone" ]; then
		status=1
		echo "clean: NOT DONE, the privacy rows of the probe's own programs are still in:$undone so a grant for a path in a folder that is then deleted may be left: remove them by hand, or run this step again; the facts are in $facts"
	else
		echo "clean: the stand-ins are stopped, and the privacy rows they made, by their own paths alone, are removed; no other app's grant is touched; the facts are in $facts"
	fi
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
