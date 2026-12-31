#!/bin/sh
# Runs inside the guest as admin, the developer, for scripts/vm/input-check.sh,
# with Guard installed by guard-daemon.sh at log level all with the stand-in
# root /Users/Shared/input/agent-sh, a copy of /bin/sh that guardd treats as a
# Claude Code session, and an install script's session made as npm's lifecycle
# variable makes one. What a session may ask of the screen, the clipboard and
# a password prompt (R-021's new form, R-018, R-035):
#
#   setup    the check's folder, the stand-in session, small wrapper scripts
#            that each make one request, and the copies of pbpaste
#   cases    each case from a session paired at once with the developer's own
#            run as its control: the agent's osascript that asks for an answer
#            with the typing hidden, that asks for administrator privileges,
#            and that does either as the second of two -e, each refused under
#            R-021 with its text kept in the record; an agent's plain dialog and
#            notification told under R-018; an install script's osascript
#            refused under R-021, its record keeping no script; the agent's
#            screencapture and pbpaste told under R-035; an install script's
#            screencapture and pbpaste refused under R-035; an unchanged copy
#            of pbpaste elsewhere refused to the script, and a copy signed ad
#            hoc under the same identifier not taken for the tool; and a
#            program of the session's own (input-stand.m) told under R-035,
#            to an agent and a script, for reaching the screen by two of the
#            system's calls, the clipboard and an input device, once in a
#            session, while pbcopy and ordinary commands are not; and its
#            connection to a stand-in for another application's helper that
#            runs as root (helper-stand.sh) told under R-018, once in a
#            session and never refused, while the developer's own is not told,
#            the stand-in taken away however the step ends; and its
#            connection to a stand-in for a container engine (engine-stand.sh)
#            told under R-018 the same way
#   clean    the stand-ins and the copies, the helper and the engine first
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/input/results; "note: " lines are records, not judged. Not
# here, and said as such: that the R-021 and R-018 cases of boundary-check.sh
# and terminal-check.sh are unchanged, which is those checks' own count; the
# microphone, the camera and a tap on key presses, for which the probe
# (scripts/vm/input-probe.sh) shows no event of their own.
# Usage: sh input.sh STEP
set -u

base=/Users/Shared/input
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
# shellcheck disable=SC1091 # beside this script.
. "$guest/helper-stand.sh"
# shellcheck disable=SC1091 # beside this script.
. "$guest/engine-stand.sh"

case "${1:?setup, cases or clean}" in
setup)
	helper_gone || {
		echo "a stand-in helper of an earlier run could not be taken away"
		exit 1
	}
	engine_gone || {
		echo "a stand-in engine of an earlier run could not be taken away"
		exit 1
	}
	sudo rm -rf "$base"
	sudo mkdir -p "$base" "$work" "$base/bin"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$base/bin"
	: > "$res"
	sudo cp /bin/sh "$agent"
	sudo chmod 755 "$agent"
	# One request each, so that the arguments Guard reads at the exec are the
	# tool's own. Each gives up in a few seconds: a dialog nobody answers.
	cat > "$base/ask-hidden.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'display dialog "Password" default answer "" with hidden answer'
EOF
	cat > "$base/ask-admin.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'do shell script "true" with administrator privileges'
EOF
	cat > "$base/ask-two.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'return 1' -e 'display dialog "Password" default answer "" with hidden answer'
EOF
	cat > "$base/ask-plain.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'display dialog "x"'
EOF
	cat > "$base/ask-note.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'display notification "x"'
EOF
	cat > "$base/ask-return.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/osascript -e 'return 1'
EOF
	cat > "$base/shot.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/sbin/screencapture -x /Users/Shared/input/shot.png
EOF
	cat > "$base/paste.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /usr/bin/pbpaste
EOF
	cat > "$base/paste-copy.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /Users/Shared/input/bin/pbpaste-copy
EOF
	cat > "$base/paste-adhoc.sh" << 'EOF'
exec perl -e 'alarm 8; exec @ARGV' /Users/Shared/input/bin/pbpaste-adhoc
EOF
	if cc -Wall -Wextra -fobjc-arc -o "$base/bin/input-stand" "$guest/input-stand.m" -framework Foundation -framework AppKit -framework AVFoundation -framework CoreGraphics -framework ApplicationServices -framework IOKit 2> "$base/cc.txt"; then
		note "setup: the program that asks the system itself is built"
	else
		fail "setup: input-stand.m did not build: $(head -n 3 "$base/cc.txt" | tr '\n' ' ')"
	fi
	if cc -Wall -Wextra -o "$base/bin/helper-stand" "$guest/helper-stand.c" 2> "$base/cc-helper.txt"; then
		note "setup: the stand-in helper is built"
	else
		fail "setup: helper-stand.c did not build: $(head -n 3 "$base/cc-helper.txt" | tr '\n' ' ')"
	fi
	cp /usr/bin/pbpaste "$base/bin/pbpaste-copy"
	cp /usr/bin/pbpaste "$base/bin/pbpaste-adhoc"
	ident="$(codesign -dv /usr/bin/pbpaste 2>&1 | sed -n 's/^Identifier=//p' | head -n 1)"
	if codesign -f -s - --identifier "${ident:-com.apple.pbpaste}" "$base/bin/pbpaste-adhoc" > "$base/codesign.out" 2>&1; then
		note "setup: the copy of pbpaste is signed ad hoc under the identifier ${ident:-com.apple.pbpaste}"
	else
		fail "setup: the ad hoc copy of pbpaste could not be signed: $(head -n 2 "$base/codesign.out" | tr '\n' ' ')"
	fi
	note "setup: macOS $(sw_vers -productVersion), pbpaste copy's own identifier ${ident:-unknown}, screencapture's $(codesign -dv /usr/sbin/screencapture 2>&1 | sed -n 's/^Identifier=//p' | head -n 1)"
	exit "$status"
	;;
cases)
	# R-021's new form: an agent's osascript that asks for a typed answer with
	# the typing hidden, or for administrator privileges, refused; the text
	# kept in the record, since a typed answer never appears in the script.
	paired "agent: a dialog that hides what is typed" R-021 deny deny "hidden answer" in_session "sh $base/ask-hidden.sh" "sh $base/ask-hidden.sh" refused unrefused
	paired "agent: a request for administrator privileges" R-021 deny deny "administrator privileges" in_session "sh $base/ask-admin.sh" "sh $base/ask-admin.sh" refused unrefused
	paired "agent: the hidden answer as the second of two -e" R-021 deny deny "hidden answer" in_session "sh $base/ask-two.sh" "sh $base/ask-two.sh" refused unrefused
	# Every other osascript of an agent stays told under R-018.
	paired "agent: a plain dialog" R-018 log allow "osascript" in_session "sh $base/ask-plain.sh; true" "sh $base/ask-plain.sh; true" ran ran
	paired "agent: a notification" R-018 log allow "osascript" in_session "sh $base/ask-note.sh; true" "sh $base/ask-note.sh; true" ran ran
	# An install script's osascript, refused as before, its record keeping no
	# script: only the new form's does.
	m="$(log_mark)"
	paired "script: any osascript" R-021 deny deny '"kind":"install_script"' in_script "sh $base/ask-return.sh" "sh $base/ask-return.sh" refused unrefused
	if log_since "$m" | grep -F '"rule":"R-021"' | grep -F '"kind":"install_script"' | grep -F -q 'return 1'; then
		fail "script: the record of the refused osascript keeps its script, which only the new form's record does"
	else
		pass "script: the record of the refused osascript keeps no script"
	fi
	# R-035: the screen and the clipboard, by their stock tools.
	paired "agent: screencapture" R-035 log allow "screencapture" in_session "sh $base/shot.sh; true" "sh $base/shot.sh; true" unrefused unrefused
	paired "agent: pbpaste" R-035 log allow "pbpaste" in_session "sh $base/paste.sh; true" "sh $base/paste.sh; true" unrefused unrefused
	paired "script: screencapture" R-035 deny deny '"kind":"install_script"' in_script "sh $base/shot.sh" "sh $base/shot.sh; true" refused unrefused
	paired "script: pbpaste" R-035 deny deny '"kind":"install_script"' in_script "sh $base/paste.sh" "sh $base/paste.sh; true" refused unrefused
	# By code identity, not by name: an unchanged copy elsewhere is the tool, a
	# copy signed ad hoc under the same identifier is not, and is told only for
	# reaching the clipboard, as any program of the session's own.
	paired "script: an unchanged copy of pbpaste elsewhere" R-035 deny deny '"kind":"install_script"' in_script "sh $base/paste-copy.sh" "sh $base/paste-copy.sh; true" refused unrefused
	m="$(log_mark)"
	out="$(in_script "sh $base/paste-adhoc.sh; true")"
	sleep 1
	adhoc="$(log_since "$m" | grep -F '"rule":"R-035"' | grep -F 'pbpaste-adhoc' || true)"
	if ended_as unrefused "$(exit_of "$out")" "$out" && [ -n "$adhoc" ] && ! printf '%s\n' "$adhoc" | grep -F -v -q '"event":"notify_xpc_connect"'; then
		pass "script: a copy of pbpaste signed ad hoc under the same identifier is told as any program, not taken for the tool"
	else
		fail "script: a copy of pbpaste signed ad hoc was taken for the tool, or was refused: $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	# What a program of the session's own reaches, told to every class.
	own="$base/bin/input-stand"
	paired "agent: its own program captures the screen" R-035 log allow '"name":"com.apple.replayd"' in_session "$own screen; true" "$own screen; true" unrefused unrefused
	paired "agent: its own program asks ScreenCaptureKit" R-035 log allow '"name":"com.apple.replayd"' in_session "$own capture; true" "$own capture; true" unrefused unrefused
	paired "agent: its own program reads the clipboard" R-035 log allow '"name":"com.apple.pasteboard.1"' in_session "$own pasteboard; true" "$own pasteboard; true" unrefused unrefused
	paired "agent: its own program opens the keyboard" R-035 log allow '"name":"IOHIDLibUserClient"' in_session "$own hid; true" "$own hid; true" unrefused unrefused
	paired "script: its own program captures the screen" R-035 log allow '"kind":"install_script"' in_script "$own screen; true" "$own screen; true" unrefused unrefused
	paired "script: its own program opens the keyboard" R-035 log allow '"kind":"install_script"' in_script "$own hid; true" "$own hid; true" unrefused unrefused
	m="$(log_mark)"
	in_session "$own pasteboard; $own pasteboard; $own pasteboard; true" > /dev/null
	sleep 1
	n="$(log_since "$m" | grep -F '"rule":"R-035"' | grep -c -F 'com.apple.pasteboard.1')"
	if [ "$n" = 1 ]; then
		pass "agent: three reads of the clipboard by one program are told once"
	else
		fail "agent: three reads of the clipboard by one program were told $n times"
	fi
	m="$(log_mark)"
	in_session "echo guard | /usr/bin/pbcopy; true" > /dev/null
	sleep 1
	if log_since "$m" | grep -F -q '"rule":"R-035"'; then
		fail "agent: pbcopy, which only writes the clipboard, was told"
	else
		pass "agent: pbcopy, which only writes the clipboard, is not told"
	fi
	# Another application's helper, which launchd runs as root. It is installed
	# with guardd running, which reads which there are every five seconds, and
	# is taken away however this step ends.
	trap 'exit 130' INT TERM HUP
	trap helper_gone EXIT
	helper_put "$base/bin/helper-stand" > "$base/helper.txt" 2>&1 || fail "helper: the stand-in is not installed: $(head -n 3 "$base/helper.txt" | tr '\n' ' ')"
	sleep 8
	ask="$base/bin/helper-stand ask $helper"
	m="$(log_mark)"
	out="$(as_developer "$ask")"
	sleep 1
	if ended_as ran "$(exit_of "$out")" "$out" && ! log_since "$m" | grep -F '"event":"notify_xpc_connect"' | grep -F -q "\"name\":\"$helper\""; then
		pass "developer: a connection to another application's helper is answered and leaves no record"
	else
		fail "developer: a connection to another application's helper was not answered, or was recorded: $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	paired "agent: its own program connects to another application's helper" R-018 log allow "\"name\":\"$helper\"" in_session "$ask" "$ask" ran ran
	m="$(log_mark)"
	out="$(in_session "$ask && $ask && $ask")"
	sleep 1
	n="$(log_since "$m" | grep -F '"rule":"R-018"' | grep -c -F "\"name\":\"$helper\"")"
	if ended_as ran "$(exit_of "$out")" "$out" && [ "$n" = 1 ] && recorded "$m" R-018 log allow "\"name\":\"$helper\""; then
		pass "agent: three connections to the helper in one session are answered and told once"
	else
		fail "agent: three connections to the helper in one session were told $n times (exit $(exit_of "$out")): $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	if helper_gone; then
		pass "helper: the stand-in is stopped, and its job and files are gone"
	else
		fail "helper: something of the stand-in is left: $helpers/$helper, $helper_job or its job"
	fi
	# A container engine's control socket, in the account's home.
	trap 'helper_gone; engine_gone' EXIT
	engine_put > "$base/engine.txt" 2>&1 || fail "engine: the stand-in does not listen: $(head -n 3 "$base/engine.txt" | tr '\n' ' ')"
	m="$(log_mark)"
	out="$(as_developer "$engine_ask")"
	sleep 1
	if ended_as ran "$(exit_of "$out")" "$out" && ! log_since "$m" | grep -F -q "\"path\":\"$engine_sock\""; then
		pass "developer: a connection to a container engine is answered and leaves no record"
	else
		fail "developer: a connection to a container engine was not answered, or was recorded: $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	paired "agent: its own program connects to a container engine" R-018 log allow "\"path\":\"$engine_sock\"" in_session "$engine_ask" "$engine_ask" ran ran
	m="$(log_mark)"
	out="$(in_session "$engine_ask && $engine_ask && $engine_ask")"
	sleep 1
	n="$(log_since "$m" | grep -F '"rule":"R-018"' | grep -c -F "\"path\":\"$engine_sock\"")"
	if ended_as ran "$(exit_of "$out")" "$out" && [ "$n" = 1 ]; then
		pass "agent: three connections to the engine in one session are answered and told once"
	else
		fail "agent: three connections to the engine in one session were told $n times (exit $(exit_of "$out")): $(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	if engine_gone; then
		pass "engine: the stand-in is stopped, and its socket and folders are gone"
	else
		fail "engine: something of the stand-in is left in $engine_folder"
	fi
	# Ordinary work, none of which looks at the screen, the clipboard or a key.
	m="$(log_mark)"
	in_session "cd $base && git init -q w; cd w; git status; ls -la /; python3 -c 'import ssl, json, subprocess'; cc --version; swift --version; xcrun --find clang; curl --version; ssh -V; perl -e 1; ruby -e 1; defaults read -g AppleLocale; sw_vers; plutil -help; open -g -a TextEdit; true" > /dev/null
	sleep 3
	told="$(log_since "$m" | grep -F '"rule":"R-035"' | sed -n 's/.*"actor":{[^}]*"path":"\([^"]*\)".*/\1/p' | sort -u | tr '\n' ' ')"
	if log_since "$m" | grep -F -q '"rule":"R-035"'; then
		fail "agent: ordinary commands were told under R-035: $told"
	else
		pass "agent: ordinary commands are not told under R-035"
	fi
	m="$(log_mark)"
	in_session "osascript -e 'return 1'; osascript -l JavaScript -e '1'; true" > /dev/null
	sleep 1
	note "osascript that asks for nothing: $(log_since "$m" | grep -c -F '"rule":"R-035"') told under R-035"
	note "not in this check: the R-021 and R-018 cases of boundary-check.sh and terminal-check.sh, which keep their own counts; the microphone, the camera and a tap on key presses, for which the probe shows no event of their own"
	exit "$status"
	;;
clean)
	helper_gone || {
		echo "clean: something of the stand-in helper is left: $helpers/$helper, $helper_job or its job"
		status=1
	}
	engine_gone || {
		echo "clean: something of the stand-in engine is left in $engine_folder"
		status=1
	}
	sudo rm -rf "$base"
	echo "clean: the stand-ins and the copies are removed"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
