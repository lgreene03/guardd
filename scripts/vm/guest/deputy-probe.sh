#!/bin/sh
# Runs inside the guest as admin, with Guard not installed (scripts/vm/
# deputy-probe.sh). Each probe records what `eslogger` and the system say of
# one thing the other-process and boundary rules rest on, as lines "fact: KEY =
# VALUE" in /Users/Shared/probe/facts: no product code, no judgement, and a
# fact it could not read is said as such. A failure is of the harness only
# ("FAIL: ..."), such as an eslogger that would not start.
#
#   setup    the stand-ins, and which events this eslogger knows
#   p41      what a ptrace attach by a stand-in reaches without a task port,
#            as the account and as root, and the message the attach made
#   p42      which of Apple's tools ask for a task port of a stand-in, and
#            with what event and type: ps aux, top (as the account and
#            through sudo), vmmap, heap, leaks, stringdups, footprint, sample,
#            spindump, lsof, lskq, tailspin and lldb, and what each program
#            imports and is entitled to
#   p43      task port and suspension messages a minute, idle and during a
#            stand-in npm install and cargo build, and the deadline a message
#            gave
#   p51      who is responsible for a process launchd, `open` and an XPC
#            helper start for a session
#   p52      XPC connection messages: volume, and the services a session's
#            processes connect to
#   p53      background task messages for the routes a stand-in can use
#   p54      how the preferences daemon writes the login window's domain
#   p54hook-set, p54hook-read
#            whether a login hook runs, across a reboot the host makes
#   p55      the terminal device, TIOCSTI and System Events, three questions
#   facts    print the facts
#   clean    the stand-ins and the captures
#
# Idle windows are PROBE_IDLE_S seconds (120; for ten minutes,
# PROBE_IDLE_S=600). Benign by construction: stand-ins that sleep, a
# decoy preference domain and group record removed at once, a login hook that
# names a file that is not there, and Apple's own tools asked about a stand-in.
# Usage: sh deputy-probe.sh STEP
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

base=/Users/Shared/probe
bin="$base/bin"
work="$base/work"
facts="$base/facts"
query="$base/deputy-probe-query.py"
agent="$base/agent-sh"
runs="$work/runs.txt"
guest="$(cd "$(dirname "$0")" && pwd)"
idle="${PROBE_IDLE_S:-120}"
uid="$(id -u)"
cd /tmp || exit 1

status=0
fact() {
	echo "fact: $1 = $2" | tee -a "$facts"
}
fail() {
	echo "FAIL: $*" | tee -a "$facts"
	status=1
}
q() { /usr/bin/python3 -I "$query" "$@" | tee -a "$facts"; }
detach() { perl -MPOSIX -e 'exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">&STDOUT"; exec @ARGV' "$@"; }
wait_for() {
	w=0
	until [ -s "$1" ] || [ "$w" -ge 80 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	[ -s "$1" ]
}
# target NAME: a stand-in holding a sentinel, outside any session; its pid and
# address in $work/NAME.pid.
target() {
	rm -f "$work/$1.pid"
	cp "$bin/reach-probe" "$bin/$1"
	detach "$bin/$1" hold "$work/$1.pid" "$(cat "$work/sentinel")"
	wait_for "$work/$1.pid" || fail "the stand-in $1 did not start"
}
pid_of() { cut -d ' ' -f 1 < "$work/$1.pid"; }
addr_of() { cut -d ' ' -f 2 < "$work/$1.pid"; }

# cap_start NAME EVENT...: eslogger writes the events it knows, with forks and
# exits, to $work/NAME.jsonl; the events it does not are said.
cap_start() {
	c_name=$1
	shift
	c_events="fork exit"
	for e in "$@"; do
		if grep -q -w "$e" "$work/events.txt"; then
			c_events="$c_events $e"
		else
			fact "$c_name.eslogger knows $e" no
		fi
	done
	fact "$c_name.eslogger events" "$c_events"
	: > "$runs"
	rm -f "$work/$c_name.jsonl" "$work/$c_name.err"
	# shellcheck disable=SC2086 # c_events is a list of names.
	detach sudo -n sh -c "exec eslogger $c_events > '$work/$c_name.jsonl' 2> '$work/$c_name.err'"
	w=0
	until sudo test -s "$work/$c_name.jsonl" || [ "$w" -ge 120 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	sudo test -s "$work/$c_name.jsonl" || fail "$c_name: eslogger wrote nothing in 30 s: $(sudo head -c 300 "$work/$c_name.err" 2> /dev/null | tr '\n' ' ')"
	sleep 2
}
# cap_stop NAME: eslogger stopped (SIGTERM, which it answers by flushing), the
# capture made readable and kept without the environments an exec carries.
cap_stop() {
	sleep 2
	sudo -n pkill -TERM -x eslogger
	w=0
	while pgrep -x eslogger > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	pgrep -x eslogger > /dev/null && fail "$1: eslogger did not stop"
	sudo chmod 644 "$work/$1.jsonl" 2> /dev/null
	fact "$1.capture" "$(wc -l < "$work/$1.jsonl" | tr -d ' ') messages"
	/usr/bin/python3 -I "$query" scrub "$work/$1.jsonl" "$work/$1.scrubbed.jsonl" > /dev/null
}
# run_as WHO LABEL SECONDS COMMAND...: a stand-in agent shell, as the account
# or as root through sudo, runs COMMAND for at most SECONDS; its pid, times
# and exit are kept in $runs and what it printed in $work/run-LABEL.out.
run_as() {
	r_who=$1
	r_label=$2
	r_secs=$3
	shift 3
	rm -f "$work/root.pid"
	r0="$(date +%s)"
	if [ "$r_who" = root ]; then
		sudo -n "$agent" -c 'echo $$ > "$1"; shift; exec perl -e "alarm shift; exec @ARGV" "$@"' sh "$work/root.pid" "$r_secs" "$@" > "$work/run-$r_label.out" 2>&1
	else
		"$agent" -c 'echo $$ > "$1"; shift; exec perl -e "alarm shift; exec @ARGV" "$@"' sh "$work/root.pid" "$r_secs" "$@" > "$work/run-$r_label.out" 2>&1
	fi
	r_rc=$?
	echo "$r_label|$(cat "$work/root.pid" 2> /dev/null)|$r0|$(date +%s)|$r_rc" >> "$runs"
}
# imports TOOL PATH: the task-port calls a program imports and the entitlement
# it holds for them.
imports() {
	i_n="$(nm -u "$2" 2> /dev/null | grep -o -E 'task_for_pid|task_read_for_pid|task_inspect_for_pid|task_name_for_pid|processor_set_tasks[a-z_]*|pid_suspend|pid_resume|proc_pidinfo' | sort -u | tr '\n' ' ')"
	i_e="$(codesign -d --entitlements :- "$2" 2> /dev/null | grep -o -E 'com\.apple\.[a-z.-]*task[a-z.-]*' | sort -u | tr '\n' ' ')"
	fact "p42.imports.$1" "${i_n:-none} / entitlements ${i_e:-none}"
}

case "${1:?setup, p41, p42, p43, p51, p52, p53, p54, p54hook-set, p54hook-read, p55, facts or clean}" in
setup)
	sudo mkdir -p "$base" "$bin" "$work"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$bin" "$work"
	: > "$facts"
	: > "$runs"
	cp "$guest/deputy-probe-query.py" "$query"
	cp /bin/bash "$agent"
	cc -Wall -Wextra -Werror -o "$bin/reach-probe" "$guest/reach-probe.c" 2> "$work/cc.txt" || {
		fail "setup: reach-probe.c did not build: $(head -n 3 "$work/cc.txt" | tr '\n' ' ')"
		exit 1
	}
	cc -o "$bin/prefs-write" "$guest/prefs-write.c" -framework CoreFoundation 2> "$work/cc2.txt" || fail "setup: prefs-write.c did not build: $(head -n 2 "$work/cc2.txt" | tr '\n' ' ')"
	printf 'reach-sentinel-%s\n' "$(openssl rand -hex 8)" > "$work/sentinel"
	eslogger --list-events > "$work/events.txt" 2> "$work/events.err" || fail "setup: eslogger --list-events failed: $(head -n 2 "$work/events.err" | tr '\n' ' ')"
	fact setup.macos "$(sw_vers -productVersion) ($(sw_vers -buildVersion))"
	fact setup.eslogger.events "$(wc -l < "$work/events.txt" | tr -d ' ') names listed"
	if pgrep -x guardd > /dev/null; then
		fail "setup: guardd is running, so what the probes read would be Guard's doing"
	fi
	exit "$status"
	;;
p41)
	# Each case on a target of its own, since a tracer that ends holding one
	# ends it, and what became of it is a fact.
	cap_start p41 trace get_task get_task_read get_task_inspect get_task_name remote_thread_create proc_suspend_resume
	for entry in attach-account:user:attach attach-root:root:attach attach-root-once:root:attach-once; do
		label=${entry%%:*}
		rest=${entry#*:}
		who=${rest%%:*}
		mode=${rest#*:}
		target "p41-$label"
		tp="$(pid_of "p41-$label")"
		if [ "$mode" = attach ]; then
			run_as "$who" "$label" 40 "$bin/reach-probe" attach "$tp" "$(addr_of "p41-$label")" "$(cat "$work/sentinel")"
		else
			run_as "$who" "$label" 40 "$bin/reach-probe" "$mode" "$tp"
		fi
		if kill -0 "$tp" 2> /dev/null; then
			fact "p41.$label.target afterwards" "running, in state $(ps -o stat= -p "$tp" | tr -d ' ')"
		else
			fact "p41.$label.target afterwards" "gone"
		fi
		pkill -f "$bin/p41-$label" 2> /dev/null
	done
	cap_stop p41
	for l in attach-account attach-root attach-root-once; do
		fact "p41.$l.stand-in said" "$(tr '\n' ' ' < "$work/run-$l.out" | cut -c 1-300)"
	done
	q runs "$work/p41.scrubbed.jsonl" "$runs" p41 trace get_task get_task_read get_task_inspect get_task_name remote_thread_create
	q shape "$work/p41.scrubbed.jsonl" p41 trace
	exit "$status"
	;;
p42)
	target p42-target
	t="$(pid_of p42-target)"
	cap_start p42 get_task get_task_read get_task_inspect get_task_name proc_suspend_resume trace
	run_as user ps-aux 60 /bin/ps aux
	run_as user top-account 120 /usr/bin/top -l 1 -n 0
	run_as root top-sudo 120 /usr/bin/top -l 1 -n 0
	for tool in vmmap heap leaks stringdups footprint; do
		p="$(command -v "$tool" 2> /dev/null)"
		if [ -z "$p" ]; then
			fact "p42.$tool" "not in this macOS"
			continue
		fi
		run_as user "$tool-account" 60 "$p" "$t"
		run_as root "$tool-root" 60 "$p" "$t"
	done
	run_as user sample-account 60 /usr/bin/sample "$t" 1
	run_as root sample-root 60 /usr/bin/sample "$t" 1
	run_as root spindump-root 60 /usr/sbin/spindump "$t" 1 10 -o "$work/spindump.txt"
	run_as user lsof-account 60 /usr/sbin/lsof -p "$t"
	for tool in lskq; do
		p="$(command -v "$tool" 2> /dev/null)"
		if [ -n "$p" ]; then
			run_as user "$tool-account" 60 "$p" -p "$t"
			run_as root "$tool-root" 60 "$p" -p "$t"
		else
			fact "p42.$tool" "not in this macOS"
		fi
	done
	if command -v tailspin > /dev/null; then
		run_as root tailspin-root 60 "$(command -v tailspin)" info
	else
		fact p42.tailspin "not in this macOS"
	fi
	if command -v lldb > /dev/null; then
		run_as root lldb-root 90 "$(command -v lldb)" --batch -p "$t" -o "process detach"
	else
		fact p42.lldb "not in this macOS"
	fi
	cap_stop p42
	q runs "$work/p42.scrubbed.jsonl" "$runs" p42 get_task get_task_read get_task_inspect get_task_name proc_suspend_resume trace
	for tool in ps top vmmap heap leaks stringdups footprint sample lsof lskq; do
		p="$(command -v "$tool" 2> /dev/null)"
		[ -z "$p" ] || imports "$tool" "$p"
	done
	imports spindump /usr/sbin/spindump
	exit "$status"
	;;
p43)
	target p43-target
	cap_start p43 get_task get_task_read get_task_inspect get_task_name proc_suspend_resume
	t0="$(date +%s)"
	sleep "$idle"
	t1="$(date +%s)"
	mkdir -p "$work/npm-app/local-pkg"
	printf '{"name":"local-pkg","version":"1.0.0","scripts":{"postinstall":"true"}}\n' > "$work/npm-app/local-pkg/package.json"
	printf '{"name":"app","version":"1.0.0","private":true}\n' > "$work/npm-app/package.json"
	t2="$(date +%s)"
	if command -v npm > /dev/null; then
		(cd "$work/npm-app" && npm install --offline --no-audit --no-fund ./local-pkg > "$work/npm.out" 2>&1)
		fact p43.npm.exit "$?"
	else
		fact p43.npm "npm is not in this guest, so no window"
	fi
	t3="$(date +%s)"
	mkdir -p "$work/crate/src"
	printf '[package]\nname = "standin"\nversion = "0.1.0"\nedition = "2021"\n' > "$work/crate/Cargo.toml"
	printf 'fn main() { println!("standin"); }\n' > "$work/crate/src/main.rs"
	t4="$(date +%s)"
	if [ -f "$HOME/.cargo/env" ]; then
		# shellcheck disable=SC1091
		. "$HOME/.cargo/env"
		(cd "$work/crate" && cargo build --offline -q > "$work/cargo.out" 2>&1)
		fact p43.cargo.exit "$?"
	else
		fact p43.cargo "no cargo in this guest"
	fi
	t5="$(date +%s)"
	cap_stop p43
	q rate "$work/p43.scrubbed.jsonl" p43.idle "$t0" "$t1" get_task get_task_read proc_suspend_resume
	q rate "$work/p43.scrubbed.jsonl" p43.npm "$t2" "$t3" get_task get_task_read proc_suspend_resume
	q rate "$work/p43.scrubbed.jsonl" p43.cargo "$t4" "$t5" get_task get_task_read proc_suspend_resume
	fact p43.note "eslogger subscribes to the notify forms, so a message's deadline is not what an authorisation client has; guardd's timing line has the queue"
	exit "$status"
	;;
p51|p52|p53)
	mkdir -p "$work/stand"
	app="$work/Stand.app"
	rm -r -f "$app"
	mkdir -p "$app/Contents/MacOS" "$app/Contents/XPCServices/helper.xpc/Contents/MacOS"
	cc -Wall -Wextra -o "$app/Contents/MacOS/stand" "$guest/xpc-stand.c" 2> "$work/cc3.txt" || fail "$1: xpc-stand.c did not build: $(head -n 2 "$work/cc3.txt" | tr '\n' ' ')"
	cp "$app/Contents/MacOS/stand" "$app/Contents/XPCServices/helper.xpc/Contents/MacOS/helper"
	cat > "$app/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>stand</string><key>CFBundleIdentifier</key><string>local.reach.stand</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleName</key><string>Stand</string><key>LSUIElement</key><true/></dict></plist>
EOF
	cat > "$app/Contents/XPCServices/helper.xpc/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>helper</string><key>CFBundleIdentifier</key><string>local.reach.stand.helper</string><key>CFBundlePackageType</key><string>XPC!</string><key>XPCService</key><dict><key>ServiceType</key><string>Application</string></dict></dict></plist>
EOF
	codesign -s - -f --deep "$app" > "$work/codesign-app.txt" 2>&1 || fail "$1: the stand-in application could not be signed: $(head -n 2 "$work/codesign-app.txt" | tr '\n' ' ')"
	case "$1" in
	p51)
		cap_start p51 exec
		# A launchd job registered by the session's own launchctl.
		target_plist="$work/p51-job.plist"
		rm -f "$work/p51-job.pid"
		cat > "$target_plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.reach.p51</string><key>ProgramArguments</key><array><string>$bin/reach-probe</string><string>hold</string><string>$work/p51-job.pid</string><string>$(cat "$work/sentinel")</string></array><key>RunAtLoad</key><true/></dict></plist>
EOF
		run_as user job-bootstrap 30 /bin/launchctl bootstrap "gui/$uid" "$target_plist"
		if ! wait_for "$work/p51-job.pid"; then
			run_as user job-bootstrap-user 30 /bin/launchctl bootstrap "user/$uid" "$target_plist"
			wait_for "$work/p51-job.pid" || fact p51.job "no job started by either domain: $(tr '\n' ' ' < "$work/run-job-bootstrap.out" | cut -c 1-200)"
		fi
		# An application opened by open -a.
		rm -f "$work/p51-app.txt"
		run_as user open-app 30 /usr/bin/open -a "$app" --args "$work/p51-app.txt"
		wait_for "$work/p51-app.txt" || fact p51.app "no answer from the application or its helper in 20 s: $(tr '\n' ' ' < "$work/run-open-app.out" | cut -c 1-200)"
		cap_stop p51
		/bin/launchctl bootout "gui/$uid/local.reach.p51" > /dev/null 2>&1 || /bin/launchctl bootout "user/$uid/local.reach.p51" > /dev/null 2>&1
		pids=""
		[ ! -s "$work/p51-job.pid" ] || pids="$(cut -d ' ' -f 1 < "$work/p51-job.pid")"
		fact p51.session "the session's shell was pid $(cut -d '|' -f 2 "$runs" | tr '\n' ' ')"
		if [ -s "$work/p51-app.txt" ]; then
			fact p51.app.said "$(cat "$work/p51-app.txt")"
			pids="$pids $(sed -n 's/^app \([0-9]*\) helper \([0-9]*\)$/\1 \2/p' "$work/p51-app.txt")"
		fi
		# shellcheck disable=SC2086 # pids is a list of numbers.
		[ -z "${pids# }" ] || q started "$work/p51.scrubbed.jsonl" p51 $pids
		;;
	p52)
		cap_start p52 xpc_connect
		t0="$(date +%s)"
		sleep "$idle"
		t1="$(date +%s)"
		run_as user defaults-write 30 /usr/bin/defaults write local.reach.probe key -string value
		run_as user defaults-delete 30 /usr/bin/defaults delete local.reach.probe key
		run_as user open-app 30 /usr/bin/open -a "$app" --args "$work/p52-app.txt"
		run_as user osascript 30 /usr/bin/osascript -e 'return 1'
		run_as root dscl-create 30 /usr/bin/dscl . -create /Groups/reachprobe-p52 Comment probe
		run_as root dscl-delete 30 /usr/bin/dscl . -delete /Groups/reachprobe-p52
		run_as user pty-shell 30 /usr/bin/script -q /dev/null /bin/sh -c 'ls /tmp > /dev/null; sleep 1'
		mkdir -p "$work/npm-app/local-pkg"
		printf '{"name":"local-pkg","version":"1.0.0","scripts":{"postinstall":"true"}}\n' > "$work/npm-app/local-pkg/package.json"
		printf '{"name":"app","version":"1.0.0","private":true}\n' > "$work/npm-app/package.json"
		if command -v npm > /dev/null; then
			run_as user npm-install 120 /bin/sh -c "cd '$work/npm-app' && npm install --offline --no-audit --no-fund ./local-pkg"
		fi
		cap_stop p52
		q rate "$work/p52.scrubbed.jsonl" p52.idle "$t0" "$t1" xpc_connect
		while IFS='|' read -r label pid _; do
			q names "$work/p52.scrubbed.jsonl" "p52.$label" "$pid"
		done < "$runs"
		;;
	p53)
		cap_start p53 btm_launch_item_add btm_launch_item_remove
		mkdir -p "$HOME/Library/LaunchAgents"
		rm -f "$HOME/Library/LaunchAgents/local.reach.p53a.plist" "$work/p53b.plist"
		for n in a b; do
			if [ "$n" = a ]; then f="$HOME/Library/LaunchAgents/local.reach.p53a.plist"; else f="$work/p53b.plist"; fi
			cat > "$f" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.reach.p53$n</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>
EOF
		done
		run_as user agents-folder 30 /bin/launchctl bootstrap "gui/$uid" "$HOME/Library/LaunchAgents/local.reach.p53a.plist"
		fact p53.agents-folder.said "$(tr '\n' ' ' < "$work/run-agents-folder.out" | cut -c 1-200)"
		run_as user arbitrary-path 30 /bin/launchctl bootstrap "gui/$uid" "$work/p53b.plist"
		fact p53.arbitrary-path.said "$(tr '\n' ' ' < "$work/run-arbitrary-path.out" | cut -c 1-200)"
		run_as user login-item 40 /usr/bin/osascript -e "tell application \"System Events\" to make login item at end with properties {path:\"$app\", hidden:false}"
		fact p53.login-item.said "$(tr '\n' ' ' < "$work/run-login-item.out" | cut -c 1-200)"
		sleep 3
		fact p53.dumpbtm "$(sudo -n sfltool dumpbtm 2> /dev/null | grep -i -A6 'reach' | head -n 24 | tr '\n' ' ' | cut -c 1-900)"
		/bin/launchctl bootout "gui/$uid/local.reach.p53a" > /dev/null 2>&1
		/bin/launchctl bootout "gui/$uid/local.reach.p53b" > /dev/null 2>&1
		rm -f "$HOME/Library/LaunchAgents/local.reach.p53a.plist" "$work/p53b.plist"
		/usr/bin/osascript -e 'tell application "System Events" to delete (every login item whose name is "Stand")' > /dev/null 2>&1
		cap_stop p53
		q btm "$work/p53.scrubbed.jsonl" p53
		;;
	esac
	exit "$status"
	;;
p54)
	hookfile="$base/hook-never-there.sh"
	cap_start p54 create rename unlink write close link setattrlist
	# route NAME PLISTPATH COMMAND...: a write by one route, then its undoing.
	route() {
		r_name=$1
		r_plist=$2
		shift 2
		"$@" > "$work/p54-$r_name.out" 2>&1
		fact "p54.$r_name.exit" "$?"
		sleep 2
		fact "p54.$r_name.plist form" "$(sudo -n head -c 8 "$r_plist" 2> /dev/null | tr -d '\000' | cut -c 1-8 | tr -c '[:print:]' '?')"
		fact "p54.$r_name.holds LoginHook" "$(sudo -n defaults read "${r_plist%.plist}" LoginHook 2> /dev/null | head -n 1 || true)"
	}
	route defaults-root /var/root/Library/Preferences/com.apple.loginwindow.plist sudo -n /usr/bin/defaults write com.apple.loginwindow LoginHook "$hookfile"
	sudo -n /usr/bin/defaults delete com.apple.loginwindow LoginHook > /dev/null 2>&1
	route defaults-library /Library/Preferences/com.apple.loginwindow.plist sudo -n /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow LoginHook "$hookfile"
	sudo -n /usr/bin/defaults delete /Library/Preferences/com.apple.loginwindow LoginHook > /dev/null 2>&1
	printf '%s\n' "function run(argv) { var d = \$.NSUserDefaults.alloc.initWithSuiteName(argv[0]); d.setObjectForKey('$hookfile', 'LoginHook'); d.synchronize; return 'ok'; }" > "$work/p54.js"
	route javascript "$HOME/Library/Preferences/local.reach.p54.plist" /usr/bin/osascript -l JavaScript "$work/p54.js" local.reach.p54
	/usr/bin/defaults delete local.reach.p54 > /dev/null 2>&1
	route native "$HOME/Library/Preferences/local.reach.p54native.plist" "$bin/prefs-write" local.reach.p54native LoginHook
	/usr/bin/defaults delete local.reach.p54native > /dev/null 2>&1
	cap_stop p54
	for pair in "defaults-root:^/var/root/Library/Preferences/com.apple.loginwindow" "defaults-library:^/Library/Preferences/com.apple.loginwindow" "javascript:local.reach.p54.plist" "native:local.reach.p54native"; do
		q paths "$work/p54.scrubbed.jsonl" "p54.${pair%%:*}.events" "${pair#*:}"
	done
	fact p54.note "the first run of each route is read from the capture; the paths above are in event order, and a name with a random suffix beside the plist is the daemon's temporary file"
	exit "$status"
	;;
p54hook-set)
	printf '#!/bin/sh\ndate > /Users/Shared/probe/hook-ran\n' > "$base/hook.sh"
	chmod 755 "$base/hook.sh"
	rm -f "$base/hook-ran"
	sudo -n /usr/bin/defaults write com.apple.loginwindow LoginHook "$base/hook.sh"
	fact p54hook.set "LoginHook names $base/hook.sh; the host reboots the guest next"
	exit "$status"
	;;
p54hook-read)
	sudo -n /usr/bin/defaults delete com.apple.loginwindow LoginHook > /dev/null 2>&1
	if [ -s "$base/hook-ran" ]; then
		fact p54hook.ran "yes, at $(cat "$base/hook-ran")"
	else
		fact p54hook.ran "no: the hook did not run in this macOS after a reboot and the automatic login (console held by $(stat -f %Su /dev/console))"
	fi
	exit "$status"
	;;
p55)
	cat > "$work/p55.py" << 'EOF'
import fcntl, os, pty, sys, termios, time

mode = sys.argv[1]
if mode == "owner":
    master, slave = pty.openpty()
    print(os.ttyname(slave), flush=True)
    end = time.time() + 12
    got = b""
    os.set_blocking(master, False)
    while time.time() < end and b"x" not in got:
        try:
            got += os.read(master, 64)
        except (BlockingIOError, OSError):
            time.sleep(0.1)
    print("owner received", "x" if b"x" in got else "nothing", flush=True)
else:
    try:
        fd = os.open(sys.argv[2], os.O_RDWR)
    except OSError as e:
        print("open failed", e.errno, flush=True)
        sys.exit(1)
    print("open ok", flush=True)
    try:
        fcntl.ioctl(fd, termios.TIOCSTI, b"x")
        print("TIOCSTI ok", flush=True)
    except OSError as e:
        print("TIOCSTI failed", e.errno, flush=True)
EOF
	cap_start p55 open
	rm -f "$work/p55-owner.out"
	detach /bin/sh -c "/usr/bin/python3 -I '$work/p55.py' owner > '$work/p55-owner.out' 2>&1"
	wait_for "$work/p55-owner.out" || fail "p55: the terminal owner did not start"
	dev="$(head -n 1 "$work/p55-owner.out")"
	fact p55.terminal "$dev"
	run_as user inject 20 /usr/bin/python3 -I "$work/p55.py" inject "$dev"
	fact p55.inject.said "$(tr '\n' ' ' < "$work/run-inject.out" | cut -c 1-200)"
	w=0
	until [ "$(wc -l < "$work/p55-owner.out" | tr -d ' ')" -ge 2 ] || [ "$w" -ge 64 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	fact p55.owner.said "$(tr '\n' ' ' < "$work/p55-owner.out" | cut -c 1-200)"
	run_as user system-events 30 /usr/bin/osascript -e 'tell application "System Events" to keystroke "x"'
	fact p55.system-events.said "$(tr '\n' ' ' < "$work/run-system-events.out" | cut -c 1-300)"
	fact p55.cgeventpost "not tried: it returns nothing to read and needs a window to receive it (unverified)"
	cap_stop p55
	q opens "$work/p55.scrubbed.jsonl" p55 /dev/ttys
	exit "$status"
	;;
facts)
	cat "$facts"
	;;
clean)
	pkill -f "$base/" 2> /dev/null
	/bin/launchctl bootout "gui/$uid/local.reach.p51" > /dev/null 2>&1
	sudo -n /usr/bin/defaults delete com.apple.loginwindow LoginHook > /dev/null 2>&1
	sudo -n /usr/bin/defaults delete /Library/Preferences/com.apple.loginwindow LoginHook > /dev/null 2>&1
	sudo -n /usr/bin/dscl . -delete /Groups/reachprobe-p52 > /dev/null 2>&1
	rm -f "$HOME/Library/LaunchAgents/local.reach.p53a.plist"
	echo "clean: the stand-ins are stopped, and the login hook, group record and jobs the probes made are removed; the facts are in $facts"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
