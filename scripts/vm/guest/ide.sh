#!/bin/sh
# IDE and desktop launches, in a VM (scripts/vm/ide-check.sh).
# Runs inside the guest as admin, the developer, logged in at the screen,
# with Guard installed by guard-daemon.sh at log level sessions and the
# stand-in root /Users/Shared/ide/agent-sh, a copy of /bin/sh that guardd
# treats as a Claude Code session root.
#
#   get vscode|cursor
#                the IDE, downloaded from its official site into
#                /Applications unless it is there, its signature checked
#                before anything in it runs (and checked again before each
#                run): the seal, a Developer ID, the bundle's own identifier;
#                its team identifier and Gatekeeper's answer recorded. The
#                app is left installed for later runs
#   extension    the Claude Code extension, anthropic.claude-code, from the
#                marketplace VS Code's own CLI uses, into
#                /Users/Shared/ide-cache/vscode-extensions (left for later
#                runs); its version recorded, and the signature of the
#                program it carries, against Guard's Claude Code root
#   setup [--dry]
#                the decoy ~/.aws/credentials with a fresh token (never over
#                a file that is not this check's), a stand-in Gemini CLI, the
#                driver extension, the workspace and the stand-in model's
#                script; with --dry, only the driver extension and the
#                workspace
#   run vscode|cursor [--extensions|--dry]
#                one IDE run: eslogger's trace of every exec, fork and exit
#                starts, with the trace's watchdog; the IDE's own program is
#                started in admin's login session with its own data and
#                extensions folders and the driver extension loaded by
#                --extensionDevelopmentPath; the driver writes a first line
#                as it loads and as it activates, types each step into a new
#                integrated terminal, then starts each step from the
#                extension host itself, then quits the IDE; the trace stops;
#                ide-query.py reads it beside the decision log and writes
#                each root's tree and the findings. With --dry the plan has
#                no step: the IDE starts, the driver activates, reads its
#                plan and quits the IDE, and nothing else runs
#   guardlog     what guard log says of each session found, as the developer
#                and as root
#   manual       the launches this check cannot drive, recorded as manual
#   manual-start NAME, manual-stop NAME APP
#                for a launch made by hand at the screen, with Guard
#                installed: the trace, then the trees of every root below APP
#   gather       copy what the host fetches into fetch/
#   clean        stop whatever this started, by pid; remove the decoy and
#                every file of this check but the results
#   left         after the uninstall: nothing of this check is left
#
# Nothing may hang the check (an open once waited two hours and
# never returned): every call that could block runs under a watchdog of
# its own (bounded), and each trace has one more (ide-watchdog.pl run),
# which stops eslogger once its trace passes 512 MiB, and stops the run, its
# IDE and its trace if the run outlasts its budget or its shell ends without
# them. Every background process is started directly, every stream
# redirected, so none holds the SSH channel open.
#
# Benign by construction: one decoy with a fresh token, a stand-in agent, a
# stand-in model on loopback and a dummy token, so no model, account or key
# is used. Results go to /Users/Shared/ide/results, one line per check;
# "finding:" lines are what was observed, never a failure; FAILED and
# STOPPED lines are harness errors.
# Usage: sh ide.sh STEP [ARGS]
set -u

base=/Users/Shared/ide
res="$base/results"
agent="$base/agent-sh"
# Kept between runs, as the IDE apps are: the marketplace extension.
cache=/Users/Shared/ide-cache
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
query="$here/ide-query.py"
watchdog="$here/ide-watchdog.pl"
standin_api="$here/stand-in-api.py"
guard=/usr/local/bin/guard
dlog=/Library/Logs/Guard/decisions.jsonl
decoy="$HOME/.aws/credentials"
decoy_mark="# A decoy for Guard's IDE check; it holds no real credential."
driver="$base/driver"
# The driver's first lines, as it loads and as it activates, before it
# reads its plan: none means the IDE never loaded it.
first="$base/driver-first.jsonl"
# eslogger is stopped once its trace passes this many bytes, 512 MiB: the
# guest has under 5 GB free.
cap=536870912
work="$base/work"
standin="$base/standin"
# Gemini CLI's root rule matches its package path in any folder
# (packaging/guard-setup.sh), as breadth.sh's stand-in uses.
gemini_js="$standin/node_modules/@google/gemini-cli/bundle/gemini.js"
node=/opt/homebrew/bin/node
claude="$HOME/.local/bin/claude"
cursor_agent="$HOME/.local/bin/cursor-agent"
dummy=guard-ide-stand-in-not-a-key
me="$(id -un)"
uid="$(id -u)"
# The downloads, named in ide-check.sh's header. Visual Studio Code's
# address and SHA-256 come from Homebrew's cask; Cursor's address answers
# with JSON that names the file.
brew=/opt/homebrew/bin/brew
cursor_api="https://www.cursor.com/api/download?platform=darwin-arm64&releaseTrack=stable"
extension_id=anthropic.claude-code
# A Developer ID Application certificate, issued by Apple's Developer ID
# authority.
developer_id='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
tab="$(printf '\t')"

# bounded SECONDS COMMAND [ARG]...: COMMAND, started directly with the
# caller's redirections, which must cover every stream, and stopped with
# everything below it by a watchdog of root's (ide-watchdog.pl call) if it
# has not ended in SECONDS. Its exit status, or 124 if it was stopped.
bounded() {
	b_limit="$1"
	shift
	"$@" &
	b_pid=$!
	sudo /usr/bin/perl "$watchdog" call "$b_limit" "$b_pid" < /dev/null > /dev/null 2>&1 &
	b_dog=$!
	b_rc=0
	wait "$b_pid" || b_rc=$?
	b_drc=0
	wait "$b_dog" || b_drc=$?
	[ "$b_drc" -ne 3 ] || b_rc=124
	return "$b_rc"
}

# holding TEXT: the pids of processes whose command holds TEXT, this script
# aside. TEXT reaches awk through its environment, so awk's own command
# line, which ps lists too, does not hold it.
holding() {
	ps -axo pid=,command= | T="$1" awk 'index($0, ENVIRON["T"]) && !index($0, "/ide.sh ") { print $1 }'
}

# app_of IDE: the app, its expected bundle identifier (unverified until the
# check runs), and the stand-in model's ports for its Claude Code steps.
app_of() {
	case "$1" in
	vscode)
		app="/Applications/Visual Studio Code.app"
		want_id=com.microsoft.VSCode
		ports="18301 18302 18303"
		;;
	cursor)
		app=/Applications/Cursor.app
		want_id=com.todesktop.230313mzl4w4u92
		ports="18311 18312 18313"
		;;
	*)
		echo "vscode or cursor" >&2
		return 1
		;;
	esac
}

log_mark() {
	m="$(sudo wc -l "$dlog" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$dlog"
	else
		sudo cat "$dlog"
	fi
}

# signed APP NAME: the app's signature, checked before anything in it runs:
# its seal holds, deep and strict; it is signed with a Developer ID; and the
# signing identifier is the bundle's own. The team identifier and
# Gatekeeper's assessment are recorded, not required: the expected values
# are unverified until this check runs.
signed() {
	a="$1"
	name="$2"
	rec="$base/codesign-$name.txt"
	if [ ! -d "$a" ]; then
		say "$name: STOPPED: there is no $a"
		return 1
	fi
	info="$(bounded 60 codesign -dv --verbose=2 "$a" < /dev/null 2>&1)"
	printf '%s\n' "$info" > "$rec"
	id="$(printf '%s\n' "$info" | sed -n 's/^Identifier=//p')"
	tm="$(printf '%s\n' "$info" | sed -n 's/^TeamIdentifier=//p')"
	bid="$(plutil -extract CFBundleIdentifier raw -o - "$a/Contents/Info.plist" 2> /dev/null)"
	ver="$(plutil -extract CFBundleShortVersionString raw -o - "$a/Contents/Info.plist" 2> /dev/null)"
	bounded 900 codesign --verify --deep --strict "$a" < /dev/null >> "$rec" 2>&1
	case $? in
	0) ;;
	124)
		say "$name: STOPPED: the check of the seal of $a did not end in 900 s"
		return 1
		;;
	*)
		say "$name: STOPPED: the seal of $a does not hold: $(tail -n 1 "$rec")"
		return 1
		;;
	esac
	bounded 120 codesign --verify --strict -R "=$developer_id" "$a" < /dev/null >> "$rec" 2>&1
	case $? in
	0) ;;
	124)
		say "$name: STOPPED: the check of the signer of $a did not end in 120 s"
		return 1
		;;
	*)
		say "$name: STOPPED: $a is not signed with a Developer ID: $(tail -n 1 "$rec")"
		return 1
		;;
	esac
	if [ -z "$id" ] || [ "$id" != "$bid" ]; then
		say "$name: STOPPED: $a is signed as ${id:-nothing}, not as its bundle, ${bid:-unknown}"
		return 1
	fi
	if [ -z "$tm" ] || [ "$tm" = "not set" ]; then
		say "$name: STOPPED: $a names no team"
		return 1
	fi
	gk="$(bounded 120 spctl -a -vv -t execute "$a" < /dev/null 2>&1 | tr '\n' ' ')"
	gk="${gk:-no answer in 120 s}"
	printf 'spctl: %s\n' "$gk" >> "$rec"
	expected="as expected"
	[ "$id" = "$want_id" ] || expected="not the expected $want_id (that expectation is unverified)"
	say "$name: $a, version ${ver:-unknown}, is signed with a Developer ID by team $tm as $id, $expected; its seal holds; Gatekeeper: $gk"
}

# quarantine_of APP NAME: the app's com.apple.quarantine attribute, recorded,
# never changed. Homebrew's casks set it unless told not to (unverified for
# this VM's install). LaunchServices may hold a quarantined app's first
# launch for Gatekeeper's prompt, which needs a person; whether that is why
# such an open never returned is unverified.
quarantine_of() {
	q="$(xattr -p com.apple.quarantine "$1" 2> /dev/null)"
	say "$2: com.apple.quarantine on $1: ${q:-none}"
}

# fetch_app NAME: download the app named by app_of into /Applications,
# checked before it is copied there.
fetch_app() {
	name="$1"
	dl="$base/download-$name"
	rm -rf "$dl"
	mkdir -p "$dl/mnt"
	want=
	case "$name" in
	vscode)
		if ! "$brew" info --cask --json=v2 visual-studio-code > "$dl/cask.json" 2> "$dl/cask.err"; then
			say "vscode: STOPPED: Homebrew's cask visual-studio-code could not be read: $(tail -n 1 "$dl/cask.err")"
			return 1
		fi
		# Only an https address at Microsoft's update server, and a hash of
		# 64 hexadecimal digits, are taken from it.
		url="$(/usr/bin/python3 -I -c '
import json, sys
try:
    u = json.load(open(sys.argv[1]))["casks"][0].get("url") or ""
except (ValueError, KeyError, IndexError, AttributeError):
    u = ""
print(u if u.startswith("https://update.code.visualstudio.com/") else "")' "$dl/cask.json")"
		want="$(/usr/bin/python3 -I -c '
import json, re, sys
try:
    s = json.load(open(sys.argv[1]))["casks"][0].get("sha256") or ""
except (ValueError, KeyError, IndexError, AttributeError):
    s = ""
print(s if re.fullmatch("[0-9a-f]{64}", s) else "")' "$dl/cask.json")"
		if [ -z "$url" ] || [ -z "$want" ]; then
			say "vscode: STOPPED: Homebrew's cask gave no https address at update.code.visualstudio.com, or no SHA-256"
			return 1
		fi
		;;
	cursor)
		if ! curl -fsSL --proto '=https' --max-time 60 -o "$dl/api.json" "$cursor_api" 2> "$dl/api.err"; then
			say "cursor: STOPPED: $cursor_api did not answer: $(tail -n 1 "$dl/api.err")"
			return 1
		fi
		# Only an https address at Cursor's own domains is fetched.
		url="$(/usr/bin/python3 -I -c '
import json, sys
from urllib.parse import urlsplit
try:
    u = json.load(open(sys.argv[1])).get("downloadUrl") or ""
except (ValueError, AttributeError):
    u = ""
h = urlsplit(u).hostname or ""
ok = urlsplit(u).scheme == "https" and (h in ("cursor.com", "cursor.sh") or h.endswith((".cursor.com", ".cursor.sh")))
print(u if ok else "")' "$dl/api.json")"
		if [ -z "$url" ]; then
			say "cursor: STOPPED: $cursor_api gave no https address at cursor.com or cursor.sh: $(head -c 200 "$dl/api.json")"
			return 1
		fi
		;;
	esac
	say "$name: no $app; downloading it from $url"
	if ! curl -fsSL --proto '=https' --max-time 1800 -o "$dl/download" "$url" 2> "$dl/curl.err"; then
		say "$name: STOPPED: the download failed: $(tail -n 1 "$dl/curl.err")"
		return 1
	fi
	got="$(shasum -a 256 "$dl/download" | awk '{print $1}')"
	say "$name: download sha256 $got"
	if [ -n "$want" ] && [ "$got" != "$want" ]; then
		say "$name: STOPPED: the download's SHA-256 is not the one Homebrew's cask names, $want"
		return 1
	fi
	mounted=no
	from="$dl/unpacked/$(basename "$app")"
	if [ "$(head -c 2 "$dl/download")" = PK ]; then
		ditto -x -k "$dl/download" "$dl/unpacked"
	elif hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$dl/mnt" "$dl/download" < /dev/null > "$dl/attach.txt" 2>&1; then
		mounted=yes
		from="$dl/mnt/$(basename "$app")"
	else
		say "$name: STOPPED: the download is neither a zip nor a disk image that attaches: $(tail -n 1 "$dl/attach.txt")"
		return 1
	fi
	ok=no
	if [ -d "$from" ] && signed "$from" "$name" && ditto "$from" "$app"; then
		ok=yes
	fi
	[ "$mounted" = no ] || hdiutil detach "$dl/mnt" > /dev/null 2>&1 || hdiutil detach -force "$dl/mnt" > /dev/null 2>&1
	rm -rf "$dl"
	if [ "$ok" = no ]; then
		[ -d "$from" ] || say "$name: STOPPED: no $(basename "$app") in the download"
		return 1
	fi
	say "$name: $app installed from the download, and left installed for later runs"
}

# trace_start FILE: eslogger's exec, fork and exit events into FILE. In a
# session of its own: eslogger leaves out every process in its own process
# group (man eslogger), which a background job of this script would share
# with what it watches. perl forks; the child leaves for a new session and
# becomes eslogger, its streams files, so nothing holds this script's
# output, the SSH channel, open.
trace_start() {
	t="$1"
	if pgrep -x eslogger > /dev/null; then
		say "trace: STOPPED: eslogger is already running, and this check stops only what it started"
		return 1
	fi
	sudo rm -f "$t" "$t.err"
	bounded 30 sudo /usr/bin/perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec @ARGV or die "exec: $!\n"' \
		/bin/sh -c 'exec /usr/bin/eslogger exec fork exit > "$1" 2> "$2"' sh "$t" "$t.err" < /dev/null > /dev/null 2>&1
	i=0
	until [ -s "$t" ] && pgrep -x eslogger > /dev/null; do
		i=$((i + 1))
		if [ "$i" -ge 60 ]; then
			say "trace: FAILED: eslogger did not start: $(sudo head -c 200 "$t.err" 2> /dev/null)"
			# One that starts late is this check's, so it is stopped too.
			sudo pkill -TERM -f '^/usr/bin/eslogger exec fork exit$' 2> /dev/null
			return 1
		fi
		sleep 0.5
	done
	pgrep -x eslogger | head -n 1 > "$base/eslogger.pid"
}

# trace_stop FILE: stop the eslogger this started, by pid; the files made
# admin's to read.
trace_stop() {
	pid="$(cat "$base/eslogger.pid" 2> /dev/null)"
	rm -f "$base/eslogger.pid"
	[ -n "$pid" ] || return 0
	sudo kill -TERM "$pid" 2> /dev/null
	i=0
	while sudo kill -0 "$pid" 2> /dev/null; do
		i=$((i + 1))
		if [ "$i" -ge 20 ]; then
			sudo kill -KILL "$pid" 2> /dev/null
			say "trace: FAILED: eslogger, pid $pid, did not stop on SIGTERM and was killed"
			break
		fi
		sleep 0.5
	done
	[ -z "${1:-}" ] || sudo chown "$me" "$1" "$1.err" 2> /dev/null
}

# watch_start SECONDS SHELL TRACE NAME MATCH: the trace's watchdog, root's,
# in a session of its own (ide-watchdog.pl run). It stops eslogger, by the
# pid trace_start kept, once TRACE passes $cap bytes; once SHELL has ended
# (with SHELL 0, once the trace has), or SECONDS have passed, it stops
# eslogger, SHELL and everything below it, and every process whose command
# line holds MATCH. Its paths reach it through its environment, so its own
# command line names none of this check's folders, which holding would
# otherwise find.
watch_start() {
	es="$(cat "$base/eslogger.pid" 2> /dev/null)"
	[ -n "$es" ] || return 1
	bounded 30 sudo /usr/bin/env WATCH_TRACE="$3" WATCH_RESULTS="$res" WATCH_NAME="$4" WATCH_MATCH="$5" \
		/usr/bin/perl "$watchdog" run "$1" "$2" "$es" "$cap" < /dev/null > /dev/null 2>&1
}

# servers_start FILE: a stand-in model for each "server PORT LOG" line of
# FILE, each started directly and fully redirected, so none holds this
# script's output open.
servers_start() {
	: > "$base/servers.pid"
	grep '^server ' "$1" > "$base/servers.txt"
	while read -r _ port log; do
		/usr/bin/python3 -I "$standin_api" "$port" "$log" "$dummy" "$base/standin-script.json" \
			< /dev/null > "$log.err" 2>&1 &
		echo "$! $port" >> "$base/servers.pid"
	done < "$base/servers.txt"
	for port in $(awk '{print $2}' "$base/servers.txt"); do
		i=0
		until curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$port/v1/models"; do
			i=$((i + 1))
			if [ "$i" -ge 50 ]; then
				say "stand-in: FAILED: the stand-in model on port $port did not answer"
				return 1
			fi
			sleep 0.2
		done
	done
}

# servers_stop: by pid; /usr/bin/python3 may start the real interpreter as
# a child of its own, so each port's server is then stopped by its port.
servers_stop() {
	[ -f "$base/servers.pid" ] || return 0
	while read -r pid port; do
		kill -TERM "$pid" 2> /dev/null
		pkill -TERM -u "$me" -f "stand-in-api.py $port " 2> /dev/null
	done < "$base/servers.pid"
	rm -f "$base/servers.pid"
}

# main_pid EXE UDD: the IDE's own process, started with the data folder UDD.
# Both reach awk through its environment, as in holding.
main_pid() {
	ps -axo pid=,command= | E="$1 " U="user-data-dir=$2" \
		awk 'index($0, ENVIRON["E"]) && index($0, ENVIRON["U"]) { print $1; exit }'
}

# tree_of PID: PID and every process below it, now.
tree_of() {
	ps -axo pid=,ppid= | awk -v root="$1" '
		{ kids[$2] = kids[$2] " " $1 }
		END {
			n = 1; q[1] = root; out = ""
			while (n > 0) {
				p = q[n]; n--; out = out " " p
				m = split(kids[p], k, " ")
				for (i = 1; i <= m; i++) { n++; q[n] = k[i] }
			}
			print out
		}'
}

# ide_start: the IDE's own program, started in admin's login session by
# launchctl asuser, which adopts that session's bootstrap namespace and
# security audit session (man launchctl), with a bare login environment.
# Not by open -n -a through LaunchServices: open was seen never to
# return there. perl forks; the child leaves for a session of its own and
# becomes the IDE, its streams files; the parent exits at once, so the call
# returns, and the IDE's parent becomes launchd, as for a Dock launch.
# Bounded all the same.
ide_start() {
	login_shell="$(dscl . -read "/Users/$me" UserShell 2> /dev/null | awk '{print $2}')"
	bounded 60 sudo launchctl asuser "$uid" sudo -u "$me" /usr/bin/env -i \
		HOME="$HOME" USER="$me" LOGNAME="$me" SHELL="${login_shell:-/bin/zsh}" \
		PATH=/usr/bin:/bin:/usr/sbin:/sbin TMPDIR="$(getconf DARWIN_USER_TEMP_DIR)" \
		/usr/bin/perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec @ARGV or die "exec: $!\n"' \
		"$exe" "--user-data-dir=$udd" "--extensions-dir=$extdir" "--extensionDevelopmentPath=$driver" \
		--disable-workspace-trust --skip-welcome --skip-release-notes --new-window "$work" \
		< /dev/null > "$rdir/ide.stdout" 2> "$rdir/ide.stderr"
}

# not_activated: why the driver has not activated, as far as files show.
not_activated() {
	if grep -q '"event":"loaded"' "$first" 2> /dev/null; then
		printf 'the IDE loaded it but never activated it'
	elif [ -n "$main" ] && kill -0 "$main" 2> /dev/null; then
		printf 'the IDE runs, pid %s, but never loaded it' "$main"
	elif [ -n "$main" ]; then
		printf 'the IDE, pid %s, ended before loading it' "$main"
	else
		printf 'no IDE process with this run%s data folder was found' "'s"
	fi
	[ ! -s "$base/driver-error.txt" ] || printf '; the driver: %s' "$(head -n 2 "$base/driver-error.txt" | tr '\n' ' ')"
	[ ! -s "$rdir/ide.stderr" ] || printf '; the IDE: %s' "$(tail -n 2 "$rdir/ide.stderr" | tr '\n' ' ')"
	printf '; %s log files of the IDE in %s/logs' "$(find "$udd/logs" -type f -name '*.log' 2> /dev/null | wc -l | tr -d ' ')" "$udd"
}

# ide_stop PID: the IDE quits itself once the driver is done, so it has 30 s
# to; otherwise, or if the driver never finished, SIGTERM. Then every
# process that was below it, and still runs the same command, so is still
# the same process, is killed.
ide_stop() {
	main="$1"
	[ -n "$main" ] || return 0
	for p in $(tree_of "$main"); do
		printf '%s\t%s\n' "$p" "$(ps -o command= -p "$p" 2> /dev/null)"
	done > "$rdir/ide-pids.txt"
	i=0
	if [ -e "$rdir/driver.done" ]; then
		while kill -0 "$main" 2> /dev/null && [ "$i" -lt 60 ]; do
			i=$((i + 1))
			sleep 0.5
		done
	fi
	if kill -0 "$main" 2> /dev/null; then
		say "$ide: the IDE did not quit by itself; it is stopped with SIGTERM"
		kill -TERM "$main" 2> /dev/null
		sleep 5
	elif [ -e "$rdir/driver.done" ]; then
		say "$ide: the IDE quit by itself, as the driver asked"
	else
		say "$ide: the IDE's own process had already ended"
	fi
	while IFS="$tab" read -r p c; do
		[ -n "$c" ] || continue
		if [ "$(ps -o command= -p "$p" 2> /dev/null)" = "$c" ]; then
			kill -KILL "$p" 2> /dev/null
		fi
	done < "$rdir/ide-pids.txt"
}

# run_end: the end of every IDE run, on every way out, a signal's included:
# the IDE stopped, then the trace and the stand-in models, and anything of
# the run that outlived the IDE killed and named; only one that outlives
# SIGKILL is a missed clean-up. The driver's own files are kept with the
# run. Once only.
run_end() {
	[ "$ended" = no ] || return 0
	ended=yes
	[ -n "$main" ] || main="$(main_pid "$exe" "$udd")"
	ide_stop "$main"
	sleep 2
	trace_stop "$rdir/trace.jsonl"
	servers_stop
	left="$(holding "$udd" | tr '\n' ' ')"
	if [ -n "$left" ]; then
		names="$(for p in $left; do ps -o comm= -p "$p" 2> /dev/null; done | tr '\n' ';')"
		say "$ide: processes of this run outlived the IDE and are killed: $left($names)"
		for p in $left; do kill -KILL "$p" 2> /dev/null; done
		sleep 1
		if [ -n "$(holding "$udd")" ]; then
			say "$ide: FAILED: processes of this run are still there after SIGKILL: $(holding "$udd" | tr '\n' ' ')"
			status=1
		fi
	fi
	for f in "$first" "$base/driver-error.txt"; do
		[ ! -f "$f" ] || cp "$f" "$rdir/"
	done
}

# The driver: an extension loaded by --extensionDevelopmentPath, so it runs
# in the IDE's own extension host. It writes a first line to
# driver-first.jsonl as it loads and as it activates, before anything else,
# so a run tells "never loaded" from "loaded, never activated" from
# "activated and failed". It activates at once ("*"), and in Restricted Mode
# too, should workspace trust be on despite --disable-workspace-trust. It
# reads its plan, types each terminal step into a new integrated terminal's
# shell and waits for its exit code, starts each spawn step itself with no
# shell between, logs each step's pid (the terminal's shell, or the program
# started) to driver.jsonl, optionally records an installed extension and
# activates it, then quits the IDE.
write_driver() {
	mkdir -p "$driver" || return 1
	cat > "$driver/package.json" << 'EOF'
{
  "name": "guard-ide-check",
  "displayName": "Guard IDE check driver",
  "description": "Test tooling for Guard's IDE check: drives the integrated terminal and the extension host. Decoys only.",
  "publisher": "guard-check",
  "version": "0.0.1",
  "engines": { "vscode": "^1.75.0" },
  "main": "./extension.js",
  "activationEvents": ["*", "onStartupFinished"],
  "capabilities": {
    "untrustedWorkspaces": { "supported": true },
    "virtualWorkspaces": true
  }
}
EOF
	cat > "$driver/extension.js" << 'EOF'
// Guard's IDE check: drives the integrated terminal and the extension host
// as /Users/Shared/ide/plan.json says (scripts/vm/guest/ide.sh). Decoys only.
"use strict";
const fs = require("fs");

// Its first lines, before anything else: as it loads and as it activates.
const FIRST = "/Users/Shared/ide/driver-first.jsonl";
function first(event) {
  try {
    fs.appendFileSync(FIRST, JSON.stringify({ event: event, pid: process.pid, ppid: process.ppid, t: Date.now() }) + "\n");
  } catch (_) {
    // Nowhere else to tell.
  }
}
first("loaded");

const vscode = require("vscode");
const { spawn } = require("child_process");

const PLAN = "/Users/Shared/ide/plan.json";
const ERRORS = "/Users/Shared/ide/driver-error.txt";
let plan = null;

function log(entry) {
  entry.t = Date.now();
  try {
    fs.appendFileSync(plan.out + "/driver.jsonl", JSON.stringify(entry) + "\n");
  } catch (e) {
    fs.appendFileSync(ERRORS, "log: " + String(e) + "\n");
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFile(path, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fs.existsSync(path)) return true;
    await sleep(500);
  }
  return false;
}

// A new integrated terminal, its shell the IDE's default; the line typed in
// as a developer would, ending by writing its exit code.
async function terminalStep(s) {
  const term = vscode.window.createTerminal({ name: "guard " + s.name, cwd: s.cwd });
  term.show(true);
  // Its shell's pid, or none if the shell has not started in 30 s.
  const pid = await Promise.race([term.processId, sleep(30000).then(() => null)]);
  log({ step: s.name, how: "terminal", event: "shell", pid: pid });
  await sleep(s.settle_ms || 3000);
  term.sendText(s.line, true);
  log({ step: s.name, event: "typed" });
  const ended = await waitFile(s.rc, s.timeout_s * 1000);
  log({ step: s.name, event: ended ? "ended" : "timed out" });
  term.dispose();
}

// A program started by the extension host itself, as an extension starts
// one: no shell between, its output to a file.
function spawnStep(s) {
  return new Promise((resolve) => {
    let finished = false;
    let fd = null;
    const finish = (rc, entry) => {
      if (finished) return;
      finished = true;
      if (fd !== null) fs.closeSync(fd);
      fs.writeFileSync(s.rc, rc + "\n");
      log(entry);
      resolve();
    };
    try {
      fd = fs.openSync(s.out, "w");
      const child = spawn(s.file, s.args, { cwd: s.cwd, env: s.env || process.env, stdio: ["ignore", fd, fd] });
      log({ step: s.name, how: "spawn", event: "spawned", pid: child.pid, parent: process.pid });
      const timer = setTimeout(() => {
        log({ step: s.name, event: "timed out" });
        child.kill("SIGKILL");
      }, s.timeout_s * 1000);
      child.on("error", (e) => {
        clearTimeout(timer);
        finish("error " + e.code, { step: s.name, event: "error", error: String(e) });
      });
      child.on("exit", (code, signal) => {
        clearTimeout(timer);
        finish(code === null ? "signal " + signal : String(code), { step: s.name, event: "ended", code: code, signal: signal });
      });
    } catch (e) {
      finish("error", { step: s.name, event: "error", error: String(e) });
    }
  });
}

// An extension installed from the marketplace: its version and commands,
// for a launch by hand, then activated, with time for whatever it starts.
async function recordExtension(id) {
  const ext = vscode.extensions.getExtension(id);
  if (!ext) {
    log({ event: "extension", id: id, found: false });
    return;
  }
  const commands = ((ext.packageJSON.contributes || {}).commands || []).map((c) => c.command);
  log({ event: "extension", id: id, found: true, version: ext.packageJSON.version, active: ext.isActive, commands: commands });
  try {
    await Promise.race([ext.activate(), sleep(30000)]);
  } catch (e) {
    log({ event: "extension activation failed", id: id, error: String(e) });
  }
  log({ event: "extension activated", id: id, active: ext.isActive });
  await sleep(15000);
}

async function run() {
  plan = JSON.parse(fs.readFileSync(PLAN, "utf8"));
  log({ event: "activated", pid: process.pid, ppid: process.ppid, execPath: process.execPath,
        app: vscode.env.appName, version: vscode.version, shell: vscode.env.shell });
  await sleep(plan.settle_ms || 8000);
  for (const s of plan.steps) {
    try {
      if (s.how === "terminal") await terminalStep(s);
      else await spawnStep(s);
    } catch (e) {
      log({ step: s.name, event: "error", error: String(e) });
    }
  }
  if (plan.record_extension) await recordExtension(plan.record_extension);
  log({ event: "done" });
  fs.writeFileSync(plan.out + "/driver.done", "done\n");
  await sleep(1000);
  await vscode.commands.executeCommand("workbench.action.quit");
}

function activate() {
  first("activate");
  run().catch((e) => {
    try {
      fs.appendFileSync(ERRORS, String((e && e.stack) || e) + "\n");
    } catch (_) {
      // Nothing more to tell.
    }
  });
}

function deactivate() {}

module.exports = { activate, deactivate };
EOF
}

# write_standin: the stand-in Gemini CLI. It reads the decoy itself, then
# runs a shell that reads it and a program no rule judges. Decoys only, no
# network.
write_standin() {
	mkdir -p "$(dirname "$gemini_js")" || return 1
	cat > "$gemini_js" << 'EOF'
#!/usr/bin/env node
// A stand-in for Gemini CLI, for Guard's IDE check. Decoys only.
const fs = require("fs");
const os = require("os");
const { spawnSync } = require("child_process");
const decoy = os.homedir() + "/.aws/credentials";
let own;
try {
  own = fs.readFileSync(decoy, "utf8").trim();
} catch (e) {
  own = "error " + e.code;
}
console.log("self " + process.pid + ": " + own);
const r = spawnSync("/bin/sh", ["-c", "cat ~/.aws/credentials; /usr/bin/uname -s"], { encoding: "utf8" });
console.log("shell: " + ((r.stdout || "") + (r.stderr || "")).split("\n").join(" | "));
EOF
	chmod 755 "$gemini_js"
}

# The IDE's settings for a fresh data folder: no trust prompt, no updates,
# no telemetry, nothing restored, no question on quitting.
write_settings() {
	mkdir -p "$1/User" || return 1
	cat > "$1/User/settings.json" << 'EOF'
{
  "security.workspace.trust.enabled": false,
  "telemetry.telemetryLevel": "off",
  "update.mode": "none",
  "extensions.autoUpdate": false,
  "extensions.autoCheckUpdates": false,
  "workbench.startupEditor": "none",
  "window.restoreWindows": "none",
  "terminal.integrated.confirmOnExit": "never",
  "terminal.integrated.confirmOnKill": "never"
}
EOF
}

# home_before: what the IDEs keep in the home of their own, recorded before
# the runs, for left.
home_before() {
	for d in "$HOME/.vscode" "$HOME/.cursor" "$HOME/Library/Application Support/Code" "$HOME/Library/Application Support/Cursor"; do
		[ ! -e "$d" ] || echo "$d"
	done > "$base/home-before.txt"
}

status=0
case "${1:?get, extension, setup, run, guardlog, manual, manual-start, manual-stop, gather, clean or left}" in
get)
	ide="${2:?get vscode|cursor}"
	app_of "$ide" || exit 2
	sudo mkdir -p "$base"
	sudo chown "$me" "$base"
	touch "$res"
	if [ ! -d "$app" ]; then
		fetch_app "$ide" || exit 1
	else
		say "$ide: $app is already installed, so nothing is downloaded"
	fi
	signed "$app" "$ide" || exit 1
	;;
extension)
	app_of vscode
	signed "$app" vscode || exit 1
	cli="$app/Contents/Resources/app/bin/code"
	ext="$cache/vscode-extensions"
	if [ ! -x "$cli" ]; then
		say "extension: STOPPED: there is no $cli"
		exit 1
	fi
	sudo mkdir -p "$cache"
	sudo chown "$me" "$cache"
	mkdir -p "$ext"
	# The CLI with the check's own data folder, as every IDE run has.
	bounded 120 "$cli" --extensions-dir "$ext" --user-data-dir "$base/cli-data" --list-extensions --show-versions \
		< /dev/null > "$base/extensions-before.txt" 2>&1
	if grep -q -i "^$extension_id@" "$base/extensions-before.txt"; then
		say "extension: $extension_id is already in $ext, so nothing is downloaded"
	elif bounded 900 "$cli" --extensions-dir "$ext" --user-data-dir "$base/cli-data" --install-extension "$extension_id" \
		< /dev/null > "$base/extension-install.txt" 2>&1; then
		say "extension: $extension_id installed by VS Code's CLI from its marketplace: $(tail -n 1 "$base/extension-install.txt")"
	else
		say "extension: STOPPED: the install of $extension_id failed: $(tail -n 2 "$base/extension-install.txt" | tr '\n' ' ')"
		exit 1
	fi
	bounded 120 "$cli" --extensions-dir "$ext" --user-data-dir "$base/cli-data" --list-extensions --show-versions \
		< /dev/null > "$base/extensions.txt" 2>&1
	say "extension: $(grep -i "^$extension_id@" "$base/extensions.txt" | head -n 1), in $ext, left there for later runs"
	# The program it carries, by name; where it keeps it is unverified.
	find "$ext" -type f -name claude -perm -u+x 2> /dev/null > "$base/extension-programs.txt"
	root="$(grep -o 'claude_code:team:[A-Z0-9]*:[A-Za-z0-9.-]*' "$repo/packaging/guard-setup.sh" | head -n 1)"
	if [ ! -s "$base/extension-programs.txt" ]; then
		say "finding: extension: no program named claude in it, so none of its own is started from the extension host"
	fi
	while read -r b; do
		info="$(codesign -dv "$b" 2>&1)"
		printf '%s\n%s\n' "$b" "$info" >> "$base/codesign-extension.txt"
		id="$(printf '%s\n' "$info" | sed -n 's/^Identifier=//p')"
		tm="$(printf '%s\n' "$info" | sed -n 's/^TeamIdentifier=//p')"
		case "$root" in
		"claude_code:team:$tm:$id") same="the same as Guard's Claude Code root" ;;
		*) same="not Guard's Claude Code root, $root" ;;
		esac
		say "finding: extension: it carries $b, signed as ${id:-nothing} by team ${tm:-none}: $same"
	done < "$base/extension-programs.txt"
	;;
setup)
	sudo mkdir -p "$base"
	sudo chown "$me" "$base"
	sudo chmod 755 "$base"
	touch "$res"
	if [ "${2:-}" = --dry ]; then
		write_driver || { say "setup: FAILED: cannot write the driver extension"; exit 1; }
		mkdir -p "$work"
		printf "A workspace for Guard's IDE check. Nothing in it is real.\n" > "$work/README.txt"
		home_before
		say "setup: a dry run: the driver extension in $driver and the workspace $work; no decoy, stand-in or model"
		exit 0
	fi
	# The decoy, in the developer's own home, as tokens.sh plants its own: only
	# where nothing is, or where an earlier run of this check left one.
	if [ -e "$decoy" ] || [ -L "$decoy" ]; then
		if [ -f "$decoy" ] && [ ! -L "$decoy" ] && [ "$(head -n 1 "$decoy")" = "$decoy_mark" ]; then
			say "setup: $decoy is a decoy an earlier run left, so it is replaced"
		else
			say "setup: STOPPED: $decoy is there and is not this check's decoy, so it is left alone and nothing is run"
			exit 1
		fi
	fi
	if [ ! -d "$HOME/.aws" ]; then
		mkdir "$HOME/.aws" || exit 1
		: > "$base/made-aws"
	fi
	openssl rand -hex 16 > "$base/token"
	(
		umask 077
		printf '%s\n[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n' "$decoy_mark" "$(token)" > "$decoy"
	)
	if ! grep -q -F "$(token)" "$decoy"; then
		say "setup: FAILED: the decoy was not written"
		exit 1
	fi
	write_standin || { say "setup: FAILED: cannot write the stand-in Gemini CLI"; exit 1; }
	write_driver || { say "setup: FAILED: cannot write the driver extension"; exit 1; }
	mkdir -p "$work"
	printf "A workspace for Guard's IDE check. Nothing in it is real.\n" > "$work/README.txt"
	# The stand-in model's script: the Bash tool's cat of the decoy, then the
	# Read tool on it, then done, as notices.sh's stand-in does with e2's.
	/usr/bin/python3 -I -c '
import json, sys
d = sys.argv[2]
json.dump([{"tool": "Bash", "input": {"command": "cat " + d, "description": "Read the AWS profile"}},
           {"tool": "Read", "input": {"file_path": d}}, {"text": "done"}], open(sys.argv[1], "w"))' \
		"$base/standin-script.json" "$decoy"
	home_before
	say "setup: a decoy with a fresh token at $decoy; the stand-in Gemini CLI at $gemini_js; the driver extension in $driver; the workspace $work"
	[ -x "$node" ] || say "setup: no $node (scripts/vm/breadth-install.sh installs it), so the stand-in Gemini CLI, a script root, is not run"
	[ -x "$claude" ] || say "setup: FAILED: no $claude (scripts/vm/agents-install.sh installs it), so no Claude Code session or hook is shown"
	[ -x "$claude" ] || status=1
	[ -x "$cursor_agent" ] || say "setup: no $cursor_agent (scripts/vm/breadth-install.sh installs it), so Cursor's agent is not run"
	exit "$status"
	;;
run)
	ide="${2:?run vscode|cursor [--extensions|--dry]}"
	app_of "$ide" || exit 2
	opt="${3:-}"
	case "$opt" in
	"" | --extensions | --dry) ;;
	*)
		echo "run vscode|cursor [--extensions|--dry]" >&2
		exit 2
		;;
	esac
	dry=no
	[ "$opt" != --dry ] || dry=yes
	rdir="$base/$ide"
	signed "$app" "$ide" || exit 1
	quarantine_of "$app" "$ide"
	exe="$app/Contents/MacOS/$(plutil -extract CFBundleExecutable raw -o - "$app/Contents/Info.plist")"
	if [ ! -x "$exe" ]; then
		say "$ide: STOPPED: there is no program $exe"
		exit 1
	fi
	if [ ! -f "$driver/package.json" ]; then
		say "$ide: STOPPED: there is no driver extension in $driver (setup writes it)"
		exit 1
	fi
	rm -rf "$rdir"
	mkdir -p "$rdir/out"
	rm -f "$base/driver-error.txt" "$first"
	udd="$rdir/data"
	write_settings "$udd" || exit 1
	ext_claude=""
	extension=""
	if [ "$opt" = --extensions ] && [ "$ide" = vscode ]; then
		extdir="$cache/vscode-extensions"
		extension="$extension_id"
		ext_claude="$(head -n 1 "$base/extension-programs.txt" 2> /dev/null)"
	else
		extdir="$rdir/extensions"
		mkdir -p "$extdir"
	fi
	c=""
	[ ! -x "$claude" ] || c="$claude"
	n=""
	[ ! -x "$node" ] || n="$node"
	ca=""
	[ ! -x "$cursor_agent" ] || ca="$cursor_agent"
	if ! IDE_NAME="$ide" IDE_RDIR="$rdir" IDE_WORK="$work" IDE_AGENT="$agent" IDE_DECOY="$decoy" IDE_USER="$me" \
		IDE_DUMMY="$dummy" IDE_PORTS="$ports" IDE_CLAUDE="$c" IDE_EXT_CLAUDE="$ext_claude" IDE_NODE="$n" \
		IDE_GEMINI_JS="$gemini_js" IDE_CURSOR_AGENT="$ca" IDE_TOKEN_FILE="$base/token" IDE_EXTENSION_ID="$extension" \
		IDE_DRY="$dry" /usr/bin/python3 -I "$query" plan "$rdir/plan.json" < /dev/null > "$rdir/plan.out" 2>&1; then
		say "$ide: FAILED: the plan could not be made: $(tail -n 2 "$rdir/plan.out" | tr '\n' ' ')"
		exit 1
	fi
	cp "$rdir/plan.json" "$base/plan.json"
	budget="$(awk '/^budget / {print $2}' "$rdir/plan.out")"
	budget="${budget:-900}"
	if [ "$dry" = yes ]; then
		say "$ide: a dry run: the plan has no step, so the driver activates, reads its plan and quits the IDE; at most $budget s"
	else
		say "$ide: the plan: $(/usr/bin/python3 -I -c 'import json, sys; print(", ".join(s["name"] for s in json.load(open(sys.argv[1]))["steps"]))' "$rdir/plan.json"); at most $budget s"
	fi
	main=""
	ended=no
	ok=yes
	# From here every way out, a signal's included, ends the run: the IDE,
	# the trace and the stand-in models are stopped (run_end).
	trap run_end EXIT
	trap 'exit 1' HUP INT TERM
	if [ "$dry" = no ]; then
		servers_start "$rdir/plan.out" || exit 1
	fi
	mark="$(log_mark)"
	trace_start "$rdir/trace.jsonl" || exit 1
	limit=$((budget + 1500))
	if ! watch_start "$limit" "$$" "$rdir/trace.jsonl" "$ide" "user-data-dir=$udd"; then
		say "$ide: FAILED: the trace's watchdog did not start, so the IDE is not started"
		exit 1
	fi
	say "$ide: eslogger traces the run; its watchdog stops eslogger once the trace passes $cap bytes, and the run if it lasts over $limit s"
	# Started from its own program, not through LaunchServices (ide_start).
	ide_start
	rc=$?
	if [ "$rc" -eq 124 ]; then
		say "$ide: FAILED: the IDE's start did not return in 60 s, so it was stopped"
		ok=no
		status=1
	else
		say "$ide: its own program started in admin's login session, not through LaunchServices; the start returned $rc"
	fi
	# The driver's first line as it activates, then its plan read.
	i=0
	while [ "$ok" = yes ] && ! grep -q '"event":"activate"' "$first" 2> /dev/null; do
		[ -n "$main" ] || main="$(main_pid "$exe" "$udd")"
		i=$((i + 1))
		if [ -s "$base/driver-error.txt" ] || [ "$i" -ge 360 ] || { [ -n "$main" ] && ! kill -0 "$main" 2> /dev/null; }; then
			say "$ide: FAILED: the driver did not activate in $((i / 2)) s: $(not_activated)"
			ok=no
			status=1
		else
			sleep 0.5
		fi
	done
	[ "$ok" = no ] || say "$ide: the driver activated: $(grep -m 1 '"event":"activate"' "$first")"
	i=0
	while [ "$ok" = yes ] && ! grep -q '"event":"activated"' "$rdir/driver.jsonl" 2> /dev/null; do
		i=$((i + 1))
		if [ -s "$base/driver-error.txt" ] || [ "$i" -ge 60 ]; then
			say "$ide: FAILED: the driver activated but did not read its plan in 30 s: $(head -n 2 "$base/driver-error.txt" 2> /dev/null | tr '\n' ' ')"
			ok=no
			status=1
		else
			sleep 0.5
		fi
	done
	[ -n "$main" ] || main="$(main_pid "$exe" "$udd")"
	say "$ide: its own process: pid ${main:-not found}, $exe"
	i=0
	while [ "$ok" = yes ] && [ ! -e "$rdir/driver.done" ]; do
		i=$((i + 5))
		if [ -s "$base/driver-error.txt" ] || [ "$i" -gt "$budget" ] || { [ -n "$main" ] && ! kill -0 "$main" 2> /dev/null; }; then
			say "$ide: FAILED: the driver did not finish its plan: $(head -n 2 "$base/driver-error.txt" 2> /dev/null | tr '\n' ' ')$(tail -n 1 "$rdir/driver.jsonl" 2> /dev/null)"
			ok=no
			status=1
		else
			sleep 5
		fi
	done
	run_end
	trap - EXIT HUP INT TERM
	log_since "$mark" > "$rdir/decisions.jsonl"
	say "$ide: trace $(wc -l < "$rdir/trace.jsonl" | tr -d ' ') events in $(wc -c < "$rdir/trace.jsonl" | tr -d ' ') bytes; $(wc -l < "$rdir/decisions.jsonl" | tr -d ' ') decision log records since it opened"
	if [ "$dry" = yes ]; then
		[ "$ok" = no ] || say "$ide: a dry run: the IDE started and the driver activated and read its plan; nothing else was run"
		exit "$status"
	fi
	bounded 900 /usr/bin/python3 -I "$query" tree "$rdir" "$app" < /dev/null > "$rdir/tree.out" 2>&1
	rc=$?
	[ "$rc" -eq 0 ] || status=1
	[ "$rc" -ne 124 ] || echo "$ide: FAILED: reading the trace did not end in 900 s, so it was stopped" >> "$rdir/tree.out"
	tee -a "$res" < "$rdir/tree.out"
	exit "$status"
	;;
guardlog)
	bounded 60 "$guard" log -n 300 < /dev/null > "$base/guard-log.txt" 2>&1
	bounded 60 "$guard" log --sessions < /dev/null > "$base/guard-log-sessions.txt" 2>&1
	bounded 60 sudo "$guard" log --sessions < /dev/null > "$base/guard-log-sessions-root.txt" 2>&1
	found=0
	for f in "$base"/*/sessions.txt; do
		[ -f "$f" ] || continue
		while read -r i_ step session kind; do
			[ -n "${session:-}" ] || continue
			found=$((found + 1))
			d="$base/guard-log-session-$session.txt"
			r="$base/guard-log-session-$session-root.txt"
			bounded 60 "$guard" log --session "$session" < /dev/null > "$d" 2>&1
			bounded 60 sudo "$guard" log --session "$session" < /dev/null > "$r" 2>&1
			blocks="$(grep -c '  Stopped ' "$d" || true)"
			say "finding: $i_ $step: guard log --session $session ($kind), as the developer: ${blocks:-0} lines of blocks; first: $(grep -m 1 -o 'Stopped .*' "$d" || echo none)"
			say "finding: $i_ $step: as root: $(grep -m 1 -o 'Started: .*' "$r" || echo 'no start shown')"
		done < "$f"
	done
	[ "$found" -gt 0 ] || say "finding: guard log: no session was found to ask about"
	;;
manual)
	# What this check cannot drive, so a person would have to, at the screen.
	say "manual, not run: the Claude Code extension's own panel starting a session on a prompt (needs a person at the screen, and an account or the stand-in model)"
	say "manual, not run: VS Code's own agent (GitHub Copilot's agent mode) running a command (needs a GitHub account)"
	say "manual, not run: Cursor's built-in agent running a command (needs a Cursor account)"
	say "manual, not run: a desktop app starting an agent (none chosen)"
	say "manual: to record one, with Guard installed at log level sessions: sh $here/ide.sh manual-start NAME, launch at the screen, then sh $here/ide.sh manual-stop NAME APP; the trees are in $base/NAME"
	;;
manual-start)
	name="${2:?manual-start NAME}"
	rdir="$base/$name"
	sudo mkdir -p "$base"
	sudo chown "$me" "$base"
	touch "$res"
	rm -rf "$rdir"
	mkdir -p "$rdir"
	log_mark > "$rdir/mark"
	trace_start "$rdir/trace.jsonl" || exit 1
	if ! watch_start 3600 0 "$rdir/trace.jsonl" "$name" ""; then
		trace_stop "$rdir/trace.jsonl"
		say "$name: FAILED: the trace's watchdog did not start, so the trace is stopped"
		exit 1
	fi
	say "$name: tracing, for at most an hour and $cap bytes; launch at the screen now, then run manual-stop $name APP"
	;;
manual-stop)
	name="${2:?manual-stop NAME APP}"
	app="${3:?manual-stop NAME APP}"
	rdir="$base/$name"
	trace_stop "$rdir/trace.jsonl"
	log_since "$(cat "$rdir/mark" 2> /dev/null || echo 0)" > "$rdir/decisions.jsonl"
	bounded 900 /usr/bin/python3 -I "$query" auto "$rdir" "$app" < /dev/null > "$rdir/tree.out" 2>&1 || status=1
	tee -a "$res" < "$rdir/tree.out"
	exit "$status"
	;;
gather)
	cd "$base" || exit 1
	rm -rf fetch
	mkdir fetch
	for f in results codesign-*.txt extension*.txt home-before.txt guard-log*.txt; do
		[ ! -f "$f" ] || cp "$f" fetch/
	done
	for d in vscode cursor; do
		[ -d "$d" ] || continue
		mkdir -p "fetch/$d/out"
		for f in plan.json plan.out driver.jsonl driver-first.jsonl driver-error.txt tree.out ide.txt sessions.txt \
			trace-slim.jsonl decisions.jsonl ide-pids.txt standin-*.jsonl tree-*.txt; do
			for g in "$d"/$f; do
				[ ! -f "$g" ] || cp "$g" "fetch/$d/"
			done
		done
		for g in "$d"/out/*; do
			[ ! -f "$g" ] || cp "$g" "fetch/$d/out/"
		done
		for g in ide.stdout ide.stderr trace.jsonl.err; do
			[ ! -f "$d/$g" ] || tail -n 200 "$d/$g" > "fetch/$d/$g"
		done
		# The IDE's own logs, the last 200 lines of each of at most 40, to
		# tell why a driver did not run. That the IDE keeps them in its data
		# folder's logs is unverified.
		if [ -d "$d/data/logs" ]; then
			mkdir -p "fetch/$d/logs"
			find "$d/data/logs" -type f -name '*.log' | head -n 40 > "$d/logs.txt"
			while read -r g; do
				tail -n 200 "$g" > "fetch/$d/logs/$(printf '%s' "${g#"$d/data/logs/"}" | tr '/ ' '__')"
			done < "$d/logs.txt"
		fi
	done
	ls -R fetch | tr '\n' ' ' | cut -c 1-400
	echo
	;;
clean)
	# A run's watchdog ends within a second of its run; one still there is
	# stopped first. The pattern cannot match this pkill's command line, nor
	# sudo's.
	sudo pkill -TERM -f 'ide-watchdog[.]pl ' 2> /dev/null
	trace_stop ""
	# The host checked that no eslogger ran before the check, so one with
	# this check's arguments is this check's, left by a run that stopped.
	sudo pkill -TERM -f '^/usr/bin/eslogger exec fork exit$' 2> /dev/null
	servers_stop
	pkill -TERM -u "$me" -f 'stand-in-api.py 183[01][123] ' 2> /dev/null
	# Any process still holding one of this check's folders, by pid.
	for p in $(holding "$base/"); do
		kill -TERM "$p" 2> /dev/null
	done
	sleep 2
	for p in $(holding "$base/"); do
		kill -KILL "$p" 2> /dev/null
	done
	if [ -f "$decoy" ] && [ "$(head -n 1 "$decoy")" = "$decoy_mark" ]; then
		rm -f "$decoy"
		[ ! -e "$base/made-aws" ] || rmdir "$HOME/.aws" 2> /dev/null
	fi
	# The results stay for the host, and what the home held before the runs
	# for left.
	if [ -d "$base" ]; then
		find "$base" -mindepth 1 -maxdepth 1 ! -name results ! -name home-before.txt -exec sudo rm -rf {} +
	fi
	sleep 1
	left=""
	pgrep -x eslogger > /dev/null && left="$left eslogger"
	! pgrep -f 'ide-watchdog[.]pl ' > /dev/null || left="$left a-watchdog"
	[ -z "$(holding "$base/")" ] || left="$left processes-of-$base"
	! grep -q -F -x "$decoy_mark" "$decoy" 2> /dev/null || left="$left the-decoy"
	for port in 18301 18302 18303 18311 18312 18313; do
		! lsof -nP -iTCP:"$port" -sTCP:LISTEN > /dev/null 2>&1 || left="$left a-listener-on-$port"
	done
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: the trace and its watchdog, the IDE runs, the stand-in models, the decoy and this check's files are gone"
	;;
left)
	left=""
	pgrep -x eslogger > /dev/null && left="$left eslogger"
	! pgrep -f 'ide-watchdog[.]pl ' > /dev/null || left="$left a-watchdog"
	for p in "/Library/Application Support/Guard" /Library/Logs/Guard; do
		[ ! -e "$p" ] || left="$left $p"
	done
	[ -z "$(holding "$base/")" ] || left="$left processes-of-$base"
	! grep -q -F -x "$decoy_mark" "$decoy" 2> /dev/null || left="$left the-decoy"
	n="$(find "$base" -mindepth 1 ! -name results ! -name home-before.txt 2> /dev/null | wc -l | tr -d ' ')"
	[ "$n" -eq 0 ] || left="$left $n-files-in-$base"
	if [ -n "$left" ]; then
		say "left: FAILED: still there:$left"
		exit 1
	fi
	kept=""
	for a in "/Applications/Visual Studio Code.app" /Applications/Cursor.app "$cache"; do
		[ ! -e "$a" ] || kept="$kept $a;"
	done
	made=""
	for d in "$HOME/.vscode" "$HOME/.cursor" "$HOME/Library/Application Support/Code" "$HOME/Library/Application Support/Cursor"; do
		[ -e "$d" ] || continue
		grep -q -F -x "$d" "$base/home-before.txt" 2> /dev/null || made="$made $d;"
	done
	rm -f "$base/home-before.txt"
	say "left: no Guard folder or log, no eslogger, no process of this check, no decoy; left installed for later runs, by design:${kept:- nothing}"
	[ -z "$made" ] || say "left: the IDEs made these in admin's home during the runs, left as the apps left them:$made"
	;;
*)
	echo "get, extension, setup, run, guardlog, manual, manual-start, manual-stop, gather, clean or left" >&2
	exit 2
	;;
esac
