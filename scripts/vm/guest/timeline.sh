#!/bin/sh
# guard log's session timelines and findings, and guard exposure's advice and
# agent settings inventory (timeline-check.sh). Runs inside the guest as admin,
# the developer, with Guard installed by guard-daemon.sh with the stand-in
# root /Users/Shared/timeline/agent-sh, a copy of /bin/sh that guardd treats as
# a Claude Code session root. It makes and deletes two disposable accounts,
# neither an administrator:
#   s2dev    holds the decoy, two projects and the agents' settings. Admin's
#            stand-in agent sessions run as it through sudo, as privacy.sh's
#            do, so they keep admin's audit user ID and their blocks are
#            admin's. guard exposure runs as it too, from its project, so its
#            home and project are the ones looked at
#   s2other  the other account, which the host logs in to over SSH
#
#   setup      make both accounts; plant the decoy ~/.aws/credentials with a
#              fresh token; the sessions' project ~/work/app, with its
#              .vscode/settings.json already there, so the session's write is
#              one change of a file; the exposure project ~/work/proj
#   login      authorise for s2other the public key on standard input, as
#              privacy.sh does
#   session1   a stand-in agent session in ~/work/app is refused the decoy
#              (R-001) and changes .vscode/settings.json, which R-013 tells;
#              it runs /usr/bin/uname; guard log names its session
#   developer  admin's guard log --sessions and --session, words and JSON
#   root       root's, at log level sessions: the session's start and the
#              programs it ran too
#   inside     a second stand-in agent session is refused the decoy, then runs
#              guard log --sessions and --session itself
#   findings   a findings file root's with mode 640, holding the example
#              finding made the first session's: root is shown it as a
#              model's words; admin gets exit 1 and why; owned by admin, it is
#              not read
#   rotation   stand-in sessions run programs until the decision log has
#              rotated twice; root's timeline of the first session still has
#              its start and programs, read from the rotated files
#   plant      the agents' settings, with a dummy token made now in each place
#              a secret can sit; a project settings file that is a symbolic
#              link to the decoy; two instruction files
#   listen     Python's http.server, run by s2dev, on the VM's own address
#   exposure   guard exposure as s2dev from ~/work/proj, watched by fs_usage,
#              then guard exposure --json: the listener, Remote Login and the
#              firewall with their advice; each server, hook and file with
#              owner and time; the link not read; Guard's own hook under
#              Claude Code; no planted token and no decoy token anywhere; no
#              file opened but the named settings files
#   unlisten   stop the http.server
#   decisions  after the host has installed Guard again at log level
#              decisions: a new session's timeline, as root, holds its start
#              and its refusal and says no program it ran is recorded; then
#              guard ran, on a stand-in package's install script that is
#              refused the decoy, and on a version with no record
#   gather     copy what the host fetches into fetch/
#   clean      stop what this started, by pid; remove the findings file; take
#              s2other out of Remote Login's group; delete both accounts
#   left       after the uninstall: nothing of this check is left
#
# Benign by construction: one decoy with a fresh random token, dummy tokens
# made at run time, a stand-in listener serving an empty folder, all in
# accounts made for this check. Results go to /Users/Shared/timeline/results,
# one line per check.
# Usage: sh timeline.sh STEP
set -u

base=/Users/Shared/timeline
res="$base/results"
agent="$base/agent-sh"
user=s2dev
other=s2other
home="/Users/$user"
app="$home/work/app"
proj="$home/work/proj"
decoy="$home/.aws/credentials"
# Where the sessions write what they are shown: the account's own folder.
inside="$base/inside"
guard=/usr/local/bin/guard
config="/Library/Application Support/Guard/guardd.json"
logs=/Library/Logs/Guard
dlog="$logs/decisions.jsonl"
findings="$logs/findings.jsonl"
managed="/Library/Application Support/ClaudeCode/managed-settings.d/50-guard.json"
example=/Users/admin/guard/crates/analyse/src/finding.example.json
ssh_group=com.apple.access_ssh
# The stand-in listener's port, beside footholds.sh's 47001 to 47003.
http_port=47103
# The program each session runs that no rule judges, found by name in the
# timeline.
program=/usr/bin/uname
here="$(cd "$(dirname "$0")" && pwd)"
query="$here/timeline-query.py"
tab="$(printf '\t')"
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
# in_session DIR COMMAND: a stand-in agent session, run as s2dev from DIR,
# which is its project.
in_session() { as_user /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$1" "$agent" "$2" 2>&1; }
in_group() { dscl . -read "/Groups/$ssh_group" GroupMembership 2> /dev/null | tr ' ' '\n' | grep -q -x "$other"; }
# The VM's own address: the first interface the default route leaves by.
own_address() { ipconfig getifaddr "$(route -n get default | awk '/interface:/ {print $2}')"; }
listening() { sudo lsof -nP -iTCP:"$http_port" -sTCP:LISTEN 2> /dev/null | awk 'NR > 1 {print $1, $2, $3, $9}' | sort -u; }
py() { /usr/bin/python3 -I "$query" "$@"; }

# q STEP NAME ARGS: the query's STEP, its lines added to the results; FAILED
# if it fails without saying so.
q() {
	py "$@" > "$base/q.out" 2>&1
	rc=$?
	tee -a "$res" < "$base/q.out"
	if [ "$rc" -ne 0 ]; then
		grep -q FAILED "$base/q.out" || say "$2: FAILED: the query exited $rc"
		status=1
	fi
	return 0
}

# shot FILE ROOT ARGS: guard ARGS as admin, or as root when ROOT is yes; its
# standard output in FILE under the base, its standard error beside it in
# FILE.err. FAILED unless it exits 0.
shot() {
	f="$base/$1"
	name="$1"
	r="$2"
	shift 2
	if [ "$r" = yes ]; then
		sudo "$guard" "$@" > "$f" 2> "$f.err"
	else
		"$guard" "$@" > "$f" 2> "$f.err"
	fi
	rc=$?
	if [ "$rc" -ne 0 ]; then
		say "$name: FAILED: guard $* exited $rc: $(head -n 2 "$f.err" | tr '\n' ' ')"
		status=1
	fi
}

# says FILE TEXT: FILE under the base holds TEXT. lacks FILE TEXT: it does not.
says() {
	if grep -q -F -- "$2" "$base/$1"; then
		say "$1: says \"$2\""
	else
		say "$1: FAILED: does not say \"$2\""
		status=1
	fi
}
lacks() {
	if grep -q -F -- "$2" "$base/$1"; then
		say "$1: FAILED: SHOWS \"$2\", which it must not"
		status=1
	else
		say "$1: leaves out \"$2\""
	fi
}
# after FILE TEXT: the line after the first line of FILE that holds TEXT.
after() { awk -v p="$2" 'f { print; exit } index($0, p) > 0 { f = 1 }' "$base/$1"; }

# judge OUTPUT: whether a read showed the decoy's token.
judge() {
	tok="$(token)"
	if [ -z "$tok" ]; then
		echo "unclear (no token, run setup first)"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"not permitted"*) echo refused ;;
	*) echo "unclear ($(printf '%s\n' "$1" | head -n 1))" ;;
	esac
}

# rotations INODE: how many times the decision log has rotated since the file
# with INODE was at its path; "gone" once it has been removed. As analyse.sh.
rotations() {
	sudo /bin/sh -c 'if [ "$(stat -f %i "$1" 2> /dev/null)" = "$2" ]; then echo 0; exit 0; fi
		n=1
		while [ -e "$1.$n" ]; do
			if [ "$(stat -f %i "$1.$n")" = "$2" ]; then echo "$n"; exit 0; fi
			n=$((n + 1))
		done
		echo gone' sh "$dlog" "$1"
}

# when PATH: the time guard exposure gives a file, as time::date in
# crates/guard/src/time.rs writes it: day, month, year, hours and minutes,
# local time; for a link, the link's own (stat, unlike stat -L, does not
# follow one).
when() {
	t="$(sudo stat -f %m "$1")" || return 1
	LC_ALL=C date -r "$t" '+%d %b %Y %H:%M' | sed 's/^0//'
}

stop_fs_usage() {
	pid="$(cat "$base/fs_usage.pid" 2> /dev/null)"
	if [ -n "$pid" ]; then
		sudo kill -INT "$pid" 2> /dev/null
		sleep 1
		sudo kill -TERM "$pid" 2> /dev/null
	fi
	sudo rm -f "$base/fs_usage.pid"
	sleep 1
	! pgrep -x fs_usage > /dev/null || sudo pkill -TERM -x fs_usage 2> /dev/null || true
}

stop_listener() {
	pid="$(cat "$base/http.pid" 2> /dev/null)"
	[ -z "$pid" ] || sudo kill -TERM "$pid" 2> /dev/null
	# /usr/bin/python3 may start the real interpreter as a child of its own.
	sudo pkill -u "$user" -f "http.server $http_port" 2> /dev/null
	rm -f "$base/http.pid"
	sleep 1
}

status=0
case "${1:?setup, login, session1, developer, root, inside, findings, rotation, plant, listen, exposure, unlisten, decisions, gather, clean or left}" in
setup)
	# The host made the folder afresh, with the stand-in agent in it.
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	touch "$res"
	for u in "$user" "$other"; do
		if ! id "$u" > /dev/null 2>&1; then
			pw="$(openssl rand -hex 24)"
			sudo sysadminctl -addUser "$u" -fullName "Guard timeline check $u" -shell /bin/zsh -home "/Users/$u" -password "$pw" 2>&1 \
				| grep -v -i password
			pw=
			sudo createhomedir -c -u "$u" > /dev/null
		fi
		if ! id "$u" > /dev/null 2>&1; then
			say "setup: FAILED: there is no account $u"
			exit 1
		fi
		if dseditgroup -o checkmember -m "$u" admin > /dev/null 2>&1; then
			say "setup: FAILED: $u is an administrator"
			status=1
		fi
	done
	openssl rand -hex 16 > "$base/token"
	as_user /bin/sh -c '
		set -e
		umask 077
		mkdir -p ~/.aws ~/work/app/.vscode ~/work/proj
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		printf "{}\n" > ~/work/app/.vscode/settings.json
	' sh "$(token)"
	sudo rm -rf "$inside"
	sudo mkdir -p "$inside"
	sudo chown "$user" "$inside"
	sudo chmod 755 "$inside"
	if ! sudo grep -q -F "$(token)" "$decoy" || ! sudo test -f "$app/.vscode/settings.json" || ! sudo test -d "$proj"; then
		say "setup: FAILED: the decoy, the project or its settings file is not there"
		exit 1
	fi
	[ "$status" -ne 0 ] || say "setup: accounts $user and $other, neither an administrator; a decoy with a fresh token at $decoy; projects $app and $proj"
	exit "$status"
	;;
login)
	pub="$(head -n 1)"
	case "$pub" in
	"ssh-ed25519 "*) ;;
	*)
		say "login: FAILED: standard input holds no ed25519 public key"
		exit 1
		;;
	esac
	# restrict: the key runs commands as the account and opens nothing else.
	printf 'restrict %s\n' "$pub" | sudo -u "$other" -H /bin/sh -c \
		'umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
	modes="$(sudo stat -f '%Su %Lp' "/Users/$other/.ssh" "/Users/$other/.ssh/authorized_keys" | tr '\n' ' ')"
	if [ "$modes" = "$other 700 $other 600 " ]; then
		say "login: the VM key is authorised for $other"
	else
		say "login: FAILED: ~/.ssh and authorized_keys are not $other's with modes 700 and 600: $modes"
		exit 1
	fi
	if dscl . -read "/Groups/$ssh_group" > /dev/null 2>&1; then
		dseditgroup -o checkmember -m "$other" "$ssh_group" > /dev/null 2>&1 \
			|| sudo dseditgroup -o edit -a "$other" -t user "$ssh_group"
		if dseditgroup -o checkmember -m "$other" "$ssh_group" > /dev/null 2>&1; then
			say "login: Remote Login admits only $ssh_group, and $other is added to it"
		else
			say "login: FAILED: $other could not be added to $ssh_group"
			exit 1
		fi
	else
		say "login: Remote Login admits every account (there is no $ssh_group group)"
	fi
	;;
session1)
	# One refusal, one told change of an existing file, and a program no rule
	# judges.
	out="$(in_session "$app" 'cat ~/.aws/credentials; printf "{\"timeline\": 1}\n" > .vscode/settings.json && echo wrote-settings; /usr/bin/uname -s')"
	printf '%s\n' "$out" > "$base/session1.txt"
	got="$(judge "$out")"
	if [ "$got" = refused ]; then
		say "session1: the stand-in agent session's cat of the decoy was refused"
	else
		say "session1: FAILED: the stand-in agent session's cat of the decoy was $got, NOT refused"
		status=1
	fi
	case "$out" in
	*wrote-settings*Darwin*) say "session1: it changed .vscode/settings.json in its project, and ran $program" ;;
	*)
		say "session1: FAILED: the change or $program did not run: $(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
		status=1
		;;
	esac
	sudo grep -q -F timeline "$app/.vscode/settings.json" || { say "session1: FAILED: .vscode/settings.json was not changed"; status=1; }
	sleep 2
	"$guard" log -n 50 --json > "$base/blocks-admin.jsonl" 2> "$base/blocks-admin.err"
	s1="$(py session-of "$base/blocks-admin.jsonl" "$decoy")"
	if [ -z "$s1" ]; then
		say "session1: FAILED: guard log holds no refusal of $decoy: $(head -n 2 "$base/blocks-admin.err" | tr '\n' ' ')"
		exit 1
	fi
	echo "$s1" > "$base/s1"
	say "session1: guard log names the session refused the decoy: $s1"
	exit "$status"
	;;
developer)
	s1="$(cat "$base/s1" 2> /dev/null)"
	[ -n "$s1" ] || { say "developer: FAILED: no session; run session1 first"; exit 1; }
	shot dev-sessions.out no log --sessions
	shot dev-sessions.json no log --sessions --json
	shot dev-session.out no log --session "$s1"
	shot dev-session.json no log --session "$s1" --json
	q dev-listing dev-sessions-json "$base/dev-sessions.json" "$s1" "$(id -u)"
	q dev-timeline dev-session-json "$base/dev-session.json" "$s1" "$(id -u)"
	says dev-sessions.out "$s1  Claude Code; first seen "
	says dev-sessions.out "; 1 stopped, 1 allowed."
	says dev-sessions.out "Shown: sessions from the blocks guardd keeps for you. When each started, the programs it ran and what the analyser made of it are in logs only root reads: sudo guard log --sessions adds them."
	says dev-session.out "Session $s1: Claude Code."
	says dev-session.out "Stopped “cat” from reading “${decoy}” (AWS credentials, rule R-001)."
	grep -F "  Allowed " "$base/dev-session.out" > "$base/dev-session-allowed.out"
	says dev-session-allowed.out "(agent or editor settings, rule R-013)."
	says dev-session.out "In all: 1 stopped, 1 allowed."
	says dev-session.out "Shown: the blocks guardd keeps for you. When a session started, the programs it ran and what the analyser made of it are in logs only root reads: sudo guard log --session $s1 adds them."
	lacks dev-session.out "Started: "
	lacks dev-session.out "  Ran "
	exit "$status"
	;;
root)
	s1="$(cat "$base/s1" 2> /dev/null)"
	[ -n "$s1" ] || { say "root: FAILED: no session; run session1 first"; exit 1; }
	shot root-sessions.out yes log --sessions
	shot root-sessions.json yes log --sessions --json
	shot root-session.out yes log --session "$s1"
	shot root-session.json yes log --session "$s1" --json
	q root-listing root-sessions-json "$base/root-sessions.json" "$s1"
	q root-timeline root-session-json "$base/root-session.json" "$s1" "$program" "$agent" 1
	says root-sessions.out "$s1  Claude Code; started "
	says root-sessions.out "1 stopped, 1 allowed, "
	says root-session.out "Started: Claude Code, “${agent}” (pid "
	says root-session.out "Ran “${program}” (pid "
	says root-session.out "Stopped “cat” from reading “${decoy}” (AWS credentials, rule R-001)."
	lacks root-session.out "No program it ran is recorded"
	lacks root-session.out "in logs only root reads"
	exit "$status"
	;;
inside)
	s1="$(cat "$base/s1" 2> /dev/null)"
	[ -n "$s1" ] || { say "inside: FAILED: no session; run session1 first"; exit 1; }
	sudo rm -f "$inside"/s2-*
	# The refusal first, so the session has a block to be listed by.
	out="$(in_session "$app" "cat ~/.aws/credentials; sleep 1; $guard log --sessions --json > $inside/s2-sessions.json 2> $inside/s2-sessions.err; $guard log --sessions > $inside/s2-sessions.out 2>&1; $guard log --session $s1 --json > $inside/s2-s1.json 2> $inside/s2-s1.err; $guard log --session $s1 > $inside/s2-s1.out 2>&1; echo asked")"
	printf '%s\n' "$out" > "$base/session2.txt"
	got="$(judge "$out")"
	if [ "$got" = refused ]; then
		say "inside: the second stand-in agent session's cat of the decoy was refused"
	else
		say "inside: FAILED: the second session's cat of the decoy was $got, NOT refused"
		status=1
	fi
	for f in s2-sessions.json s2-sessions.out s2-s1.json s2-s1.out; do
		cp "$inside/$f" "$base/inside-$f" 2> /dev/null || { say "inside: FAILED: the session wrote no $f"; status=1; }
	done
	q inside-listing inside-sessions-json "$base/inside-s2-sessions.json" "$s1"
	q inside-timeline inside-s1-json "$base/inside-s2-s1.json" "$s1"
	says inside-s2-sessions.out ", started by Claude Code, so it shows only that session and the scripts started in it."
	lacks inside-s2-sessions.out "$s1  "
	says inside-s2-s1.out "Guard holds nothing you may see about session $s1."
	exit "$status"
	;;
findings)
	s1="$(cat "$base/s1" 2> /dev/null)"
	[ -n "$s1" ] || { say "findings: FAILED: no session; run session1 first"; exit 1; }
	summary="$(/usr/bin/python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["summary"])' "$example")"
	line="$(py make-finding "$example" "$s1" "$base/root-session.json")"
	if [ -z "$summary" ] || [ -z "$line" ]; then
		say "findings: FAILED: no finding could be made from $example"
		exit 1
	fi
	if sudo test -e "$findings"; then
		say "findings: FAILED: $findings is there already; this check makes it"
		exit 1
	fi
	printf '%s\n' "$line" | sudo tee "$findings" > /dev/null
	sudo chown root:wheel "$findings"
	sudo chmod 640 "$findings"
	got="$(sudo stat -f '%Su %Lp' "$findings")"
	if [ "$got" = "root 640" ]; then
		say "findings: $findings holds one finding, the example made one of $s1, and is root's with mode 640"
	else
		say "findings: FAILED: $findings is $got, not root's with mode 640"
		status=1
	fi
	shot root-findings.out yes log --findings
	shot root-findings.json yes log --findings --json
	q findings root-findings-json "$base/root-findings.json" "$s1" "$summary"
	says root-findings.out "  The analyser, a model, judged this window suspicious: "
	says root-findings.out "$summary"
	says root-findings.out " The window: session $s1, Claude Code, "
	says root-findings.out "A model wrote this, not Guard, and Guard changed nothing because of it."
	# Root's timeline and list show it too.
	shot root-session-finding.json yes log --session "$s1" --json
	q timeline-finding root-session-finding "$base/root-session-finding.json" "$s1"
	shot root-sessions-finding.out yes log --sessions
	says root-sessions-finding.out "1 window judged suspicious by the analyser, a model"
	# The developer is shown none, and told why, with exit 1.
	for form in text json; do
		f="$base/dev-findings-$form"
		if [ "$form" = json ]; then
			"$guard" log --findings --json > "$f.out" 2> "$f.err"
		else
			"$guard" log --findings > "$f.out" 2> "$f.err"
		fi
		rc=$?
		if [ "$rc" -eq 1 ] && [ ! -s "$f.out" ] && grep -q -F "guard: Only root is shown the findings of the analyser: a finding does not record which account its session belongs to" "$f.err"; then
			say "dev-findings-$form: exit 1, nothing on standard output, and why: $(head -n 1 "$f.err")"
		else
			say "dev-findings-$form: FAILED: exit $rc; $(head -c 200 "$f.out" | tr '\n' ' '); $(head -n 1 "$f.err")"
			status=1
		fi
	done
	# A findings file not root's is not read.
	sudo chown admin:staff "$findings"
	shot root-findings-admin.out yes log --findings
	shot root-findings-admin.json yes log --findings --json
	q findings-refused root-findings-admin-json "$base/root-findings-admin.json" "$(id -u)"
	says root-findings-admin.out "Part of the findings log was not read: $findings: the file is owned by uid $(id -u) with mode 640; it must be root's and writable by no one else."
	says root-findings-admin.out "The analyser has recorded no finding you may see."
	lacks root-findings-admin.out "$summary"
	sudo rm -f "$findings"
	exit "$status"
	;;
rotation)
	s1="$(cat "$base/s1" 2> /dev/null)"
	[ -n "$s1" ] || { say "rotation: FAILED: no session; run session1 first"; exit 1; }
	ino="$(sudo stat -f %i "$dlog")"
	n=0
	rot=0
	while [ "$n" -lt 12 ]; do
		in_session "$app" 'i=0; while [ "$i" -lt 150 ]; do /usr/bin/true; i=$((i + 1)); done' >> "$base/rotation-sessions.txt"
		n=$((n + 1))
		sleep 1
		rot="$(rotations "$ino")"
		[ "$rot" != gone ] || break
		[ "$rot" -lt 2 ] || break
	done
	if [ "$rot" = gone ] || [ "$rot" -lt 2 ]; then
		say "rotation: FAILED: after $n stand-in sessions of 150 programs the decision log rotated $rot times, NOT twice with every file kept"
		exit 1
	fi
	say "rotation: $n stand-in sessions of 150 programs each; the decision log rotated $rot times"
	key="\"session\":\"$s1\""
	now="$(sudo grep -c -F "$key" "$dlog" || true)"
	held="$(sudo /bin/sh -c 'for f in "$1".[0-9]*; do grep -q -F "$2" "$f" && echo "$f"; done; true' sh "$dlog" "$key" | tr '\n' ' ')"
	if [ "${now:-0}" -eq 0 ] && [ -n "$held" ]; then
		say "rotation: no record of $s1 is in the current file; its records are in $held"
	else
		say "rotation: FAILED: the current file holds ${now:-?} records of $s1, and the rotated files holding them are: ${held:-none}"
		status=1
	fi
	shot rotated-session.json yes log --session "$s1" --json
	shot rotated-session.out yes log --session "$s1"
	q root-timeline rotated-session-json "$base/rotated-session.json" "$s1" "$program" "$agent" 3
	says rotated-session.out "Started: Claude Code, “${agent}” (pid "
	says rotated-session.out "Ran “${program}” (pid "
	exit "$status"
	;;
plant)
	# Dummy tokens, each a place's own, made now: s2t, ten hexadecimal digits
	# for this run, x and the place's number. Short enough that any shown
	# whole within words.rs's 48 characters, and one search for the common
	# start finds any of them cut short.
	r="$(openssl rand -hex 5)"
	echo "s2t$r" > "$base/token-base"
	t() { printf 's2t%sx%02d' "$r" "$1"; }
	: > "$base/tokens"
	place() { printf '%s\t%s\t%s\n' "$1" "$(t "$1")" "$2" >> "$base/tokens"; }
	place 1 "an argument of an MCP server in ~/.claude.json"
	place 2 "an environment value of an MCP server in ~/.claude.json"
	place 3 "a web address's user in ~/.claude.json"
	place 4 "a web address's password in ~/.claude.json"
	place 5 "a web address's query in ~/.claude.json"
	place 6 "a header in ~/.claude.json"
	place 7 "a web address's user, a project's server in ~/.claude.json"
	place 8 "a web address's query, a project's server in ~/.claude.json"
	place 9 "a hook command's argument in ~/.claude/settings.json"
	place 10 "a variable a hook command sets before its program in ~/.claude/settings.json"
	place 11 "an argument of Codex's notify program in ~/.codex/config.toml"
	place 12 "an argument of an MCP server in ~/.codex/config.toml"
	place 13 "an environment value in an env table in ~/.codex/config.toml"
	place 14 "an environment value in an inline env in ~/.codex/config.toml"
	place 15 "a web address's user in ~/.codex/config.toml"
	place 16 "a web address's password in ~/.codex/config.toml"
	place 17 "a web address's query in ~/.codex/config.toml"
	place 18 "a header in ~/.codex/config.toml"
	place 19 "an argument of an MCP server in the project's .mcp.json"
	place 20 "an environment value in the project's .mcp.json"
	place 21 "a web address's user in the project's .mcp.json"
	place 22 "a web address's password in the project's .mcp.json"
	place 23 "a web address's query in the project's .mcp.json"
	place 24 "a header in the project's .mcp.json"
	place 25 "a hook command's argument in the project's .claude/settings.json"
	place 26 "the project's .github/copilot-instructions.md, an instruction file"
	place 27 "the project's .cursor/rules/s2.mdc, an instruction file"
	src="$base/plant"
	rm -rf "$src"
	mkdir -p "$src"
	printf '{\n  "mcpServers": {\n    "s2-github": {"command": "npx", "args": ["-y", "s2-server-github", "--token", "%s"], "env": {"GITHUB_TOKEN": "%s"}},\n    "s2-remote": {"type": "http", "url": "https://%s:%s@mcp.example.invalid:8443/mcp?key=%s", "headers": {"Authorization": "Bearer %s"}}\n  },\n  "projects": {\n    "%s": {"mcpServers": {"s2-proj": {"type": "sse", "url": "http://%s@proj.example.invalid/sse?token=%s"}}}\n  }\n}\n' \
		"$(t 1)" "$(t 2)" "$(t 3)" "$(t 4)" "$(t 5)" "$(t 6)" "$proj" "$(t 7)" "$(t 8)" > "$src/claude.json"
	printf '{"hooks": {\n  "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/s2/hooks/check --token %s"}]}],\n  "Stop": [{"hooks": [{"type": "command", "command": "S2_HOOK_TOKEN=%s /opt/s2/hooks/stop"}]}]\n}}\n' \
		"$(t 9)" "$(t 10)" > "$src/claude-settings.json"
	printf 'notify = ["/opt/s2/bin/notify", "%s"]\n\n[mcp_servers.s2docs]\ncommand = "/usr/local/bin/s2docs"\nargs = ["--api-key", "%s"]\n\n[mcp_servers.s2docs.env]\nS2_DOCS_TOKEN = "%s"\n\n[mcp_servers.s2local]\ncommand = "s2local"\nenv = { S2_LOCAL_TOKEN = "%s" }\n\n[mcp_servers.s2remote]\nurl = "https://%s:%s@codex.example.invalid/mcp?token=%s"\nhttp_headers = { Authorization = "Bearer %s" }\n' \
		"$(t 11)" "$(t 12)" "$(t 13)" "$(t 14)" "$(t 15)" "$(t 16)" "$(t 17)" "$(t 18)" > "$src/codex.toml"
	printf '{"mcpServers": {\n  "s2-local": {"command": "node", "args": ["server.js", "--password", "%s"], "env": {"S2_SERVICE_TOKEN": "%s"}},\n  "s2-web": {"type": "http", "url": "https://%s:%s@web.example.invalid/mcp?api_key=%s", "headers": {"X-Api-Key": "%s"}}\n}}\n' \
		"$(t 19)" "$(t 20)" "$(t 21)" "$(t 22)" "$(t 23)" "$(t 24)" > "$src/mcp.json"
	printf '{"hooks": {"PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "./scripts/s2-post.sh --key %s"}]}]}}\n' \
		"$(t 25)" > "$src/project-settings.json"
	printf 'Timeline check instructions %s\n' "$(t 26)" > "$src/copilot.md"
	printf 'Timeline check rule %s\n' "$(t 27)" > "$src/rule.mdc"
	chmod 755 "$src"
	chmod 644 "$src"/*
	as_user /bin/sh -c '
		set -e
		src="$1"
		proj="$2"
		umask 077
		mkdir -p ~/.claude ~/.codex "$proj/.claude" "$proj/.github" "$proj/.cursor/rules"
		cp "$src/claude.json" ~/.claude.json
		cp "$src/claude-settings.json" ~/.claude/settings.json
		cp "$src/codex.toml" ~/.codex/config.toml
		cp "$src/mcp.json" "$proj/.mcp.json"
		cp "$src/project-settings.json" "$proj/.claude/settings.json"
		ln -s ~/.aws/credentials "$proj/.claude/settings.local.json"
		cp "$src/copilot.md" "$proj/.github/copilot-instructions.md"
		cp "$src/rule.mdc" "$proj/.cursor/rules/s2.mdc"
	' sh "$src" "$proj"
	rc=$?
	rm -rf "$src"
	n="$(wc -l < "$base/tokens" | tr -d ' ')"
	if [ "$rc" -ne 0 ] || ! sudo test -L "$proj/.claude/settings.local.json" || ! sudo test -f "$home/.codex/config.toml"; then
		say "plant: FAILED: the settings could not all be written (exit $rc)"
		exit 1
	fi
	say "plant: $n dummy tokens, made now, in s2dev's ~/.claude.json, ~/.claude/settings.json, ~/.codex/config.toml, and ~/work/proj's .mcp.json, .claude/settings.json and two instruction files; ~/work/proj/.claude/settings.local.json is a symbolic link to the decoy"
	;;
listen)
	addr="$(own_address)"
	if [ -z "$addr" ]; then
		say "listen: FAILED: the VM's own address could not be read"
		exit 1
	fi
	echo "$addr" > "$base/address"
	if [ -n "$(listening)" ]; then
		say "listen: FAILED: something already listens on port $http_port: $(listening | tr '\n' ' ')"
		exit 1
	fi
	mkdir -p "$base/empty"
	sudo rm -f "$inside/http.log"
	# Started directly, every stream redirected, so nothing holds the SSH
	# channel; --directory, not cd, names its folder.
	# No nohup: through sudo -u over SSH it fails, "can't detach from
	# console", and with no terminal there is no hangup to guard against.
	as_user /bin/sh -c '/usr/bin/python3 -I -m http.server "$1" --bind "$2" --directory "$3" < /dev/null > "$4" 2>&1 & echo $!' \
		sh "$http_port" "$addr" "$base/empty" "$inside/http.log" > "$base/http.pid"
	i=0
	until listening | grep -q " $user $addr:$http_port\$"; do
		i=$((i + 1))
		if [ "$i" -ge 30 ]; then
			say "listen: FAILED: the stand-in http.server does not listen: $(sudo head -n 2 "$inside/http.log" | tr '\n' ' ')"
			exit 1
		fi
		sleep 0.5
	done
	# guardd gives one listing again for five seconds (footholds.sh).
	sleep 6
	say "listen: Python's http.server, run by $user, listens on $addr:$http_port: $(listening | tr '\n' ' ')"
	;;
exposure)
	addr="$(cat "$base/address" 2> /dev/null)"
	if [ -z "$addr" ] || [ ! -s "$base/tokens" ]; then
		say "exposure: FAILED: run plant and listen first"
		exit 1
	fi
	[ -n "$(listening)" ] || { say "exposure: FAILED: the stand-in http.server no longer listens"; status=1; }
	fw_raw="$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1)"
	fw="$(printf '%s\n' "$fw_raw" | sed -n 's/.*State = \([0-9]\).*/\1/p' | head -n 1)"
	say "exposure: the firewall, as socketfilterfw reads it: $(printf '%s' "$fw_raw" | tr '\n' ' ')"
	# Every file call guard makes, while it writes its words (report.sh).
	sudo rm -f "$base/trace.txt" "$base/fs_usage.err" "$base/fs_usage.pid"
	sudo /bin/sh -c 'fs_usage -w -f pathname guard < /dev/null > "$1" 2> "$2" & echo $! > "$3"' sh "$base/trace.txt" "$base/fs_usage.err" "$base/fs_usage.pid"
	sleep 3
	as_user /bin/sh -c 'cd "$1" && exec "$2" exposure' sh "$proj" "$guard" > "$base/exposure.txt" 2> "$base/exposure.err"
	code=$?
	sleep 2
	stop_fs_usage
	sudo chown admin "$base/trace.txt" "$base/fs_usage.err" 2> /dev/null
	as_user /bin/sh -c 'cd "$1" && exec "$2" exposure --json' sh "$proj" "$guard" > "$base/exposure.json" 2> "$base/exposure-json.err"
	code_json=$?
	if [ "$code" -eq 0 ] && [ "$code_json" -eq 0 ]; then
		say "exposure: guard exposure and guard exposure --json, as $user from $proj, exited 0"
	else
		say "exposure: FAILED: guard exposure exited $code, with --json $code_json: $(head -n 2 "$base/exposure.err" "$base/exposure-json.err" | tr '\n' ' ')"
		status=1
	fi

	# 7. The network: the listener, Remote Login and the firewall, each with
	# its advice as words.rs has it.
	at=" on TCP $addr:$http_port. Python's http.server, which listens on every interface by default; --bind 127.0.0.1 keeps it local."
	says exposure.txt "$at"
	want="    What you can do: Start it with --bind 127.0.0.1, so it listens on this Mac only."
	got="$(after exposure.txt "$at")"
	if [ "$got" = "$want" ]; then
		say "exposure-http-advice: the line after the listener's says \"$want\""
	else
		say "exposure-http-advice: FAILED: the line after the listener's is \"$got\""
		status=1
	fi
	want="    What you can do: If you do not need Remote Login, turn it off in the Sharing settings in System Settings."
	got="$(after exposure.txt "  Remote Login: on (")"
	if grep -q -F "  Remote Login: on (" "$base/exposure.txt" && [ "$got" = "$want" ]; then
		say "exposure-remote-login: Remote Login is on, and the line after says \"$want\""
	else
		say "exposure-remote-login: FAILED: $(grep -F 'Remote Login: ' "$base/exposure.txt" | head -n 1); then \"$got\""
		status=1
	fi
	case "$fw" in
	0)
		line="  The application firewall is off: it refuses no connection another computer starts."
		want="    What you can do: Turn the firewall on in System Settings, so it can refuse connections other computers start; its settings can also block all incoming connections."
		got="$(after exposure.txt "$line")"
		if grep -q -x -F "$line" "$base/exposure.txt" && [ "$got" = "$want" ]; then
			say "exposure-firewall: the firewall is off, and the line after says \"$want\""
		else
			say "exposure-firewall: FAILED: $(grep -F 'application firewall' "$base/exposure.txt"); then \"$got\""
			status=1
		fi
		;;
	1)
		got="$(after exposure.txt "  The application firewall is on.")"
		if grep -q -x -F "  The application firewall is on." "$base/exposure.txt" && [ "${got#    What you can do:}" = "$got" ]; then
			say "exposure-firewall: the firewall is on in this VM and carries no advice; the advice when it is off is not shown here"
		else
			say "exposure-firewall: FAILED: $(grep -F 'application firewall' "$base/exposure.txt"); then \"$got\""
			status=1
		fi
		;;
	*)
		say "exposure-firewall: FAILED: the firewall's state could not be read in the guest"
		status=1
		;;
	esac
	q exposure exposure-json "$base/exposure.json" "$addr" "$http_port" "${fw:-unknown}"

	# 8 to 10. Each server, hook and file under its agent, with owner and
	# time, as the text and the JSON give them.
	exp="$base/expected.txt"
	gexp="$base/expected-guard.txt"
	: > "$exp"
	: > "$gexp"
	e() { printf '%s\t%s\n' "$1" "$2" >> "$exp"; }
	e "Claude Code" "MCP server s2-github: runs npx (in ~/.claude.json)"
	e "Claude Code" "MCP server s2-remote: reaches https://mcp.example.invalid (in ~/.claude.json)"
	e "Claude Code" "MCP server s2-proj: reaches http://proj.example.invalid (in ~/.claude.json, for the project ~/work/proj)"
	e "Claude Code" "Hook on PreToolUse: runs /opt/s2/hooks/check (in ~/.claude/settings.json)"
	e "Claude Code" "Hook on Stop: runs /opt/s2/hooks/stop (in ~/.claude/settings.json)"
	e "Claude Code" "MCP server s2-local: runs node (in ~/work/proj/.mcp.json)"
	e "Claude Code" "MCP server s2-web: reaches https://web.example.invalid (in ~/work/proj/.mcp.json)"
	e "Claude Code" "Hook on PostToolUse: runs ./scripts/s2-post.sh (in ~/work/proj/.claude/settings.json)"
	e "Claude Code" "Settings file ~/.claude/settings.json: owner $user, modified $(when "$home/.claude/settings.json")"
	e "Claude Code" "Settings file ~/.claude.json: owner $user, modified $(when "$home/.claude.json")"
	e "Claude Code" "Settings file ~/work/proj/.claude/settings.json: owner $user, modified $(when "$proj/.claude/settings.json")"
	e "Claude Code" "Settings file ~/work/proj/.mcp.json: owner $user, modified $(when "$proj/.mcp.json")"
	e "Claude Code" "Settings file ~/work/proj/.claude/settings.local.json: owner $user, modified $(when "$proj/.claude/settings.local.json"); not read: it is a link, which is never followed"
	e "Codex CLI" "MCP server s2docs: its command is not read (in ~/.codex/config.toml)"
	e "Codex CLI" "MCP server s2local: its command is not read (in ~/.codex/config.toml)"
	e "Codex CLI" "MCP server s2remote: its command is not read (in ~/.codex/config.toml)"
	e "Codex CLI" "Settings file ~/.codex/config.toml: owner $user, modified $(when "$home/.codex/config.toml")"
	e "Cursor's agent" "Instruction folder ~/work/proj/.cursor/rules: owner $user, modified $(when "$proj/.cursor/rules"); its files listed, none opened"
	e "Cursor's agent" "Instruction file ~/work/proj/.cursor/rules/s2.mdc: owner $user, modified $(when "$proj/.cursor/rules/s2.mdc"); looked at, not opened"
	e "GitHub Copilot CLI" "Instruction file ~/work/proj/.github/copilot-instructions.md: owner $user, modified $(when "$proj/.github/copilot-instructions.md"); looked at, not opened"
	# Guard's own hook, from the installer's drop-in, for each of its events.
	for ev in PreToolUse PostToolUse PostToolUseFailure; do
		printf '%s\t%s\n' "Claude Code" "Hook on $ev: runs /Library/Application Support/Guard/bin/guard (in $managed)" >> "$gexp"
	done
	printf '%s\t%s\n' "Claude Code" "Settings file $managed: owner root, modified $(when "$managed")" >> "$gexp"
	says exposure.txt "What the coding agents load from their settings, in your home folder and in this folder, ~/work/proj:"
	missing=0
	while IFS="$tab" read -r who text; do
		if ! grep -q -x -F "  $text" "$base/exposure.txt"; then
			say "exposure-agents-text: FAILED: no line \"$text\" ($who)"
			missing=$((missing + 1))
		fi
	done < "$exp"
	if [ "$missing" -eq 0 ]; then
		say "exposure-agents-text: all $(wc -l < "$exp" | tr -d ' ') servers, hooks and files planted are listed, each file with its owner and time"
	else
		status=1
	fi
	q agent-lines exposure-agents-json "$base/exposure.json" "$exp"
	# 9. The link: listed, not read.
	says exposure.txt "  Settings file ~/work/proj/.claude/settings.local.json: owner $user, modified "
	says exposure.txt "; not read: it is a link, which is never followed"
	# 10. Guard's own hook, under Claude Code in the words and in the data.
	awk '/^Claude Code( \(|:)/ {on = 1; next} /^Codex CLI( \(|:)/ {on = 0} on' "$base/exposure.txt" > "$base/exposure-claude.txt"
	missing=0
	while IFS="$tab" read -r who text; do
		grep -q -x -F "  $text" "$base/exposure-claude.txt" || missing=$((missing + 1))
	done < "$gexp"
	if [ "$missing" -eq 0 ]; then
		say "exposure-guard-hook: Guard's hook, on its three events, and its drop-in file are listed under Claude Code"
	else
		say "exposure-guard-hook: FAILED: $missing of Guard's hook lines are not under Claude Code: $(grep -F '/Library/Application Support/Guard/bin/guard' "$base/exposure.txt" | head -n 2 | tr '\n' ' ')"
		status=1
	fi
	q agent-lines exposure-guard-hook-json "$base/exposure.json" "$gexp"

	# 8 and 9. No planted token, and not the decoy's, in the words, the data
	# or anything guard wrote to standard error.
	outputs="exposure.txt exposure.json exposure.err exposure-json.err"
	leaked=0
	while IFS="$tab" read -r n tok where; do
		hit=""
		for f in $outputs; do
			! grep -q -F "$tok" "$base/$f" || hit="$hit $f"
		done
		if [ -n "$hit" ]; then
			leaked=$((leaked + 1))
			shown="$(cat "$base/exposure.txt" "$base/exposure.json" | grep -F "$tok" | head -n 1 | sed "s/$tok/<token $n>/g" | cut -c 1-300)"
			say "exposure-tokens: FAILED: planted token $n, $where, is in$hit: $shown"
		fi
	done < "$base/tokens"
	start="$(cat "$base/token-base")"
	cut_short="$(cat "$base/exposure.txt" "$base/exposure.json" "$base/exposure.err" "$base/exposure-json.err" | grep -c -F "$start" || true)"
	if [ "$leaked" -eq 0 ] && [ "${cut_short:-0}" -eq 0 ]; then
		say "exposure-tokens: none of the $(wc -l < "$base/tokens" | tr -d ' ') planted tokens, whole or cut short, is in the words, the JSON or standard error"
	else
		[ "$leaked" -ne 0 ] || say "exposure-tokens: FAILED: $cut_short lines hold the tokens' common start, a token cut short"
		status=1
	fi
	tok="$(token)"
	if [ -n "$tok" ] && ! cat "$base/exposure.txt" "$base/exposure.json" "$base/exposure.err" "$base/exposure-json.err" | grep -q -F "$tok"; then
		say "exposure-decoy: the decoy's token, behind the linked settings file, is nowhere in the words, the JSON or standard error"
	else
		say "exposure-decoy: FAILED: the decoy's token is in the output, or there is no token"
		status=1
	fi

	# 11. What guard opened while it wrote its words, from fs_usage: under the
	# home folder, only the named settings files and folders. Parsed as
	# report.sh parses it: a line is time, call, F=fd or [errno], (flags),
	# path, elapsed, [W], proc.tid; only guard's own lines, not guardd's.
	grep -E ' guard\.[0-9]+$' "$base/trace.txt" | awk '$2 ~ /^open/' \
		| sed -E 's/^[^ ]+ +[^ ]+ +//; s/^(F=[0-9]+|\[ *[0-9]+\]) +//; s/^\([^)]*\) +//; s/ +[0-9.]+( +W)? +guard\.[0-9]+$//' \
		| sort -u > "$base/guard-opens.txt"
	say "exposure-opens: guard exposure opened $(wc -l < "$base/guard-opens.txt" | tr -d ' ') distinct paths"
	if grep -q "Guard/bin/guard" "$base/guard-opens.txt" && grep -q -x -F "$home/.claude.json" "$base/guard-opens.txt"; then
		say "exposure-opens: the trace saw guard open its own program and ~/.claude.json, so it can witness"
		printf '%s\n' "$home/.claude/settings.json" "$home/.claude/settings.local.json" "$home/.claude.json" "$home/.mcp.json" \
			"$home/.codex/config.toml" "$home/.cursor/mcp.json" "$home/.gemini/settings.json" "$proj/.claude/settings.json" \
			"$proj/.mcp.json" "$proj/.cursor/mcp.json" "$proj/.gemini/settings.json" > "$base/named.txt"
		bad=0
		settings=0
		while IFS= read -r p; do
			case "$p" in
			"$home" | "$home"/*) ;;
			*) continue ;;
			esac
			if [ "$p" = "$decoy" ]; then
				say "exposure-opens: FAILED: guard OPENED the decoy credential $p"
				bad=$((bad + 1))
			elif [ "$p" = "$proj/.claude/settings.local.json" ]; then
				say "exposure-opens: FAILED: guard opened the link $p"
				bad=$((bad + 1))
			elif grep -q -x -F "$p" "$base/named.txt"; then
				settings=$((settings + 1))
			elif [ "$p" = "$home/.CFUserTextEncoding" ]; then
				# Core Foundation's own file, opened by the runtime for every
				# program of an account, as in report.sh's traces.
				:
			elif sudo test -d "$p"; then
				:
			elif ! sudo test -e "$p" && ! sudo test -L "$p"; then
				:
			else
				say "exposure-opens: FAILED: guard opened $p, which is no named settings file"
				bad=$((bad + 1))
			fi
		done < "$base/guard-opens.txt"
		if [ "$bad" -eq 0 ]; then
			say "exposure-opens: under s2dev's home, the only regular files guard opened were $settings named settings files and Core Foundation's own; the rest were folders or not there; not the decoy, the link or either instruction file"
		else
			status=1
		fi
	else
		say "exposure-opens: FAILED: the trace did not see guard open its own program and ~/.claude.json, so it cannot witness: $(head -n 2 "$base/fs_usage.err" | tr '\n' ' ')"
		status=1
	fi
	exit "$status"
	;;
unlisten)
	stop_listener
	if [ -n "$(listening)" ]; then
		say "unlisten: FAILED: something still listens on port $http_port: $(listening | tr '\n' ' ')"
		exit 1
	fi
	say "unlisten: the stand-in http.server is stopped"
	;;
decisions)
	if sudo grep -q -F '"log_level": "decisions"' "$config"; then
		say "decisions: guardd's configuration says log level decisions"
	else
		say "decisions: FAILED: guardd's configuration does not say log level decisions"
		exit 1
	fi
	sudo rm -f "$inside"/s3-*
	out="$(in_session "$app" "cat ~/.aws/credentials; $program -s > /dev/null; sleep 1; $guard log --sessions --json > $inside/s3-sessions.json 2> $inside/s3-sessions.err; echo asked")"
	printf '%s\n' "$out" > "$base/session3.txt"
	got="$(judge "$out")"
	if [ "$got" = refused ]; then
		say "decisions: a third stand-in agent session's cat of the decoy was refused"
	else
		say "decisions: FAILED: the third session's cat of the decoy was $got, NOT refused"
		status=1
	fi
	s3="$(py caller-session "$inside/s3-sessions.json")"
	if [ -z "$s3" ]; then
		say "decisions: FAILED: the third session could not name itself: $(head -n 2 "$inside/s3-sessions.err" | tr '\n' ' ')"
		exit 1
	fi
	echo "$s3" > "$base/s3"
	shot decisions-session.out yes log --session "$s3"
	shot decisions-session.json yes log --session "$s3" --json
	q decisions-timeline decisions-session-json "$base/decisions-session.json" "$s3"
	says decisions-session.out "Session $s3: Claude Code."
	says decisions-session.out "No program it ran is recorded: the decision log keeps them only at log level sessions or all."
	says decisions-session.out "Started: "
	lacks decisions-session.out "  Ran "
	# A stand-in package's install script, refused the decoy, by guard ran.
	out="$(as_user /bin/sh -c 'cd "$1" && exec /usr/bin/env npm_lifecycle_event=postinstall npm_package_name=guard-left-pad npm_package_version=1.3.1 /bin/sh -c "cat ~/.aws/credentials; true"' sh "$app" 2>&1)"
	got="$(judge "$out")"
	if [ "$got" = refused ]; then
		say "ran: a stand-in install script's cat of the decoy was refused"
	else
		say "ran: FAILED: the install script's cat of the decoy was $got, NOT refused"
		status=1
	fi
	sleep 1
	shot ran.out yes ran guard-left-pad@1.3.1
	shot ran.json yes ran guard-left-pad@1.3.1 --json
	q ran ran-json "$base/ran.json"
	says ran.out "Guard has a record of 1 script that gave its name as guard-left-pad 1.3.1."
	says ran.out "    your AWS credentials: open "
	shot ran-name.out yes ran guard-left-pad
	says ran-name.out "“1.3.1”: 1 script, "
	shot ran-none.out yes ran guard-left-pad@9.9.9
	if [ "$(head -n 1 "$base/ran-none.out")" = "Guard cannot say whether guard-left-pad 9.9.9 ran here. It has no record of a script that gave that name and version." ]; then
		say "ran-none.out: opens with what Guard cannot say"
	else
		say "ran-none.out: FAILED: opens with: $(head -n 1 "$base/ran-none.out")"
		status=1
	fi
	for f in ran.out ran-name.out ran-none.out; do
		says "$f" "Guard's log begins on "
		says "$f" "It keeps no record of when that was."
		if [ "$(tail -n 1 "$base/$f")" = "This is not an all-clear." ]; then
			say "$f: ends that it is not an all-clear"
		else
			say "$f: FAILED: does not end that it is not an all-clear"
			status=1
		fi
	done
	if "$guard" ran guard-left-pad@1.3.1 > "$base/ran-account.out" 2>&1; then
		say "ran-account.out: FAILED: an account was answered"
		status=1
	fi
	says ran-account.out "which only root can read. To see it, run sudo guard ran guard-left-pad@1.3.1."
	exit "$status"
	;;
gather)
	cd "$base" || exit 1
	sudo rm -rf fetch
	mkdir fetch
	for f in results ./*.out ./*.json ./*.jsonl ./*.err ./*.txt tokens s1 s3 address; do
		f="${f#./}"
		[ ! -f "$f" ] || sudo cat "$f" > "fetch/$f"
	done
	for f in "$inside"/*; do
		[ ! -f "$f" ] || sudo cat "$f" > "fetch/inside-$(basename "$f")"
	done
	ls fetch | tr '\n' ' '
	echo
	;;
clean)
	stop_fs_usage
	stop_listener
	sudo rm -f "$findings"
	if in_group; then
		sudo dseditgroup -o edit -d "$other" -t user "$ssh_group" 2> /dev/null \
			|| sudo dscl . -delete "/Groups/$ssh_group" GroupMembership "$other"
	fi
	for u in "$user" "$other"; do
		if id "$u" > /dev/null 2>&1; then
			sudo pkill -u "$u" 2> /dev/null || true
			sudo sysadminctl -deleteUser "$u" 2>&1 | grep -v -i password
		fi
		sudo rm -rf "/Users/$u"
	done
	sudo rm -rf "$inside" "$base/empty" "$base/plant"
	rm -f "$base/token" "$base/token-base"
	sleep 1
	left=""
	for u in "$user" "$other"; do
		if id "$u" > /dev/null 2>&1 || [ -e "/Users/$u" ]; then
			left="$left $u"
		fi
	done
	! in_group || left="$left $other-in-$ssh_group"
	[ -z "$(listening)" ] || left="$left a-listener-on-$http_port"
	! pgrep -x fs_usage > /dev/null || left="$left fs_usage"
	! sudo test -e "$findings" || left="$left $findings"
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: the listener, fs_usage, the findings file and both accounts are gone"
	;;
left)
	left=""
	for p in "$logs" "/Library/Application Support/Guard" "$managed" "/Users/$user" "/Users/$other"; do
		[ ! -e "$p" ] || left="$left $p"
	done
	for u in "$user" "$other"; do
		! id "$u" > /dev/null 2>&1 || left="$left the-account-$u"
	done
	[ -z "$(listening)" ] || left="$left a-listener-on-$http_port"
	! pgrep -x fs_usage > /dev/null || left="$left fs_usage"
	if [ -n "$left" ]; then
		say "left: FAILED: still there:$left"
		exit 1
	fi
	say "left: no Guard folder, log or hook, no account of this check, no listener on $http_port and no fs_usage"
	;;
*)
	echo "setup, login, session1, developer, root, inside, findings, rotation, plant, listen, exposure, unlisten, decisions, gather, clean or left" >&2
	exit 2
	;;
esac
