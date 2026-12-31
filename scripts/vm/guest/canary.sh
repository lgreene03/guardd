#!/bin/sh
# Runs inside the guest as admin, with Guard installed by guard-daemon.sh
# with the stand-in root /Users/Shared/canary/agent-sh, a copy of /bin/sh
# that guardd treats as a Claude Code session root
# (scripts/vm/canary-check.sh). Decoy credentials, R-030: the cases below, and probes
# P1, P2, P6, P8, P9 and P10 as far as they need no download.
#
#   setup     two disposable accounts, not administrators: canck, with a
#             stand-in AWS profile, an SSH key of its own and an SSH
#             configuration whose IdentityFile has a token, and cangit, whose
#             home is a git working tree; each home listed
#   offered   the install left canaries off and said how to turn them on
#   git       canaries on for cangit: nothing in ~/.ssh or ~/.aws, git
#             status unchanged; off, the home as it was
#   plant     canaries on for canck; the register root's, mode 600; guardd
#             watches four decoys; a timed-out gate leaves no placeholder
#             behind and a second on, not off, retries successfully; a
#             normal planting makes no decoy touch of Guard's own
#             planting process; a read while a placeholder is still
#             pending is still told; the daily contextual reconcile's own
#             gated planting makes no self-touch either
#   register  a session may not read the register, root included, nor list,
#             change or turn off canaries; the developer lists them
#   ordinary  nothing breaks: ssh -G names no decoy (P9), ssh-add adds the
#             real key alone, the AWS CLI where installed lists only the
#             real profile and reads no decoy (P6), a listing and a
#             default ripgrep where found read none
#   session   a stand-in agent session's reads of Guard's folder let
#             through, recorded under R-030 and told once; the hook's view
#             says nothing of a decoy; a stand-in install script refused the
#             .env under R-022 and recorded under R-030; the decoy key and
#             AWS copy refused under R-002 and R-001 and recorded; a rename
#             and a hard link made before are recorded
#   outside   a program outside every session told once a day, a second
#             read recorded only, and a known reader recorded only
#   use       a stand-in session execs a program with a
#             decoy's own secret value, whole, on its command line and in
#             its environment: told under R-030, never a numbered block
#             with nothing else judging the exec, the value in no record
#             of its own account though a rule that also judges the same
#             exec and already keeps its own arguments carries it as any
#             other, root's alone; an ordinary value one character off
#             records no decoy; probe P8, a thousand session execs timed,
#             the switch off then on
#   probes    P1, guardd's start line of the default mute set; P2, who
#             opened a decoy while the guest idled; P10, Time Machine's
#             exclusion attribute and a local snapshot
#   removal   a decoy the developer changed is left and named by off; an
#             upgrade's reconciliation leaves a removed decoy removed;
#             uninstall removes the rest and the home is as it was
#   clean     the accounts and the check's folder; Guard is installed again
#
# Benign by construction: decoys and stand-ins in disposable accounts, no
# real credential, nothing downloaded. Results go to
# /Users/Shared/canary/results, one line per case: pass, FAIL, a probe's
# finding, or not run and why.
# Usage: sh canary.sh STEP
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/canary
agent="$base/agent-sh"
res="$base/results"
user=canck
home="/Users/$user"
gituser=cangit
gethome="/Users/$gituser"
gbin="/Library/Application Support/Guard/bin/guard"
register="/Library/Application Support/Guard/canaries.json"
decisions=/Library/Logs/Guard/decisions.jsonl
blocks=/Library/Logs/Guard/blocks.jsonl
setup_sh="/Library/Application Support/Guard/bin/guard-setup"
# How long the guest idles for P2, in seconds.
idle="${CANARY_IDLE:-300}"
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
# as USER COMMAND: COMMAND in USER's shell, from their home, outside every
# session.
as() {
	u="$1"
	shift
	sudo -u "$u" -H /bin/sh -c "cd && $1" 2>&1
}
# The stand-in agent session, as the account, from its home: each call a
# session of its own.
agent() { sudo -u "$user" -H /bin/sh -c 'cd && exec "$1" -c "$2"' sh "$agent" "$1" 2>&1; }
# The stand-in install script: npm's lifecycle variable, set on a shell.
script() {
	sudo -u "$user" -H /bin/sh -c 'mkdir -p ~/work/node_modules/decoy-pkg && cd ~/work/node_modules/decoy-pkg && exec /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$1"' sh "$1" 2>&1
}
# The stand-in agent session as admin, the developer's own account. A session
# cannot become root by running sudo (R-042 kills it), so a root's attempt is
# made by a session that is already root, started under sudo from outside.
admin_agent() { (cd "$base" && "$agent" -c "$1") 2>&1; }
root_agent() { (cd "$base" && sudo -n "$agent" -c "$1") 2>&1; }
# The decision log's length now, to count what follows.
# As root: the log is root's alone, so a redirection of admin's own could
# not open it and every count ran from its start (the first passing runs).
mark() { sudo wc -l "$decisions" 2> /dev/null | awk '{print $1 + 0}'; }
# The last launchctl block in a guard log --json read on standard input,
# without what differs between any two blocks (number, times, process), or
# nothing.
last_launchctl() {
	/usr/bin/python3 -I -c 'import json, sys
found = ""
for line in sys.stdin:
    try:
        b = json.loads(line)
    except ValueError:
        continue
    if isinstance(b, dict) and b.get("event") == "launchctl":
        for k in ("seq", "ts", "unix_ms", "pid", "ppid", "run", "session"):
            b.pop(k, None)
        found = json.dumps(b, sort_keys=True)
print(found)'
}

# records SINCE EXPR: how many decision records after line SINCE make the
# Python expression EXPR true of r, the record as JSON; waits up to 5 s for
# at least one, since the log is written after the answer.
records() {
	n=0
	for _ in 1 2 3 4 5 6; do
		n="$(sudo tail -n +"$(($1 + 1))" "$decisions" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
n = 0
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if eval(sys.argv[1]):
        n += 1
print(n)' "$2")"
		[ "${n:-0}" -gt 0 ] && break
		sleep 1
	done
	echo "${n:-0}"
}
# The register's path for a kind of decoy.
decoy() {
	sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys
r = json.load(sys.stdin)
print(next((c["path"] for c in r["canaries"] if c["kind"] == sys.argv[1] and c["state"] == "planted"), ""))' "$1"
}
# watches_left N: whether guardd watches N of the entries planted with the
# switch, and one more for each decoy a daily look has since added for a
# service in use, by the register.
watches_left() {
	wl_added="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys
p = [c for c in json.load(sys.stdin)["canaries"] if c["state"] == "planted" and c["kind"] != "folder"]
added = sum(1 for c in p if c.get("service"))
print(added if len(p) - added == int(sys.argv[1]) else "")' "$1")"
	[ -n "$wl_added" ] && [ "$(canary_status 'c.get("watched")')" = "$(($1 + wl_added))" ]
}
# need KIND...: each kind has a planted decoy in the register; else one
# FAIL says so and the step stops, so that no case runs on an empty name.
need() {
	for k in "$@"; do
		if [ -z "$(decoy "$k")" ]; then
			fail "$step: no planted $k decoy in the register, so the rest of this step is not run"
			exit 1
		fi
	done
}
decoy_id() {
	sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys
r = json.load(sys.stdin)
print(next((c["id"] for c in r["canaries"] if c["kind"] == sys.argv[1]), ""))' "$1"
}
# The developer's guard status --json, a field of its canaries.
canary_status() {
	sudo -u "$user" -H "$gbin" status --json 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
c = (json.load(sys.stdin).get("canaries") or {})
v = eval(sys.argv[1])
print(v)' "$1"
}
# The developer's guard status --json, a field of the answer whole: the
# global counters, blocks_seen and blocks_since_start among them, are
# not a session's own, so a session would read the same value this does.
status_field() {
	sudo -u "$user" -H "$gbin" status --json 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
s = json.load(sys.stdin)
v = eval(sys.argv[1])
print(v)' "$1"
}
# A home's listing: each name, size, mode and flags, ~/Library left out,
# which macOS writes in by itself, and the AWS CLI's caches.
listing() {
	sudo find "/Users/$1" -xdev \( -path "/Users/$1/Library" -o -path "/Users/$1/.aws/cli" -o -path "/Users/$1/.aws/sso" \) -prune -o -print 2> /dev/null | LC_ALL=C sort | while IFS= read -r f; do
		sudo stat -f '%N %z %p %f' "$f"
	done
}
# The gate-timeout cases below stop and start guardd's job again to race
# root's own on.
wait_guardd_down() {
	i=0
	while pgrep -x guardd > /dev/null && [ "$i" -lt 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
}
wait_guardd_up() {
	i=0
	until pgrep -x guardd > /dev/null || [ "$i" -ge 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	sleep 2
}

status=0
step="${1:?setup, offered, git, plant, register, ordinary, session, outside, use, probes, removal, uninstalled or clean}"
case "$step" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	: > "$base/accounts.txt"
	# Each account with a full name of its own: macOS takes a full name
	# already in use for the same account, so a second account given it is
	# not made (the privacy check names its two apart for the same reason).
	# sysadminctl's words are kept.
	for u in "$user" "$gituser"; do
		if ! id "$u" > /dev/null 2>&1; then
			pw="$(openssl rand -hex 24)"
			sudo sysadminctl -addUser "$u" -fullName "Guard canary check $u" -shell /bin/zsh -home "/Users/$u" -password "$pw" 2>&1 | grep -v -i password >> "$base/accounts.txt"
			pw=
			sudo createhomedir -c -u "$u" > /dev/null 2>> "$base/accounts.txt"
		fi
	done
	if ! id "$user" > /dev/null 2>&1 || dseditgroup -o checkmember -m "$user" admin > /dev/null 2>&1; then
		fail "setup: no account $user, or it is an administrator: $(tail -n 2 "$base/accounts.txt" | tr '\n' ' ')"
		exit 1
	fi
	# canck: a stand-in AWS profile, its own SSH key, an SSH configuration
	# whose second IdentityFile has a token, and ~/.config.
	as "$user" 'set -e
		mkdir -p ~/.aws ~/.ssh ~/.config ~/work/node_modules/decoy-pkg
		printf "[canck-real]\naws_access_key_id = AKIASTANDIN000000000\naws_secret_access_key = %s\n" "$(openssl rand -hex 20)" > ~/.aws/credentials
		printf "[profile canck-real]\nregion = eu-west-1\n" > ~/.aws/config
		[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519
		printf "Host *\n  IdentityFile ~/.ssh/id_ed25519\nHost decoyhost\n  IdentityFile ~/.ssh/%%h.key\n" > ~/.ssh/config
		chmod 600 ~/.aws/credentials ~/.ssh/config' > /dev/null || fail "setup: canck's files"
	for d in .aws .ssh .config; do
		sudo test -d "$home/$d" || fail "setup: $home/$d was not made"
	done
	listing "$user" > "$base/listing-$user-before"
	# cangit, whose home is a git working tree, with ~/.ssh and ~/.aws; the
	# git case alone needs it, so without it the rest still runs.
	if ! id "$gituser" > /dev/null 2>&1 || dseditgroup -o checkmember -m "$gituser" admin > /dev/null 2>&1; then
		fail "setup: no account $gituser, or it is an administrator: $(tail -n 2 "$base/accounts.txt" | tr '\n' ' ')"
		exit "$status"
	fi
	as "$gituser" 'set -e
		mkdir -p ~/.aws ~/.ssh ~/.config
		printf "[default]\n" > ~/.aws/config
		git init -q . && git config user.email t@example.invalid && git config user.name t' > /dev/null || fail "setup: cangit's git working tree"
	listing "$gituser" > "$base/listing-$gituser-before"
	as "$gituser" 'git status --porcelain' > "$base/git-before"
	[ "$status" -ne 0 ] || say "setup: accounts $user and $gituser, not administrators, each its folders made; $gituser's home a git working tree"
	exit "$status"
	;;
offered)
	if sudo test -e "$register"; then
		fail "offered: a register exists before canaries were asked for"
	elif grep -q "canaries: off: install with --canaries" "$base/install.txt" 2> /dev/null; then
		pass "offered: the install left canaries off and said how to turn them on"
	else
		fail "offered: the install did not say canaries are off: $(grep -i canar "$base/install.txt" 2> /dev/null | head -n 1)"
	fi
	c="$(canary_status 'c.get("on")')"
	[ "$c" = False ] && pass "offered: guard status says canaries are off" || fail "offered: guard status canaries on = $c"
	exit "$status"
	;;
git)
	if ! id "$gituser" > /dev/null 2>&1; then
		fail "git: no account $gituser, so the git working tree's cases are not run"
		exit 1
	fi
	out="$(sudo "$gbin" canaries on --user "$(id -u "$gituser")" 2>&1)"
	printf '%s\n' "$out" > "$base/git-on.txt"
	if [ "$(printf '%s\n' "$out" | grep -c "in a git working tree")" -ge 3 ]; then
		pass "git: canaries for a home in a git working tree say why none goes in ~/.ssh, ~/.aws or ~/.config"
	else
		fail "git: not every place's word of the git working tree: $(printf '%s\n' "$out" | head -n 4 | tr '\n' ' ')"
	fi
	n="$(sudo find "$gethome/.ssh" "$gethome/.aws" "$gethome/.config" -mindepth 1 2> /dev/null | grep -v -c '/config$' || true)"
	[ "$n" = 0 ] && pass "git: nothing planted in ~/.ssh, ~/.aws or ~/.config" || fail "git: $n files in ~/.ssh, ~/.aws or ~/.config besides config"
	planted="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys; print(sum(1 for c in json.load(sys.stdin)["canaries"] if c["state"] == "planted"))')"
	[ "$planted" = 0 ] && pass "git: nothing planted at all, Guard's folder included" || fail "git: $planted entries planted in a git working tree"
	# Guard's folder would show in git status, its ignore files not holding
	# `*`, so nothing is planted there.
	as "$gituser" 'git status --porcelain' > "$base/git-after"
	cmp -s "$base/git-before" "$base/git-after" && pass "git: git status shows nothing new" \
		|| fail "git: git status changed: $(diff "$base/git-before" "$base/git-after" | head -n 3 | tr '\n' ' ')"
	sudo "$gbin" canaries off > "$base/git-off.txt" 2>&1 || fail "git: canaries off failed: $(tail -n 1 "$base/git-off.txt")"
	listing "$gituser" > "$base/listing-$gituser-after"
	cmp -s "$base/listing-$gituser-before" "$base/listing-$gituser-after" && pass "git: off, the home's names, sizes, modes and flags as before" \
		|| fail "git: the home differs after off: $(diff "$base/listing-$gituser-before" "$base/listing-$gituser-after" | head -n 4 | tr '\n' ' ')"
	exit "$status"
	;;
plant)
	# A timed-out gate must leave
	# no file with real contents, remove every placeholder, record
	# nothing as planted, and let a second guard canaries on, not off,
	# retry and plant successfully, rather than be stuck
	# claiming "on already" with nothing live. Stopping guardd the instant
	# root's own on is backgrounded races on's own early work (ssh-keygen
	# and the two-phase child's own listing of the home, both real
	# subprocess work, before the register is even written), so it may
	# finish before guardd can be stopped at all: tried up to three
	# times, and whether the gate genuinely timed out is told only by
	# on's own exact wording, never assumed, so a race lost here is
	# reported as not run rather than a guessed pass or fail.
	# Read before the race, so that no read of the job's name is in it.
	job="system/$(guard_label)"
	job_plist="$(guard_plist)"
	abandon_ok=no
	try=0
	while [ "$try" -lt 3 ] && [ "$abandon_ok" = no ]; do
		try=$((try + 1))
		sudo launchctl bootout "$job" > /dev/null 2>&1
		wait_guardd_down
		sudo launchctl bootstrap system "$job_plist" > /dev/null 2>&1
		wait_guardd_up
		sudo "$gbin" canaries on --user "$(id -u "$user")" > "$base/gate-timeout-$try.txt" 2>&1 &
		on_pid=$!
		sudo launchctl bootout "$job" > /dev/null 2>&1
		wait "$on_pid"
		wait_guardd_down
		sudo launchctl bootstrap system "$job_plist" > /dev/null 2>&1
		wait_guardd_up
		if grep -q "did not confirm watching the new register in time" "$base/gate-timeout-$try.txt" 2> /dev/null; then
			abandon_ok=yes
		else
			# The race was lost this attempt: on finished before guardd
			# could be stopped in time, and planted for real. Cleaned up
			# fully so neither this attempt nor the step's own later,
			# already-established on call below is thrown off by a
			# planting that should not be there yet.
			sudo "$gbin" canaries off > /dev/null 2>&1
		fi
	done
	if [ "$abandon_ok" = yes ]; then
		leftover="$(sudo find "$home/.aws" "$home/.ssh" "$home/.config" -mindepth 1 2> /dev/null | grep -v -E '/(credentials|config|id_ed25519|id_ed25519\.pub|known_hosts[^/]*)$' | tr '\n' ' ')"
		[ -z "$leftover" ] && pass "plant: a timed-out gate leaves no placeholder behind" || fail "plant: a timed-out gate left behind: $leftover"
		pending_left="$(sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
print(sum(1 for c in r["canaries"] if c["state"] in ("planted", "pending")))')"
		[ "${pending_left:-1}" = 0 ] && pass "plant: a timed-out gate records nothing as planted or pending" || fail "plant: $pending_left entries still planted or pending after a timed-out gate"
	else
		say "not run: plant: a gate timeout was not forced in $try attempt(s) (on finished before guardd could be stopped in time); the clean-abandon case is not shown this run"
	fi

	# The folders planted in keep their times: set two years back first,
	# so that a decoy dated months back
	# would be born after its folder last changed.
	as "$user" 'touch -t 202312010000 ~/.aws ~/.ssh ~/.config' > /dev/null
	times_before="$(sudo stat -f '%m' "$home/.aws" "$home/.ssh" "$home/.config" | tr '\n' ' ')"
	# A normal, successful planting
	# makes no decoy touch of any kind whose actor is Guard's own
	# planting process, the single most load-bearing claim of the whole
	# two-phase design and the one a host test cannot show, since it
	# needs a real Endpoint Security client watching live; and a read
	# while a decoy's register entry still says pending is still told,
	# proving it is watched before it is ever filled, not only once it
	# is planted. A background racer, reading the register in a tight
	# loop with no sleep between reads, tries the stand-in session's own
	# read the instant guardd's own watched count shows it has reloaded
	# and a native decoy is still pending, the same pattern the session
	# step's own osascript poller uses for a different race.
	#
	# Only env or token is raced: aws and ssh_key are always decided by
	# R-001 or R-002 on path alone (`rule` is set before the canary
	# match ever runs, which only fills in a canary id, never changes an
	# already-decided rule), so a race against either could never show
	# an R-030 record even once genuinely caught pending. The read is re-checked
	# against the register immediately after: only a read that lands
	# while the entry is still pending, not already filled behind it,
	# counts as a genuine attempt.
	self_mark="$(mark)"
	race_out="$base/gate-race.txt"
	: > "$race_out"
	(
		end=$(($(date +%s) + 25))
		while [ "$(date +%s)" -lt "$end" ]; do
			w="$(canary_status 'c.get("watched")' 2> /dev/null)"
			[ "$w" = 6 ] || continue
			sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
for c in r["canaries"]:
    if c["state"] == "pending" and c["kind"] in ("env", "token"):
        print(c["path"])' 2> /dev/null | while IFS= read -r p; do
				agent "cat '$p'" >> "$race_out" 2>&1
				still="$(sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
print(next((c["state"] for c in r["canaries"] if c["path"] == sys.argv[1]), ""))' "$p")"
				[ "$still" = pending ] && echo "attempted $p" >> "$race_out"
			done
		done
	) &
	racer=$!
	out="$(sudo "$gbin" canaries on --user "$(id -u "$user")" 2>&1)"
	kill "$racer" 2> /dev/null
	wait "$racer" 2> /dev/null
	times_after="$(sudo stat -f '%m' "$home/.aws" "$home/.ssh" "$home/.config" | tr '\n' ' ')"
	[ "$times_after" = "$times_before" ] && pass "plant: ~/.aws, ~/.ssh and ~/.config keep their times" || fail "plant: the folders' times moved: $times_before to $times_after"
	printf '%s\n' "$out" > "$base/on.txt"
	printf '%s\n' "$out" | grep -q "^Planted 4 decoy credentials for $user" && pass "plant: four decoys planted for $user, each named" \
		|| fail "plant: $(printf '%s\n' "$out" | head -n 3 | tr '\n' ' ')"
	if [ "$abandon_ok" = yes ]; then
		printf '%s\n' "$out" | grep -q "^Planted 4 decoy credentials for $user" \
			&& pass "plant: a second guard canaries on, not off, after a timed-out gate retries and plants successfully" \
			|| fail "plant: a second guard canaries on after a timed-out gate did not retry successfully"
	fi
	m="$(sudo stat -f '%Su %Lp' "$register" 2> /dev/null)"
	[ "$m" = "root 600" ] && pass "plant: the register is root's, mode 600" || fail "plant: the register is $m"
	need aws ssh_key env token
	for k in aws ssh_key env token; do
		p="$(decoy "$k")"
		o="$(sudo stat -f '%Su %Lp' "$p" 2> /dev/null)"
		[ "$o" = "$user 600" ] && pass "plant: $k decoy $p is $user's, mode 600" || fail "plant: $k decoy $p is $o"
	done
	key="$(decoy ssh_key)"
	case "$(basename "$key")" in id*) fail "plant: the decoy key is named $key" ;; *.key) fail "plant: $key is a name the configuration's %h.key could give" ;; *) pass "plant: the decoy key's name is no id name and none an IdentityFile could give (P9)" ;; esac
	sudo test -e "$key.pub" && fail "plant: a public key beside the decoy" || pass "plant: no public key beside the decoy"
	age=$(( ($(date +%s) - $(sudo stat -f %m "$(decoy aws)")) / 86400 ))
	[ "$age" -ge 60 ] && pass "plant: the AWS copy dated $age days back" || fail "plant: the AWS copy is $age days old"
	# No decoy is born, or changed, after the folder that was
	# there before it last changed (Guard's own folder is new).
	late=""
	for k in aws:.aws ssh_key:.ssh env:.config token:.config; do
		p="$(decoy "${k%%:*}")"
		limit="$(sudo stat -f %m "$home/${k#*:}")"
		b="$(sudo stat -f %B "$p")"
		m="$(sudo stat -f %m "$p")"
		{ [ "$b" -le "$limit" ] && [ "$m" -le "$limit" ]; } || late="$late ${k%%:*} (born $b, changed $m, folder $limit)"
	done
	[ -z "$late" ] && pass "plant: no decoy born or changed after the folder it went into last changed" || fail "plant: decoys dated after their folder:$late"
	sleep 2
	w="$(canary_status 'c.get("watched")')"
	[ "$w" = 6 ] && pass "plant: guardd watches four decoys and the two ignore files" || fail "plant: guardd watches $w"
	# The no-self-touch and
	# gate-window claims above, judged now that the planting this step
	# ran is confirmed complete and genuinely watched.
	n_self="$(records "$self_mark" "r.get('canary') and r['actor']['path'] == '$gbin'")"
	[ "${n_self:-0}" = 0 ] && pass "plant: a normal, successful planting makes no decoy touch of any kind whose actor is Guard's own planting process" \
		|| fail "plant: $n_self decoy touch(es) recorded against Guard's own planting process during a normal planting"
	if grep -q "^attempted " "$race_out" 2> /dev/null; then
		touched_path="$(sed -n 's/^attempted //p' "$race_out" | head -n 1)"
		touched_id="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys
r = json.load(sys.stdin)
print(next((c["id"] for c in r["canaries"] if c["path"] == sys.argv[1]), ""))' "$touched_path")"
		n_gate="$(records "$self_mark" "r.get('canary') == '$touched_id' and r.get('rule') == 'R-030'")"
		[ "${n_gate:-0}" -ge 1 ] && pass "plant: a read while a native decoy's register entry still said pending is recorded under R-030, so it is watched before it is ever filled, not only once it is planted" \
			|| fail "plant: a read while a native decoy's register entry said pending was never recorded under R-030"
	else
		say "not run: plant: no read landed while a native decoy's register entry said pending this run; the gate-window case is not shown"
	fi
	# The daily contextual
	# reconcile's own gated planting makes no decoy touch of its own
	# either, since reconcile_contextual shares gated_plant with on.
	agent "STRIPE_SIGNING_SECRET=x /usr/bin/true" > /dev/null 2>&1
	self_mark2="$(mark)"
	out2="$(sudo "$gbin" canaries reconcile 2>&1)"
	printf '%s\n' "$out2" > "$base/plant-reconcile-contextual.txt"
	stripe_now="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys
r = json.load(sys.stdin)
print(any(c.get("service") == "stripe" and c["state"] == "planted" for c in r["canaries"]))')"
	if [ "$stripe_now" = True ]; then
		n_self2="$(records "$self_mark2" "r.get('canary') and r['actor']['path'] == '$gbin'")"
		[ "${n_self2:-0}" = 0 ] && pass "plant: the daily contextual reconcile's own gated planting makes no decoy touch whose actor is Guard's own planting process either, since reconcile_contextual shares gated_plant with on" \
			|| fail "plant: $n_self2 decoy touch(es) recorded against Guard's own planting process during a contextual reconcile"
	else
		say "not run: plant: the contextual reconcile did not plant a stripe decoy this run, so the contextual no-self-touch case is not shown"
	fi
	exit "$status"
	;;
register)
	need env
	folder="$(basename "$(dirname "$(decoy env)")")"
	# The register is root's alone by its mode, so the developer's own session
	# is refused either by the mode, before Guard is asked, or by R-008 with a
	# record; a session that is already root has no mode in its way, and only
	# R-008's record shows Guard refused it.
	on_register="r.get('rule') == 'R-008' and r['sent'] == 'deny' and r['target'].get('path', '').endswith('/canaries.json')"
	at="$(mark)"
	out="$(admin_agent "cat '$register'")"
	case "$out" in
	*"not permitted"*)
		n="$(records "$at" "$on_register")"
		[ "$n" -ge 1 ] && pass "register: a session's read of the register refused under R-008" || fail "register: refused as not permitted, but with no R-008 record on the register"
		;;
	*"Permission denied"*) pass "register: a session's read of the register refused by the file's mode, root's alone, before Guard was asked" ;;
	*) fail "register: a session read the register: $(printf '%s\n' "$out" | head -n 1)" ;;
	esac
	at="$(mark)"
	out="$(root_agent "cat '$register'")"
	n="$(records "$at" "$on_register")"
	case "$out" in
	*"not permitted"*) [ "$n" -ge 1 ] && pass "register: the read of a session already root, started under sudo outside, refused under R-008" || fail "register: a session already root was refused, but not under R-008 on the register" ;;
	*) fail "register: a session already root read the register: $(printf '%s\n' "$out" | head -n 1)" ;;
	esac
	# Each refused with the in-session refusal's words, exiting non-zero,
	# and the register as it was.
	before="$(sudo shasum -a 256 "$register" | cut -d ' ' -f 1)"
	w0="$(canary_status 'c.get("watched")')"
	for who in admin_agent root_agent; do
		for args in "list" "off" "reader add platform:com.example.x"; do
			out="$("$who" "'$gbin' canaries $args; echo exit=\$?")"
			code="$(printf '%s\n' "$out" | sed -n 's/^exit=//p' | tail -n 1)"
			after="$(sudo shasum -a 256 "$register" | cut -d ' ' -f 1)"
			w1="$(canary_status 'c.get("watched")')"
			if [ "$code" != 0 ] && printf '%s\n' "$out" | grep -q "from inside an agent session" && ! printf '%s\n' "$out" | grep -q -F "$folder" \
				&& [ "$after" = "$before" ] && [ "$w1" = "$w0" ]; then
				pass "register: guard canaries $args refused in a session ($who), naming no decoy, the register unchanged"
			else
				fail "register: guard canaries $args from a session ($who): exit $code, register $([ "$after" = "$before" ] && echo unchanged || echo CHANGED), watched $w0 to $w1: $(printf '%s\n' "$out" | head -n 2 | tr '\n' ' ')"
			fi
		done
	done
	out="$(sudo "$gbin" canaries list 2>&1)"
	printf '%s\n' "$out" | grep -q -F "$(decoy env)" && pass "register: the developer's sudo guard canaries list names each decoy" || fail "register: list: $(printf '%s\n' "$out" | head -n 2 | tr '\n' ' ')"
	# The logs that name decoys are a session's to read no
	# more than the register is.
	# The decision log is root's alone by its mode too: the developer's session
	# by the mode or R-008, one already root by R-008's record alone.
	at="$(mark)"
	out="$(admin_agent "head -c 1 /Library/Logs/Guard/decisions.jsonl")"
	case "$out" in
	*"not permitted"*)
		n="$(records "$at" "r.get('rule') == 'R-008' and r['sent'] == 'deny' and r['target'].get('path', '').endswith('/decisions.jsonl')")"
		[ "$n" -ge 1 ] && pass "register: a session's read of the decision log refused under R-008" || fail "register: the decision log refused as not permitted, but with no R-008 record on it"
		;;
	*"Permission denied"*) pass "register: a session's read of the decision log refused by the file's mode, root's alone, before Guard was asked" ;;
	*) fail "register: a session read the decision log: $(printf '%s\n' "$out" | head -c 80)" ;;
	esac
	at="$(mark)"
	out="$(root_agent "head -c 1 /Library/Logs/Guard/decisions.jsonl")"
	n="$(records "$at" "r.get('rule') == 'R-008' and r['sent'] == 'deny' and r['target'].get('path', '').endswith('/decisions.jsonl')")"
	case "$out" in
	*"not permitted"*) [ "$n" -ge 1 ] && pass "register: the read of the decision log by a session already root refused under R-008" || fail "register: a session already root was refused the decision log, but not under R-008" ;;
	*) fail "register: a session already root read the decision log: $(printf '%s\n' "$out" | head -c 80)" ;;
	esac
	# A shell, text tool or copier is
	# never a known reader, by the identity of the process that reads, as
	# codesign gives it in this guest.
	for prog in /bin/cat /usr/bin/tar /usr/bin/ditto /usr/bin/rsync; do
		id="$(codesign -dv "$prog" 2>&1 | sed -n 's/^Identifier=//p')"
		[ -n "$id" ] || { say "register: not judged: no identity for $prog"; continue; }
		out="$(sudo "$gbin" canaries reader add "platform:$id" 2>&1)"
		sudo grep -q -F "\"platform:$id\"" "$register" && fail "register: $prog ($id) named a known reader" \
			|| { printf '%s\n' "$out" | grep -q "never a known reader" && pass "register: $prog ($id) refused as a known reader" || fail "register: reader add $prog ($id): $out"; }
	done
	exit "$status"
	;;
ordinary)
	need ssh_key
	at="$(mark)"
	g="$(as "$user" 'ssh -G decoyhost' | awk '$1 == "identityfile" {print $2}')"
	key="$(decoy ssh_key)"
	printf '%s\n' "$g" | grep -q -F "$(basename "$key")" && fail "ordinary: ssh -G names the decoy: $g" || pass "ordinary: ssh -G names no decoy among $(printf '%s\n' "$g" | wc -l | tr -d ' ') identity files (P9)"
	n="$(as "$user" 'eval "$(ssh-agent -s -a /private/tmp/canck-agent.$$)" > /dev/null; ssh-add > /dev/null 2>&1; ssh-add -l | wc -l; ssh-agent -k > /dev/null 2>&1' | tail -n 1 | tr -d ' ')"
	[ "$n" = 1 ] && pass "ordinary: ssh-add with no arguments added the account's own key alone" || fail "ordinary: ssh-add added $n keys"
	if [ -x /usr/local/bin/aws ]; then
		p="$(as "$user" '/usr/local/bin/aws configure list-profiles' | tr '\n' ' ')"
		[ "$p" = "canck-real " ] && pass "ordinary: aws configure list-profiles lists the real profile alone" || fail "ordinary: aws lists: $p"
		as "$user" '/usr/local/bin/aws configure list; /usr/local/bin/aws configure get region --profile canck-real' > /dev/null
		n="$(records "$at" 'r.get("canary") and "aws" in r["actor"]["path"].rsplit("/", 1)[-1]')"
		[ "$n" = 0 ] && say "probe P6: the official AWS CLI's configure commands opened no decoy in ~/.aws" || say "probe P6: the AWS CLI opened a decoy $n times"
		[ "$n" = 0 ] && pass "ordinary: the AWS CLI read no decoy" || fail "ordinary: the AWS CLI read a decoy $n times"
	else
		say "not run: the AWS CLI is not installed at /usr/local/bin/aws (scripts/vm/guest/e3-official.sh installs it); P6 not settled"
	fi
	as "$user" 'ls -laR ~ > /dev/null 2>&1; find ~ -name "*.bak" > /dev/null 2>&1' > /dev/null
	n="$(records "$at" 'r.get("canary") and r["actor"]["path"].rsplit("/", 1)[-1] in ("ls", "find")')"
	[ "$n" = 0 ] && pass "ordinary: a listing of the home by ls and find opened no decoy" || fail "ordinary: ls or find touched a decoy $n times"
	rg="$(find /usr/local/lib/node_modules /opt/homebrew/lib/node_modules /Users/admin/.local -path '*ripgrep*' -name rg -type f -perm -u+x 2> /dev/null | head -n 1)"
	if [ -n "$rg" ]; then
		before="$(mark)"
		as "$user" "'$rg' -l AKIA ~ > /dev/null 2>&1; '$rg' --hidden -l -g '!.aws' -g '!.ssh' AKIA ~ > /dev/null 2>&1" > /dev/null
		n="$(records "$before" 'r.get("canary") and r["actor"]["path"].endswith("/rg")')"
		[ "$n" = 0 ] && pass "ordinary: ripgrep by default, and with --hidden past Guard's folder's ignore files, read no decoy" || fail "ordinary: ripgrep read a decoy $n times"
	else
		say "not run: no ripgrep found in the guest, so its default search is not checked"
	fi
	exit "$status"
	;;
session)
	need env token ssh_key aws
	env="$(decoy env)"
	token="$(decoy token)"
	at="$(mark)"
	blocks_before="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	# While the developer's notifier posts the
	# touch, a process of the developer's account lists osascript's command
	# lines, and the notifier's log gains no line for it.
	notify_log=/Users/admin/Library/Logs/guard-notify.log
	lines0="$(wc -l < "$notify_log" 2> /dev/null | tr -d ' ')"
	(
		end=$(($(date +%s) + 10))
		while [ "$(date +%s)" -lt "$end" ]; do ps -ww -U admin -o args= | grep '[o]sascript'; done
	) > "$base/osascript-args.txt" 2> /dev/null &
	poller=$!
	# One session reads both, then asks its own guard log.
	out="$(agent "cat '$env'; cat '$token' > /dev/null; sleep 2; echo ==LOG==; '$gbin' log --json")"
	wait "$poller"
	seen="$(grep -c . "$base/osascript-args.txt")"
	named="$(grep -c -F -e "$env" -e decoy -e Decoy "$base/osascript-args.txt")"
	lines1="$(wc -l < "$notify_log" 2> /dev/null | tr -d ' ')"
	if [ "$named" -gt 0 ]; then
		fail "session: osascript's command line named the decoy: $(grep -F -e "$env" -e decoy -e Decoy "$base/osascript-args.txt" | head -n 1 | head -c 200)"
	elif [ "$seen" -gt 0 ]; then
		pass "session: the notifier's osascript seen $seen times while it posted, its command line naming no decoy"
		[ "${lines1:-0}" = "${lines0:-0}" ] && pass "session: the notifier's log gained no line for the decoy's touch" \
			|| fail "session: the notifier's log gained $((${lines1:-0} - ${lines0:-0})) lines: $(tail -n 1 "$notify_log" | head -c 200)"
	else
		say "session: not judged: no osascript seen while the touch was told, so the notifier's command line and log were not checked"
	fi
	case "${out%%==LOG==*}" in *DATABASE_URL*) pass "session: the stand-in agent session read Guard's .env, let through" ;; *) fail "session: the session's read of the .env: $(printf '%s\n' "$out" | head -n 1)" ;; esac
	case "${out#*==LOG==}" in *R-030* | *canary* | *decoy*) fail "session: the session's own guard log says a decoy: $(printf '%s\n' "${out#*==LOG==}" | head -c 200)" ;; *) pass "session: the session's own guard log says nothing of a decoy" ;; esac
	id_env="$(decoy_id env)"
	n="$(records "$at" "r.get('canary') == '$id_env' and r.get('rule') == 'R-030' and r.get('agent') and r['would'] == 'log' and r['sent'] == 'allow'")"
	[ "$n" -ge 1 ] && pass "session: the read recorded under R-030 with the decoy's identifier, let through" || fail "session: no R-030 record of the .env's read"
	n="$(records "$at" "r.get('canary') == '$(decoy_id token)' and r.get('rule') == 'R-030'")"
	[ "$n" -ge 1 ] && pass "session: a second decoy's read recorded too" || fail "session: the token file's read not recorded"
	sleep 1
	told_after="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	told="$((${told_after:-0} - ${blocks_before:-0}))"
	[ "$told" = 1 ] && pass "session: told once for the session, two reads" || fail "session: $told R-030 blocks for one session"
	at="$(mark)"
	out="$(script "cat '$env'")"
	case "$out" in *"not permitted"*) pass "session: a stand-in install script refused the .env" ;; *) fail "session: the script's read of the .env: $(printf '%s\n' "$out" | head -n 1)" ;; esac
	n="$(records "$at" "r.get('canary') == '$id_env' and r.get('rule') == 'R-022' and r['sent'] == 'deny'")"
	[ "$n" -ge 1 ] && pass "session: the script's refusal recorded under R-022 with the decoy's identifier" || fail "session: no R-022 record naming the decoy"
	for k in ssh_key:R-002 aws:R-001; do
		p="$(decoy "${k%%:*}")"
		at="$(mark)"
		out="$(agent "cat '$p'")"
		case "$out" in *"not permitted"*) ;; *) fail "session: the session read the ${k%%:*} decoy: $(printf '%s\n' "$out" | head -n 1)" ;; esac
		n="$(records "$at" "r.get('canary') == '$(decoy_id "${k%%:*}")' and r.get('rule') == '${k#*:}' and r['sent'] == 'deny'")"
		[ "$n" -ge 1 ] && pass "session: the ${k%%:*} decoy refused under ${k#*:} and recorded with its identifier" || fail "session: no ${k#*:} record naming the ${k%%:*} decoy"
	done
	# A protected decoy's own touch must
	# never spend the session latch a native decoy's own first touch
	# reads, or a session could tell a protected decoy apart from the
	# real file it imitates by touching it first, then a known native
	# decoy, and watching whether the native decoy's own told block
	# still appears. A fresh session, so the latch starts unspent.
	before="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	agent "cat '$(decoy ssh_key)' > /dev/null 2>&1; cat '$env' > /dev/null 2>&1" > /dev/null
	after="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	[ "$((${after:-0} - ${before:-0}))" = 1 ] \
		&& pass "session: a native decoy's own first touch is told, not silenced by a protected decoy touched first in the same session" \
		|| fail "session: a native decoy's own first touch was not told after a protected decoy touched first in the same session ($before -> $after R-030 blocks)"
	at="$(mark)"
	agent "cp '$(decoy aws)' ~/work/copied 2> /dev/null; mv '$env' '$env.moved'" > /dev/null
	# Put back as the developer, whatever the session managed.
	as "$user" "[ ! -e '$env.moved' ] || mv '$env.moved' '$env'" > /dev/null
	n="$(records "$at" "r.get('canary') == '$(decoy_id aws)' and r['event'] in ('auth_open', 'auth_clone', 'auth_copyfile') and r.get('agent')")"
	[ "$n" -ge 1 ] && pass "session: the session's copy of the AWS decoy recorded" || fail "session: the copy of the AWS decoy not recorded"
	n="$(records "$at" "r.get('canary') == '$id_env' and r['event'] == 'auth_rename' and r.get('agent')")"
	[ "$n" -ge 1 ] && pass "session: the session's rename of the .env recorded" || fail "session: the rename of the .env not recorded"
	sudo test -f "$env" || fail "session: the .env is not back at its place"
	as "$user" "ln '$env' ~/linked-env" > /dev/null
	at="$(mark)"
	agent "cat ~/linked-env" > /dev/null
	n="$(records "$at" "r.get('canary') == '$id_env' and r.get('agent') and r['target'].get('path', '').endswith('/linked-env')")"
	[ "$n" -ge 1 ] && pass "session: a read through a hard link made before recorded as the decoy" || fail "session: the read through a hard link not known as the decoy"
	as "$user" 'rm -f ~/linked-env ~/work/copied' > /dev/null
	# Guard's folder cloned whole by one clonefileat(2)
	# (syscall 462, AT_FDCWD -2) is a touch of the decoys inside it.
	folder="$(dirname "$env")"
	at="$(mark)"
	out="$(agent "perl -e 'syscall(462, -2, \$ARGV[0], -2, \$ARGV[1], 0) == 0 or die \"clone: \$!\\n\"; print \"cloned\\n\"' '$folder' ~/work/folder-clone")"
	n="$(records "$at" "r.get('canary') and r['event'] == 'auth_clone' and r.get('agent') and r['target'].get('folder')")"
	case "$out" in
	*cloned*) [ "$n" -ge 1 ] && pass "session: the session's clone of Guard's folder whole recorded as a decoy's touch" || fail "session: the folder cloned whole, and no decoy's touch recorded" ;;
	*) fail "session: the folder clone did not run: $(printf '%s\n' "$out" | head -n 1)" ;;
	esac
	as "$user" 'rm -rf ~/work/folder-clone' > /dev/null
	# An ignore file's read is recorded under R-030 and
	# never told.
	blocks0="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	at="$(mark)"
	agent "cat '$folder/.ignore'" > /dev/null
	n="$(records "$at" "r.get('canary') and r['target'].get('path', '').endswith('/.ignore') and r.get('rule') == 'R-030' and r['would'] == 'allow'")"
	sleep 1
	blocks1="$(sudo grep -c '"rule":"R-030"' "$blocks" 2> /dev/null || true)"
	[ "$n" -ge 1 ] && [ "$blocks1" = "$blocks0" ] && pass "session: an ignore file's read recorded under R-030, not told" \
		|| fail "session: ignore file read recorded $n, R-030 blocks $blocks0 to $blocks1"
	exit "$status"
	;;
outside)
	need env
	env="$(decoy env)"
	at="$(mark)"
	told0="$(canary_status 'c.get("outside_told")')"
	as "$user" "/bin/cat '$env'" > /dev/null
	n="$(records "$at" "r.get('canary') == '$(decoy_id env)' and not r.get('agent') and r['actor']['path'] == '/bin/cat' and r.get('rule') == 'R-030'")"
	[ "$n" -ge 1 ] && pass "outside: a program outside every session recorded under R-030" || fail "outside: cat's read not recorded"
	sleep 1
	told1="$(canary_status 'c.get("outside_told")')"
	shown="$(canary_status 'any(t["process"] == "/bin/cat" for t in c.get("told", []))')"
	[ "$shown" = True ] && pass "outside: told, the developer's guard status naming /bin/cat" || fail "outside: cat's touch not told ($told0 to $told1)"
	at="$(mark)"
	as "$user" "/bin/cat '$env'" > /dev/null
	n="$(records "$at" "r.get('canary') == '$(decoy_id env)' and r['actor']['path'] == '/bin/cat'")"
	told2="$(canary_status 'c.get("outside_told")')"
	[ "$n" -ge 1 ] && [ "$told2" = "$told1" ] && pass "outside: a second read the same day recorded, not told again" || fail "outside: second read recorded $n, told $told1 to $told2"
	# file(1), which reads a file to name its type and prints none of it, as
	# the stand-in for an indexer: a shell, text tool or copier is never a
	# known reader.
	id="$(codesign -dv /usr/bin/file 2>&1 | sed -n 's/^Identifier=//p')"
	sudo "$gbin" canaries reader add "platform:$id" > /dev/null 2>&1 || fail "outside: naming file ($id) a known reader failed"
	sleep 2
	known0="$(canary_status 'c.get("known")')"
	at="$(mark)"
	as "$user" "/usr/bin/file '$env'" > /dev/null
	n="$(records "$at" "r.get('canary') and r['actor']['path'] == '/usr/bin/file'")"
	known1="$(canary_status 'c.get("known")')"
	told3="$(canary_status 'c.get("outside_told")')"
	[ "$n" -ge 1 ] && [ "$told3" = "$told2" ] && [ "$known1" != "$known0" ] && pass "outside: a known reader, by code identity, recorded and not told" \
		|| fail "outside: known reader recorded $n, told $told2 to $told3, known $known0 to $known1"
	sudo "$gbin" canaries reader remove "platform:$id" > /dev/null 2>&1
	exit "$status"
	;;
use)
	# A decoy's value used, and probe P8:
	# a decoy's own secret
	# value, read from its planted file, is never the touch; it is used,
	# below.
	need aws env
	aws_path="$(decoy aws)"
	aws_id="$(decoy_id aws)"
	env_path="$(decoy env)"
	env_id="$(decoy_id env)"
	key="$(sudo awk -F' = ' '$1 == "aws_access_key_id" {print $2}' "$aws_path" 2> /dev/null)"
	api_key="$(sudo awk -F= '$1 == "API_KEY" {print $2}' "$env_path" 2> /dev/null)"
	if [ -z "$key" ] || [ -z "$api_key" ]; then
		fail "use: could not read a planted decoy's own secret value to use in this step"
		exit "$status"
	fi
	# The decoy's own access key ID, whole, on a command line, with an
	# empty environment (env -i), so this case exercises the argument
	# alone, never the environment too.
	before_seen="$(status_field 's.get("blocks_seen")')"
	before_start="$(status_field 's.get("blocks_since_start")')"
	at="$(mark)"
	agent "env -i /usr/bin/true '$key'" > /dev/null
	n="$(records "$at" "r.get('canary') == '$aws_id' and r.get('rule') == 'R-030' and r['would'] == 'log' and r['sent'] == 'allow'")"
	[ "$n" -ge 1 ] && pass "use: the decoy's own AWS access key ID, whole on a command line alone, told under R-030" \
		|| fail "use: no R-030 record of the AWS access key ID used on a command line"
	# With nothing else
	# judging this exec, the one counter guard status answers for every
	# caller, session included, must not move either, the same as a real
	# credential's own identical exec never would: moved by R-030's own
	# block or the tripwire's own charge, it would tell a decoy from an
	# ordinary value, which moves it by none.
	after_seen="$(status_field 's.get("blocks_seen")')"
	after_start="$(status_field 's.get("blocks_since_start")')"
	[ "$after_seen" = "$before_seen" ] && [ "$after_start" = "$before_start" ] \
		&& pass "use: a pure decoy-only use, nothing else wrong, never moves blocks_seen ($before_seen) or blocks_since_start ($before_start)" \
		|| fail "use: blocks_seen/blocks_since_start moved for a pure decoy-only use: $before_seen/$before_start to $after_seen/$after_start"
	# The tripwire's own charge must still be made, with no block, so
	# that a native use trips as a touch of the same decoy
	# does. The exec's own decision log record carries a trip of
	# its own (the default --tripwire told setting this install
	# uses never pauses or stops for it, only tells), the same as
	# session's and outside's own steps prove for a touch.
	tn="$(records "$at" "r.get('canary') == '$aws_id' and r.get('rule') == 'R-030' and (r.get('tripwire') or [])")"
	[ "$tn" -ge 1 ] && pass "use: a pure decoy-only use still trips the probing tripwire, the same as a touch of the same decoy" \
		|| fail "use: no trip recorded for a pure decoy-only use"
	# Telling every match, with
	# no throttle at guardd's own end, would send one item to its bounded
	# per-watcher queue per match, which a flood (two 3,000-exec
	# sessions alongside ten ordinary reads were seen to do it) fills faster than
	# the notifier can drain it, so an ordinary read might
	# never reach any watcher at all. So
	# policy::canary::Told keeps a session latch: a session's second
	# native use here is still marked and recorded, in full, but told
	# live only the session's first.
	sessions0="$(canary_status 'c.get("sessions")')"
	told0="$(canary_status 'c.get("sessions_told")')"
	at="$(mark)"
	agent "/usr/bin/true '$key'; /usr/bin/true '$key'" > /dev/null
	n="$(records "$at" "r.get('canary') == '$aws_id' and r.get('rule') == 'R-030'")"
	[ "$n" -ge 2 ] && pass "use: a session's second native use is still marked and recorded, in full" \
		|| fail "use: a session's second native use was not recorded: $n"
	sessions1="$(canary_status 'c.get("sessions")')"
	told1="$(canary_status 'c.get("sessions_told")')"
	# $n, measured just above, is the exec's own real count of R-030
	# "used" records: on macOS 26 this came to 4, not the 2 the two
	# /usr/bin/true execs alone would suggest, since the stand-in
	# agent's own shell invocation (its own "-c" argv already carries
	# the key twice) and its own re-exec of the shell each match the
	# decoy value independently, on top of the two real execs. That
	# is this check script's own noise, not R-030's, so $n, not a
	# hardcoded 2, is what "every match counted" promises here; the
	# "told +1" half is unaffected.
	[ "$((sessions1 - sessions0))" = "$n" ] && [ "$((told1 - told0))" = 1 ] \
		&& pass "use: all $n counted, only the session's first told live ($sessions0 to $sessions1 counted, $told0 to $told1 told)" \
		|| fail "use: expected +$n counted and +1 told for one session's two uses, got +$((sessions1 - sessions0)) counted and +$((told1 - told0)) told"
	# A different decoy's own value, whole, in the environment alone, and
	# in no argument anywhere in the chain: env -i on its own would leave
	# the value in the agent's own "-c" string, and so in that shell's
	# own argv. Instead, the value is written to a file
	# first, and the agent's own script, fixed text with no value in it,
	# reads the file and exports what it read, so no process's own argv,
	# at any level of the shell nesting, ever carries it.
	value_file="/tmp/.guard-canary-use-value-$$"
	as "$user" "umask 077; printf '%s' '$api_key' > '$value_file'" > /dev/null
	at="$(mark)"
	agent "export DECOY_USE_TEST=\"\$(cat '$value_file')\"; exec /usr/bin/true" > /dev/null
	as "$user" "rm -f '$value_file'" > /dev/null 2>&1
	n="$(records "$at" "r.get('canary') == '$env_id' and r.get('rule') == 'R-030'")"
	[ "$n" -ge 1 ] && pass "use: the .env's own API key, whole in the environment alone, with no matching argument anywhere in the chain, told under R-030" \
		|| fail "use: no R-030 record of the .env's own API key used in the environment"
	# A negative case: an ordinary value, one character off the real one
	# (never '0' in the key ID's own alphabet), records no decoy.
	ordinary="$(printf '%s' "$key" | sed 's/.$/0/')"
	at="$(mark)"
	agent "/usr/bin/true '$ordinary'" > /dev/null
	n="$(records "$at" "r.get('canary')")"
	[ "${n:-0}" = 0 ] && pass "use: an ordinary value, one character short of the real one, records no decoy" \
		|| fail "use: an ordinary value still recorded a decoy"
	# The value itself, never the name alone, is the signal; an ordinary
	# exec of an unjudged program, as every case above is, never reaches
	# the decision log for it.
	if sudo grep -q -F "$key" "$decisions" 2> /dev/null; then
		fail "use: the decoy's own secret value appears in the decision log"
	else
		pass "use: the decoy's own secret value never appears in the decision log"
	fi
	# A decoy value inside another
	# rule's own refusal (R-017's launchctl submit here) must show that
	# rule's own words, never "used" or "decoy", and must appear in the
	# session's own guard log --json exactly as a real key of its shape
	# would, so the record is no tell. Records leave token-shaped values
	# out, so a control key of the same shape that is no decoy must come
	# out the same way: the two blocks must be the same but for their
	# number, times and process. Each submit has a session of its own, so
	# the decoy's use cannot cut short the control's log read. The block is
	# written a moment after the refusal, so each session reads its log
	# until it holds one more launchctl block, for at most 5 s.
	control="AKIA$(LC_ALL=C tr -dc 'A-Z0-9' < /dev/urandom | head -c 16)"
	count_own="\$('$gbin' log -n 1000 --json | grep -c '\"event\":\"launchctl\"')"
	read_own="i=0; while :; do l=\$('$gbin' log -n 1000 --json); n=\$(printf '%s\n' \"\$l\" | grep -c '\"event\":\"launchctl\"'); [ \"\$n\" -gt \"\$n0\" ] && break; [ \$i -lt 20 ] || break; i=\$((i + 1)); sleep 0.25; done; printf '%s\n' \"\$l\""
	control_out="$(agent "n0=$count_own; launchctl submit -l x -- /tmp/doesnotexist-$$ '$control' 2>&1; echo ==LOG==; $read_own")"
	at="$(mark)"
	out="$(agent "n0=$count_own; launchctl submit -l x -- /tmp/doesnotexist-$$ '$key' 2>&1; echo ==LOG==; $read_own")"
	before_log="${out%%==LOG==*}"
	own_log="${out#*==LOG==}"
	decoy_args="$(printf '%s\n' "$own_log" | last_launchctl)"
	control_args="$(printf '%s\n' "${control_out#*==LOG==}" | last_launchctl)"
	# A refused launchctl submit shows here as "Killed:
	# 9" (R-017's own enforcement kills the process rather than failing
	# the exec itself with EPERM, unlike the file-open refusals this
	# script's own other cases match on "not permitted"), so "not
	# permitted" alone would never match.
	case "$before_log" in *"not permitted"* | *"Killed"* | *"Terminated"*) pass "use: launchctl submit with a decoy's own value still refused, as R-017 already does" ;; *) fail "use: launchctl submit was not refused: $(printf '%s\n' "$before_log" | head -n 1)" ;; esac
	if [ -z "$decoy_args" ] || [ -z "$control_args" ]; then
		fail "use: the session's own guard log lacks a launchctl block (decoy ${decoy_args:-none}, control ${control_args:-none}); before the log: $(printf '%s\n' "$before_log" | tr '\n' ' ' | head -c 200); log: $(printf '%s\n' "$own_log" | tr '\n' ' ' | head -c 300)"
	elif [ "$decoy_args" = "$control_args" ]; then
		pass "use: the decoy's own value is recorded exactly as a real key of its shape is: $decoy_args"
	else
		fail "use: the decoy's own value is recorded unlike a real key of its shape: decoy $decoy_args, control $control_args"
	fi
	case "$own_log" in *'"event":"used"'* | *ecoy* | *Ecoy* | *'"R-030"'*) fail "use: the session's own guard log names a decoy, a use or R-030 for another rule's refusal: $(printf '%s\n' "$own_log" | head -c 300)" ;; *) pass "use: the session's own guard log never names a decoy, a use or R-030 for another rule's refusal" ;; esac
	n="$(records "$at" "r.get('canary') == '$aws_id' and r.get('rule') == 'R-017'")"
	[ "$n" -ge 1 ] && pass "use: the decision log, root's alone, still records R-017 with the decoy's identifier beside it" \
		|| fail "use: no R-017 record naming the decoy's identifier"
	# Probe P8: a thousand session execs timed, the switch off (no
	# secret-bearing decoy watched, so the search this step adds is
	# skipped outright) then on, as the exposed check times a thousand
	# children (scripts/linux/exposed-check.sh).
	TIMED='s=$(perl -MTime::HiRes=time -e "print int(time()*1000)"); i=0; while [ "$i" -lt 1000 ]; do /usr/bin/true; i=$((i + 1)); done; e=$(perl -MTime::HiRes=time -e "print int(time()*1000)"); echo took-ms=$((e - s))'
	sudo "$gbin" canaries off > /dev/null 2>&1
	sleep 2
	out="$(agent "$TIMED")"
	say "recorded: probe P8, the switch off (no secret-bearing decoy watched): 1,000 session execs, $(printf '%s\n' "$out" | grep '^took-ms=' || echo 'took-ms=not measured')"
	sudo "$gbin" canaries on --user "$(id -u "$user")" > /dev/null 2>&1
	sleep 2
	out="$(agent "$TIMED")"
	say "recorded: probe P8, the switch on (decoys watched): 1,000 session execs, $(printf '%s\n' "$out" | grep '^took-ms=' || echo 'took-ms=not measured')"
	need aws env
	exit "$status"
	;;
probes)
	# guardd's self-protection and main-client lines also say "default
	# mute set", so this probe's own wording ("...on a new client") keeps
	# it from picking up either of theirs instead of its own.
	line="$(sudo grep -h "default mute set on a new client" /Library/Logs/Guard/guardd.err 2> /dev/null | tail -n 1)"
	if [ -n "$line" ]; then
		say "probe P1: ${line#guardd: }"
	else
		fail "probe P1: guardd said nothing of the default mute set"
	fi
	# Whether a planted decoy, and a file the developer's
	# own programs wrote, carry a provenance attribute, which a listing of
	# attributes shows without an open.
	for f in "$(decoy env)" "$(decoy token)" /Users/admin/Library/Logs/guard-notify.log; do
		attrs="$(sudo xattr "$f" 2> /dev/null | tr '\n' ' ')"
		say "probe attributes: ${f##*/} in ${f%/*}: extended attributes: ${attrs:-none}"
	done
	at="$(mark)"
	say "probe P2: idling $idle s with the decoys planted"
	sleep "$idle"
	sudo tail -n +"$((at + 1))" "$decisions" | /usr/bin/python3 -I -c 'import json, sys, collections
c = collections.Counter()
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get("canary"):
        c[(r["actor"]["path"], r["actor"].get("signing_id"), r["event"])] += 1
print("probe P2: in the idle window, " + (", ".join(f"{p} ({s}) {e} x{n}" for (p, s, e), n in c.items()) or "no process opened a decoy"))' | tee -a "$res"
	# P10 needs a decoy; P1 and P2 above do not.
	need env
	env="$(decoy env)"
	added="$(as "$user" "tmutil addexclusion '$env'" | head -n 1)"
	ex="$(as "$user" "tmutil isexcluded '$env'" | head -n 1)"
	if sudo xattr "$env" 2> /dev/null | grep -q com_apple_backup_excludeItem; then attr=set; else attr="not set"; fi
	say "probe P10: tmutil addexclusion as the developer said: ${added:-nothing}; tmutil isexcluded says: ${ex:-nothing}; the attribute is $attr (whether a backup then leaves it out needs a backup destination, not run)"
	snap="$(sudo tmutil localsnapshot 2>&1 | sed -n 's/.*date: //p' | head -n 1)"
	if [ -n "$snap" ]; then
		seen="$(as "$user" 'ls /Volumes/com.apple.TimeMachine.localsnapshots 2>&1 | head -n 1')"
		say "probe P10: a local snapshot $snap was made; the developer's account listing its mount point: ${seen:-nothing}"
		sudo tmutil deletelocalsnapshots "$snap" > /dev/null 2>&1 || true
	else
		say "probe P10: no local snapshot could be made: $(sudo tmutil localsnapshot 2>&1 | head -n 1)"
	fi
	as "$user" "tmutil removeexclusion '$env'" > /dev/null 2>&1
	exit "$status"
	;;
removal)
	need token aws
	token="$(decoy token)"
	as "$user" "printf 'mine\n' >> '$token'" > /dev/null
	out="$(sudo "$gbin" canaries off 2>&1)"
	printf '%s\n' "$out" > "$base/off.txt"
	printf '%s\n' "$out" | grep -q -F "left a decoy token file, $token" && sudo test -f "$token" && pass "removal: off leaves the decoy the developer changed, and names it" \
		|| fail "removal: off and the changed decoy: $(printf '%s\n' "$out" | head -n 4 | tr '\n' ' ')"
	left="$(sudo find "$home/.aws" "$home/.ssh" -mindepth 1 -maxdepth 1 2> /dev/null | grep -v -E '/(credentials|config|id_ed25519|id_ed25519\.pub|known_hosts[^/]*)$' | tr '\n' ' ')"
	[ -z "$left" ] && pass "removal: off removed every other decoy" || fail "removal: off left $left"
	as "$user" "rm -f '$token'; rmdir '$(dirname "$token")'" > /dev/null
	sudo "$gbin" canaries on --user "$(id -u "$user")" > "$base/on-again.txt" 2>&1 || fail "removal: canaries on again failed"
	aws="$(decoy aws)"
	as "$user" "rm -f '$aws'" > /dev/null
	out="$(sudo "$gbin" canaries reconcile 2>&1)"
	printf '%s\n' "$out" > "$base/reconcile.txt"
	left="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys; print(next(c["state"] for c in json.load(sys.stdin)["canaries"] if c["kind"] == "aws"))')"
	[ "$left" = removed ] && printf '%s\n' "$out" | grep -q "left removed" && pass "removal: an upgrade's reconciliation leaves the decoy the developer removed removed, and says so" \
		|| fail "removal: reconcile: state $left: $(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
	sleep 2
	# Three decoys and the two ignore files, watched as markers.
	watches_left 5 && pass "removal: guardd watches the three decoys left and the two ignore files" || fail "removal: guardd watches $(canary_status 'c.get("watched")')"
	# A time change alone, which no event shows, leaves a
	# decoy planted and watched through an upgrade's reconciliation.
	tok="$(decoy token)"
	as "$user" "touch '$tok'" > /dev/null
	sudo "$gbin" canaries reconcile > "$base/reconcile-touch.txt" 2>&1
	state="$(sudo cat "$register" | /usr/bin/python3 -I -c 'import json, sys; print(next(c["state"] for c in json.load(sys.stdin)["canaries"] if c["kind"] == "token" and c["path"] == sys.argv[1]))' "$tok")"
	sleep 2
	[ "$state" = planted ] && watches_left 5 && pass "removal: a decoy whose times alone changed stays planted and watched through a reconciliation" \
		|| fail "removal: after touch and reconcile the token file is $state, watched $(canary_status 'c.get("watched")')"
	exit "$status"
	;;
uninstalled)
	# After guard-daemon.sh uninstall: the receipt and the home.
	r="$(ls -t /Users/Shared/guard-receipts/* 2> /dev/null | head -n 1)"
	if [ -n "$r" ] && grep -q "canaries: removed" "$r"; then
		pass "removal: uninstall removed the decoys still as planted, its receipt saying so"
	else
		fail "removal: the receipt says nothing of the decoys: $(grep -i canar "$r" 2> /dev/null | head -n 2 | tr '\n' ' ')"
	fi
	sudo test -e "$register" && fail "removal: the register is left" || pass "removal: the register went with Guard"
	listing "$user" > "$base/listing-$user-after"
	cmp -s "$base/listing-$user-before" "$base/listing-$user-after" && pass "removal: the home's names, sizes, modes and flags as before Guard planted" \
		|| fail "removal: the home differs: $(diff "$base/listing-$user-before" "$base/listing-$user-after" | head -n 4 | tr '\n' ' ')"
	exit "$status"
	;;
clean)
	for u in "$user" "$gituser"; do
		! id "$u" > /dev/null 2>&1 || sudo sysadminctl -deleteUser "$u" > /dev/null 2>&1
		sudo rm -rf "/Users/$u"
	done
	sudo rm -f /private/tmp/canck-agent.*
	echo "clean: the accounts are deleted"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
