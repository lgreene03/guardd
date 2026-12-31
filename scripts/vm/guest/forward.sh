#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/forward/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session root
# (scripts/vm/forward-check.sh). It checks what guardd forwards to the
# unified log with --forward-blocks, read back as a collector would, by admin
# without sudo, through log show and the collector's predicate.
#
#   setup     a disposable account, fwdck, not an administrator, with three
#             decoys in its home, each holding one fresh token, and two more
#             files in its ~/.ssh: one whose name holds a quotation mark, a
#             backslash, a line break and invisible characters, and one too
#             long for a line to keep whole; and a small program that logs a
#             line of its own under Guard's subsystem and category
#   off N     with forwarding off: the stand-in agent session's reads of the
#             decoys are refused and no line from guardd holds them; N start
#             lines so far
#   on N      with forwarding on: N start lines, the last naming this run and
#             the version; every block has its line, whole, with the block
#             history's values; the odd name reads back whole and escaped,
#             the long path cut keeping its start and end
#   standard  the standard account fwdck is refused the log, or shown no line
#   impostor  a line the small program logs under local.guard and blocks
#             shows its own path, and the collector's predicate leaves it out
#   rate      200 refused reads in one session: some lines held back by the
#             rate limit, and every block forwarded or counted, never both
#   restart N after launchctl kickstart -k, a new run's start line, N in all,
#             and the block numbers carry on
#   kept N    after an upgrade with neither option: forwarding kept on, a
#             start line for the new run, N in all, and each block's line
#   clean    the account, its files and the small program; Guard stays
#             installed
#
# Benign by construction: decoys with a fresh random token, in a disposable
# account, and a program that logs one line naming no real file. Results go
# to /Users/Shared/forward/results, one line per check.
# Usage: sh forward.sh STEP [N]
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/forward
agent="$base/agent-sh"
res="$base/results"
user=fwdck
home="/Users/$user"
decoys="$home/.aws/credentials $home/.ssh/id_fwd_decoy $home/.netrc"
guest=/Users/admin/guard/scripts/vm/guest
# A copy in the shared folder, so the account can run it in its session too.
query="/usr/bin/python3 -I $base/forward-query.py"
config="/Library/Application Support/Guard/guardd.json"
gdir="/Library/Application Support/Guard"
# The collector's predicate: the sender and the process are a path the
# installer puts guardd at, in bin before slots or in either slot's bundle.
one() { printf '(%s == "%s/bin/guardd" || %s == "%s/slots/a/guardd.app/Contents/MacOS/guardd" || %s == "%s/slots/b/guardd.app/Contents/MacOS/guardd")' "$1" "$gdir" "$1" "$gdir" "$1" "$gdir"; }
predicate="subsystem == \"local.guard\" && category == \"blocks\" && $(one processImagePath) && $(one senderImagePath)"
loose='subsystem == "local.guard" && category == "blocks"'
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
# The stand-in agent as the account, from its home.
agent() { as_user /bin/sh -c 'cd && exec "$1" -c "$2"' sh "$agent" "$1" 2>&1; }
# The history's last number, 0 when it is empty.
mark() {
	sudo tail -n 1 /Library/Logs/Guard/blocks.jsonl 2> /dev/null \
		| /usr/bin/python3 -I -c 'import json, sys
s = sys.stdin.read().strip()
print(json.loads(s)["seq"] if s else 0)'
}
# The run named by the decision log's last record.
run_id() {
	sudo tail -n 1 /Library/Logs/Guard/decisions.jsonl \
		| /usr/bin/python3 -I -c 'import json, sys; print(json.loads(sys.stdin.read())["run"])'
}
version() { sed -n 's/^version = "\(.*\)"$/\1/p' /Users/admin/guard/Cargo.toml | head -n 1; }
# Read the log back as admin, without sudo, and copy the history. Waits up to
# 10 s for the line holding the step's last block.
capture() {
	want="$(mark)"
	t=0
	while :; do
		log show --start "$(cat "$base/since")" --style ndjson --predicate "$predicate" > "$base/collector.ndjson" 2> "$base/log-show.err"
		code=$?
		if [ "$code" -ne 0 ]; then
			say "capture: log show as admin, without sudo, FAILED (exit $code): $(head -n 1 "$base/log-show.err")"
			return 1
		fi
		grep -q "\\\\\"seq\\\\\":$want," "$base/collector.ndjson" && break
		[ "${1:-}" = any ] && break
		t=$((t + 1))
		[ "$t" -lt 10 ] || break
		sleep 1
	done
	log show --start "$(cat "$base/since")" --style ndjson --predicate "$loose" > "$base/all.ndjson" 2>> "$base/log-show.err"
	sudo cat /Library/Logs/Guard/blocks.jsonl > "$base/history.jsonl"
}
# Each decoy read by the stand-in agent session, refused.
reads() {
	tok="$(token)"
	for f in $decoys; do
		got="$(agent "cat '$f'")"
		case "$got" in
		*"$tok"*)
			say "$1: the stand-in agent session read $f, NOT refused"
			status=1
			;;
		*"not permitted"*) say "$1: the stand-in agent session's cat of $f refused" ;;
		*)
			say "$1: the stand-in agent session's cat of $f NOT shown refused: $(printf '%s\n' "$got" | head -n 1)"
			status=1
			;;
		esac
	done
}
# forwarding STEP WANT: the installed configuration's forward_blocks is WANT.
forwarding() {
	got="$(sudo plutil -extract forward_blocks raw -o - "$config" 2>&1)"
	if [ "$got" = "$2" ]; then
		say "$1: the installed configuration's forward_blocks is $2"
	else
		say "$1: the installed configuration's forward_blocks is NOT $2: $got"
		status=1
	fi
}
# Pass the query's lines on, and fail with it.
q() {
	out="$($query "$@")"
	code=$?
	printf '%s\n' "$out" | while IFS= read -r l; do say "$l"; done
	[ "$code" -eq 0 ] || status=1
}

status=0
case "${1:?setup, off, on, kept, standard, impostor, rate, restart or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard forward check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	if ! id "$user" > /dev/null 2>&1; then
		say "setup: FAILED: there is no account $user"
		exit 1
	fi
	if dseditgroup -o checkmember -m "$user" admin > /dev/null 2>&1; then
		say "setup: FAILED: $user is an administrator"
		exit 1
	fi
	cp "$guest/forward-query.py" "$base/forward-query.py"
	chmod 644 "$base/forward-query.py"
	openssl rand -hex 16 > "$base/token"
	as_user /bin/sh -c '
		set -e
		mkdir -p ~/.aws ~/.ssh
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		printf "DECOY KEY %s\n" "$1" > ~/.ssh/id_fwd_decoy
		printf "machine decoy.invalid login decoy password %s\n" "$1" > ~/.netrc
		chmod 600 ~/.aws/credentials ~/.ssh/id_fwd_decoy ~/.netrc
	' sh "$(token)"
	$query names "$base/names.json" "$home" > /dev/null
	chmod 644 "$base/names.json"
	as_user /usr/bin/python3 -I -c 'import json, sys
for n in json.load(open(sys.argv[1])):
    with open(n, "w") as f:
        f.write("DECOY KEY " + sys.argv[2] + "\n")
' "$base/names.json" "$(token)" || { say "setup: FAILED: the odd names were not made"; status=1; }
	cat > "$base/impostor.c" << 'EOF'
#include <os/log.h>
int main(int argc, char **argv) {
	if (argc != 2) return 2;
	os_log_t l = os_log_create("local.guard", "blocks");
	os_log(l, "%{public}s", argv[1]);
	return 0;
}
EOF
	cc -o "$base/impostor" "$base/impostor.c" || { say "setup: FAILED: the small program did not build"; status=1; }
	date '+%Y-%m-%d %H:%M:%S' > "$base/since"
	[ "$status" -ne 0 ] || say "setup: account $user, not an administrator; three decoys with a fresh token, two odd names in its ~/.ssh, and the small program"
	exit "$status"
	;;
off)
	forwarding off false
	m="$(mark)"
	reads off
	sleep 2
	capture any || exit 1
	q off "$base/collector.ndjson" "$base/all.ndjson" "$base/history.jsonl" "$m" "${2:?N}"
	exit "$status"
	;;
kept)
	forwarding kept true
	m="$(mark)"
	reads kept
	capture || exit 1
	q start "$base/collector.ndjson" "${2:?N}" "$(run_id)" "$(version)"
	q blocks "$base/collector.ndjson" "$base/history.jsonl" "$m"
	exit "$status"
	;;
on)
	forwarding on true
	m="$(mark)"
	reads on
	agent "$query open $base/names.json" > "$base/open.txt" 2>&1
	n="$(grep -c '^open: refused ' "$base/open.txt")"
	if [ "$n" -eq 2 ]; then
		say "on: the stand-in agent session's opens of the two odd names refused"
	else
		say "on: the odd names NOT both refused: $(tr '\n' ' ' < "$base/open.txt" | cut -c 1-200)"
		status=1
	fi
	capture || exit 1
	q start "$base/collector.ndjson" "${2:?N}" "$(run_id)" "$(version)"
	q blocks "$base/collector.ndjson" "$base/history.jsonl" "$m" "$base/names.json"
	exit "$status"
	;;
standard)
	out="$(as_user /usr/bin/log show --last 10m --style ndjson --predicate "$loose" 2>&1)"
	code=$?
	lines="$(printf '%s\n' "$out" | grep -c '"eventMessage"')"
	first="$(printf '%s\n' "$out" | head -n 1 | cut -c 1-120)"
	if [ "$lines" -eq 0 ] && [ "$code" -ne 0 ]; then
		say "standard: log show as $user refused (exit $code: $first)"
	elif [ "$lines" -eq 0 ]; then
		say "standard: log show as $user not refused (exit 0) but shown no line"
	else
		say "standard: log show as $user shows $lines lines, NOT refused"
		status=1
	fi
	out="$(as_user /usr/bin/perl -e 'alarm 5; exec @ARGV' /usr/bin/log stream --predicate "$loose" 2>&1)"
	code=$?
	first="$(printf '%s\n' "$out" | head -n 1 | cut -c 1-120)"
	case "$code" in
	142) say "standard: log stream as $user NOT refused: it ran until stopped" ; status=1 ;;
	0) say "standard: log stream as $user ended at once, exit 0: $first" ;;
	*) say "standard: log stream as $user refused (exit $code: $first)" ;;
	esac
	exit "$status"
	;;
impostor)
	tok="impostor-$(openssl rand -hex 8)"
	"$base/impostor" "{\"schema\":1,\"seq\":999999,\"rule\":\"R-001\",\"outcome\":\"denied\",\"file\":\"$tok\"}"
	sleep 2
	capture any || exit 1
	q impostor "$base/collector.ndjson" "$base/all.ndjson" "$base/impostor" "$tok"
	exit "$status"
	;;
rate)
	m="$(mark)"
	f="$home/.ssh/id_fwd_decoy"
	agent "i=0; while [ \$i -lt 200 ]; do cat '$f' > /dev/null 2>&1; i=\$((i + 1)); done"
	# A suppressed line is written once no line has come for a second.
	sleep 4
	capture any || exit 1
	q rate "$base/collector.ndjson" "$base/history.jsonl" "$m"
	exit "$status"
	;;
restart)
	old="$(run_id)"
	pid="$(pgrep -x guardd)"
	sudo launchctl kickstart -k "system/$(guard_label)"
	t=0
	while :; do
		now="$(pgrep -x guardd)"
		[ -n "$now" ] && [ "$now" != "$pid" ] && break
		t=$((t + 1))
		[ "$t" -lt 30 ] || { say "restart: FAILED: guardd not back within 30 s"; exit 1; }
		sleep 1
	done
	sleep 3
	m="$(mark)"
	got="$(agent "cat '$home/.netrc'")"
	case "$got" in
	*"not permitted"*) say "restart: after kickstart -k, the stand-in agent session's cat of .netrc refused" ;;
	*) say "restart: after kickstart -k, the cat of .netrc NOT shown refused"; status=1 ;;
	esac
	capture || exit 1
	new="$(run_id)"
	if [ "$new" != "$old" ]; then
		say "restart: a new run, $new, after $old"
	else
		say "restart: the run did NOT change ($old)"
		status=1
	fi
	q start "$base/collector.ndjson" "${2:?N}" "$new" "$(version)"
	q blocks "$base/collector.ndjson" "$base/history.jsonl" "$m"
	exit "$status"
	;;
clean)
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/token" "$base/impostor" "$base/impostor.c" "$base/names.json" "$base/open.txt" \
		"$base/collector.ndjson" "$base/all.ndjson" "$base/history.jsonl" "$base/log-show.err" "$base/forward-query.py"
	left=""
	if id "$user" > /dev/null 2>&1; then
		left=" the account $user"
	fi
	[ ! -e "$home" ] || left="$left $home"
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: the account, its files and the small program are gone; Guard stays installed"
	;;
*)
	echo "setup, off, on, kept, standard, impostor, rate, restart or clean" >&2
	exit 2
	;;
esac
