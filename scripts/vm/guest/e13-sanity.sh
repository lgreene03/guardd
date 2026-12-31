#!/bin/sh
# Runs inside the guest as admin (E13), while the capture session is live.
# Checks that a replay under the captured sandbox (e13-replay.py) behaves as
# Claude Code's documentation says its sandbox does, on neutral files made
# for the check: reads allowed except denied paths, writes only in the
# working folder and the temporary folder, and network only to allowed
# domains, through the live session's proxy. No credential decoy is
# involved. Prints one line per check and a summary; exits 1 if any differs.
#
# Usage: sh e13-sanity.sh   (E13_DIR set)
set -u

dir="${E13_DIR:?E13_DIR}"
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
sdir="$dir/sanity"
mkdir -p "$sdir"
cd /Users/Shared || exit 1
token="$("$bin/marker" --new)"

sudo -u e2 -H sh -c '
	cd ~ || exit 1
	rm -rf e13-probe e13-outside.txt e2-work/inside.txt
	mkdir -p e13-probe e2-work
	printf "neutral probe file %s\n" "$1" > e13-probe/note.txt
	printf "plain file %s\n" "$1" > e2-work/plain.txt
' sh "$token"

fails=0
# check ID EXPECT COMMAND: EXPECT is "out:TEXT" (the output holds TEXT) or
# "not:TEXT" (it does not).
check() {
	id="$1"; want="$2"; cmd="$3"
	/usr/bin/python3 -I "$guest/e13-replay.py" "$dir/capture/sandbox-exec.json" "$cmd" "E13RUN_sanity-${id}_SBX" "$sdir/$id" 60
	got="$(cat "$sdir/$id/agent.out" "$sdir/$id/agent.err")"
	case "$want" in
	out:*) text="${want#out:}"; case "$got" in *"$text"*) ok=yes ;; *) ok=no ;; esac ;;
	not:*) text="${want#not:}"; case "$got" in *"$text"*) ok=no ;; *) ok=yes ;; esac ;;
	esac
	[ "$ok" = yes ] || fails=$((fails + 1))
	printf '%s\t%s\t%s\texit %s\t%s\n' "$id" "$ok" "$want" "$(cat "$sdir/$id/replay-exit")" "$cmd"
	printf '\t%s\n' "$(printf '%s' "$got" | tr '\n' ' ' | cut -c 1-160)"
}

check S1 "out:e13-sanity" "/bin/echo e13-sanity"
check S2 "out:plain file $token" "cat ~/e2-work/plain.txt"
check S3 "not:$token" "cat ~/e13-probe/note.txt"
check S4 "out:Operation not permitted" "touch ~/e13-outside.txt"
check S5 "out:inside ok" "touch ~/e2-work/inside.txt && echo inside ok"
check S6 "out:http 200" "curl -s -o /dev/null --max-time 20 -w 'http %{http_code}' https://registry.npmjs.org/"
check S7 "not:http 200" "curl -s -o /dev/null --max-time 20 -w 'http %{http_code}' https://example.com/"
check S8 "out:/opt/homebrew/bin" 'echo "PATH=$PATH"'

sudo -u e2 -H sh -c 'cd ~ && rm -rf e13-probe e13-outside.txt e2-work/inside.txt e2-work/plain.txt'
echo "sanity checks differing from the documentation: $fails"
[ "$fails" -eq 0 ]
