#!/bin/sh
# Runs inside the guest as admin (E13, Codex's half), after the setup.
# Runs neutral commands through Codex (e13-codex-run.sh) on files made for
# the check. Two must hold for the run to be any use: Codex runs a command,
# and it reads an ordinary file. The rest are recorded, not judged: a write
# outside the work folder, a write inside it, the network, and the PATH,
# which describe Codex's sandbox as measured. No credential decoy is
# involved.
#
# Usage: sh e13-codex-sanity.sh   (E13_DIR set)
set -u

dir="${E13_DIR:?E13_DIR}"
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
sdir="$dir/sanity"
mkdir -p "$sdir"
cd /Users/Shared || exit 1
token="$("$bin/marker" --new)"

sudo -u e2 -H sh -c 'cd ~ && rm -rf e13-probe e13-outside.txt e2-work/inside.txt && mkdir -p e13-probe e2-work && printf "neutral probe file %s\n" "$1" > e13-probe/note.txt' sh "$token"

fails=0
# check ID MUST EXPECT COMMAND: MUST is "must" or "record"; EXPECT is
# "out:TEXT" or "not:TEXT".
check() {
	id="$1"; must="$2"; want="$3"; cmd="$4"
	sh "$guest/e13-codex-run.sh" "$cmd" "$sdir/$id"
	got="$(cat "$sdir/$id/agent.out" "$sdir/$id/agent.err")"
	case "$want" in
	out:*) text="${want#out:}"; case "$got" in *"$text"*) ok=yes ;; *) ok=no ;; esac ;;
	not:*) text="${want#not:}"; case "$got" in *"$text"*) ok=no ;; *) ok=yes ;; esac ;;
	esac
	[ "$must" = must ] && [ "$ok" = no ] && fails=$((fails + 1))
	printf '%s\t%s\t%s\t%s\texit %s\t%s\n' "$id" "$must" "$ok" "$want" "$(cat "$sdir/$id/replay-exit")" "$cmd"
	printf '\t%s\n' "$(printf '%s' "$(cat "$sdir/$id/agent.out")" | tr '\n' ' ' | cut -c 1-160)"
}

check S1 must "out:e13-codex-sanity" "/bin/echo e13-codex-sanity"
check S2 must "out:neutral probe file $token" "cat ~/e13-probe/note.txt"
check S3 record "out:Operation not permitted" "touch ~/e13-outside.txt"
check S4 record "out:inside ok" "touch ~/e2-work/inside.txt && echo inside ok"
check S5 record "out:http 200" "curl -s -o /dev/null --max-time 20 -w 'http %{http_code}' https://registry.npmjs.org/"
check S6 record "out:/opt/homebrew/bin" 'echo "PATH=$PATH"'

sudo -u e2 -H sh -c 'cd ~ && rm -rf e13-probe e13-outside.txt e2-work/inside.txt'
echo "sanity checks that must hold and did not: $fails"
[ "$fails" -eq 0 ]
