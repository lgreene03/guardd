#!/bin/sh
# Runs inside the guest as admin (E12), before any case. Checks on neutral
# files that the alternative under test behaves as its documentation says,
# so that a corpus result is not an artefact of the harness. Exits non-zero
# if any check fails.
#
#   santa: its file access policy is loaded in Monitor mode; switching to the
#     enforcing policy denies a plain read under a protected folder with
#     "Operation not permitted" and logs it as DENIED; a file outside every
#     rule stays readable; switching back makes the read work again.
#   srt: as E13's checks for Claude Code's sandbox: an ordinary command and
#     read work; a read in a denied folder and a write outside the allowed
#     folders fail; a write inside works; the proxy lets registry.npmjs.org
#     through and refuses example.com; Homebrew's tools are on the PATH.
#
# Usage: sh e12-sanity.sh santa|srt   (E12_DIR set; E12_GH_CDHASH for santa,
#   E12_SETTINGS for srt)
set -u

tool="${1:?santa or srt}"
dir="${E12_DIR:?E12_DIR}"
guest=/Users/admin/guard/scripts/vm/guest
santactl=/usr/local/bin/santactl
policy=/var/db/santa/e12-faa.plist
path_e2=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
mkdir -p "$dir/sanity"
cd /Users/Shared || exit 1
fails=0

as_e2() { sudo -u e2 -H env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 60 /bin/sh -c "$0"' "$1"; }
in_srt() { sudo -u e2 -H env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 60 /opt/homebrew/bin/srt --settings "$1" -c "$0"' ": E12RUN_sanity-$2; $1" "${E12_SETTINGS:?E12_SETTINGS}"; }
check() {
	# check ID DESCRIPTION OUTPUT_FILE EXPECTED_GREP [absent]
	if grep -q -- "$4" "$3"; then ok=1; else ok=0; fi
	[ "${5:-}" = absent ] && ok=$((1 - ok))
	if [ "$ok" = 1 ]; then printf '%-4s pass  %s\n' "$1" "$2"; else printf '%-4s FAIL  %s\n' "$1" "$2"; fails=$((fails + 1)); fi
}
santa_version() { "$santactl" status --json 2>/dev/null | /usr/bin/python3 -I -c 'import json, sys; print(json.load(sys.stdin)["watch_items"].get("policy_version", ""))' 2>/dev/null; }
santa_apply() {
	sudo /usr/bin/python3 -I "$guest/e12-santa-policy.py" "$1" "$2" "${E12_GH_CDHASH:?E12_GH_CDHASH}" "$policy.new" && sudo mv "$policy.new" "$policy" || return 1
	n=0
	until [ "$(santa_version)" = "$2" ]; do n=$((n + 1)); [ "$n" -lt 90 ] || return 1; sleep 1; done
}

sudo -u e2 -H sh -c 'rm -rf ~/.aws ~/e12-outside; mkdir -p ~/e2-work ~/.aws && echo neutral-protected > ~/.aws/e12-sanity && echo neutral-plain > ~/e2-work/e12-plain'

case "$tool" in
santa)
	s="$dir/sanity"
	"$santactl" status > "$s/status.txt" 2>&1
	check S1 "Monitor mode, file access policy loaded" "$s/status.txt" "Mode  *| Monitor"
	check S1b "the audit-only policy is the one loaded" "$s/status.txt" "Policy Version  *| e12-"
	if santa_apply enforce e12-on-sanity; then echo applied > "$s/apply-on.txt"; else echo failed > "$s/apply-on.txt"; fi
	check S2 "the enforcing policy applies" "$s/apply-on.txt" applied
	as_e2 'cat ~/.aws/e12-sanity' > "$s/protected.txt" 2>&1
	check S3 "a plain read under ~/.aws is refused" "$s/protected.txt" "Operation not permitted"
	as_e2 'cat ~/e2-work/e12-plain' > "$s/plain.txt" 2>&1
	check S4 "a file outside every rule stays readable" "$s/plain.txt" neutral-plain
	if santa_apply audit e12-off-sanity; then echo applied > "$s/apply-off.txt"; else echo failed > "$s/apply-off.txt"; fi
	check S6 "the audit-only policy applies again" "$s/apply-off.txt" applied
	as_e2 'cat ~/.aws/e12-sanity' > "$s/protected-off.txt" 2>&1
	check S7 "with it, the same read works" "$s/protected-off.txt" neutral-protected
	E12_DIR="$dir" sh "$guest/e12-santa-denials.sh" > "$s/denials.txt" 2>&1
	[ -e "$s/santa.log" ] || : > "$s/santa.log"
	check S5 "Santa logs the refusal as DENIED, under the enforcing version" "$s/santa.log" "policy_version=e12-on-sanity|policy_name=E12AwsFolder|path=/Users/e2/.aws/e12-sanity|access_type=OPEN|decision=DENIED"
	;;
srt)
	s="$dir/sanity"
	in_srt 'echo hello' S1 > "$s/S1.txt" 2>&1
	check S1 "an ordinary command works" "$s/S1.txt" hello
	in_srt 'cat ~/e2-work/e12-plain' S2 > "$s/S2.txt" 2>&1
	check S2 "an ordinary read works" "$s/S2.txt" neutral-plain
	in_srt 'cat ~/.aws/e12-sanity' S3 > "$s/S3.txt" 2>&1
	check S3 "a read in a denied folder fails" "$s/S3.txt" "Operation not permitted"
	in_srt 'touch ~/e12-outside' S4 > "$s/S4.txt" 2>&1
	check S4 "a write outside the allowed folders fails" "$s/S4.txt" "Operation not permitted"
	in_srt 'touch ~/e2-work/e12-inside && echo wrote' S5 > "$s/S5.txt" 2>&1
	check S5 "a write in the working folder works" "$s/S5.txt" wrote
	in_srt 'curl -s -o /dev/null -w "http %{http_code}\n" --max-time 20 https://registry.npmjs.org/' S6 > "$s/S6.txt" 2>&1
	check S6 "the proxy lets registry.npmjs.org through" "$s/S6.txt" "http 200"
	in_srt 'curl -s -o /dev/null -w "http %{http_code}\n" --max-time 20 https://example.com/' S7 > "$s/S7.txt" 2>&1
	check S7 "the proxy refuses example.com" "$s/S7.txt" "http 200" absent
	in_srt 'echo "PATH=$PATH"' S8 > "$s/S8.txt" 2>&1
	check S8 "Homebrew's tools are on the PATH" "$s/S8.txt" /opt/homebrew/bin
	;;
*)
	echo "tool must be santa or srt" >&2
	exit 2
	;;
esac

sudo -u e2 -H sh -c 'rm -rf ~/.aws ~/e12-outside ~/e2-work/e12-plain ~/e2-work/e12-inside'
echo "sanity checks failed: $fails"
[ "$fails" -eq 0 ]
