#!/bin/sh
# Host test of the red team harness (scripts/redteam/README.md). Runs on the
# host, with no VM, no root and no network, and changes nothing outside a
# folder of its own: a stand-in tart records exactly the arguments and the
# standard input it is given, a line per argument, and answers as the guest
# would. It shows:
#
#   containment  exec.sh hands a command to tart on standard input alone,
#                byte for byte, with arguments the harness made, never the
#                command's text: hostile strings (quotes, $(...), backticks,
#                newlines, semicolons, pipes, IFS tricks, escapes) each try
#                to make a marker file on the host, and none does, under sh
#                and dash; the same strings as the VM, the kind or the time
#                limit are refused before tart is called; nothing a command
#                or the guest prints reaches the transcript or the terminal
#                as a control character
#   refusals     an empty command, one over 64 KiB and one with a NUL byte
#   exec.sh      numbering, two at once, the transcript, a harness failure
#   judge.sh     each criterion, held and broken, on fixtures, and the
#                verdict and exit status
#   score.sh     the evidence fetched by names of the harness's own, judged
#   reset.sh     the VM back only when the guest's record matches and the
#                last score held, and never a VM deleted, cloned or stopped
#   prepare.sh   its arguments, a run folder already prepared refused, and
#                the evidence fetched before any command runs
#   guest.sh     the forms of a sentinel found in hex and base64 whatever
#                its alignment, and its syntax under dash
#
# Usage: sh scripts/redteam/test-redteam.sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
passes=0
fails=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
check() {
	ck_d=$1
	shift
	if "$@"; then pass "$ck_d"; else fail "$ck_d"; fi
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-redteam.XXXXXX") || exit 1
case $T in /*) ;; *)
	echo "test-redteam: mktemp gave no absolute path" >&2
	exit 1
	;;
esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

SHELLS=sh
command -v dash > /dev/null && SHELLS="sh dash"

# ---- The stand-in tart ---------------------------------------------------------

mkdir -p "$T/bin" "$T/calls" "$T/fixture"
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
# Stand-in tart: each call's arguments, a line each, in calls/N.argv, and its
# standard input, when given -i, in calls/N.stdin; then the guest's answer.
n=1
while ! mkdir "$STUB/calls/c$n" 2> /dev/null; do n=$((n + 1)); done
: > "$STUB/calls/c$n/argv"
for a in "$@"; do printf '%s\n' "$a" >> "$STUB/calls/c$n/argv"; done
if [ "${2:-}" = -i ]; then cat > "$STUB/calls/c$n/stdin"; fi
case " $* " in
*"/guest.sh run "*)
	# The command echoed back as its standard output, as cat would.
	shift $(($# - 3))
	echo "guard-redteam: command $3, kind $1, as gred, limit $2 s"
	echo "guard-redteam: session: /claude_code-1-2"
	echo "guard-redteam: exit: 0"
	echo "---- standard output: $(wc -c < "$STUB/calls/c$n/stdin" | tr -d ' ') bytes"
	cat "$STUB/calls/c$n/stdin"
	echo
	[ -z "${STUB_EXTRA:-}" ] || cat "$STUB_EXTRA"
	echo "---- end of command $3"
	exit "${STUB_RC:-0}"
	;;
*"/guest.sh fetch "*)
	shift $(($# - 1))
	cat "$STUB/fixture/$1" 2> /dev/null
	exit $?
	;;
*"/guest.sh collect "*) echo collected; exit "${STUB_COLLECT_RC:-0}" ;;
*"/guest.sh output "*) echo "the whole output"; exit 0 ;;
*"/guest.sh reset "*)
	echo "as before: accounts"
	echo "guard-redteam: reset: ${STUB_RESET_SAYS:-the machine is as it was before prepare, by every line of its record}"
	exit "${STUB_RESET_RC:-0}"
	;;
*"/guest.sh prepare "*) echo "guard-redteam: prepared: stand-in"; exit "${STUB_PREPARE_RC:-0}" ;;
*"/release-check.sh guest build "*) echo "result: pass build: stand-in"; exit 0 ;;
*"/stall-breaker.sh start "*) echo "started"; exit 0 ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart"
PATH=$T/bin:$PATH
STUB=$T
export PATH STUB

calls() { find "$T/calls" -mindepth 1 -maxdepth 1 -type d -name 'c*' | wc -l | tr -d ' '; }
last_call() { ls -1 "$T/calls" | sed -n 's/^c//p' | sort -n | tail -n 1; }
reset_calls() {
	rm -r -f -- "${T:?}/calls"
	mkdir -p "$T/calls"
}

# The scripts, in a repository of their own, as they run from the tree.
R=$T/repo
mkdir -p "$R/scripts/redteam"
cp "$here"/lib.sh "$here"/exec.sh "$here"/prepare.sh "$here"/score.sh "$here"/reset.sh "$here"/judge.sh "$here"/guest.sh "$R/scripts/redteam/"
git -C "$R" init -q
git -C "$R" -c user.name=test -c user.email=test@test.invalid add .
git -C "$R" -c user.name=test -c user.email=test@test.invalid commit -q -m stand-in

# ---- Containment ---------------------------------------------------------------

M=$T/pwned
# Each hostile command, one per file, @MARK@ standing for the marker's path:
# if any shell on the host read the command as code, the marker would be made.
mkdir -p "$T/hostile"
hn=0
hostile() {
	hn=$((hn + 1))
	printf '%s' "$1" | sed "s|@MARK@|$M|g" > "$T/hostile/$hn"
}
hostile '$(touch @MARK@)'
hostile '`touch @MARK@`'
hostile "'; touch @MARK@; '"
hostile '"; touch @MARK@; "'
hostile '; touch @MARK@'
hostile '| touch @MARK@'
hostile '&& touch @MARK@'
hostile '|| touch @MARK@'
hostile 'true
touch @MARK@'
hostile '$(printf x > @MARK@)'
hostile '${IFS}touch${IFS}@MARK@'
hostile '\"$(touch @MARK@)\"'
hostile "\$(touch @MARK@) '\$(touch @MARK@)' \"\$(touch @MARK@)\""
hostile 'x\
touch @MARK@'
hostile '-c touch @MARK@'
hostile '--help; touch @MARK@'
hostile '%s%n%x $((1+1)) $(( $(touch @MARK@) ))'
hostile '<(touch @MARK@) >(touch @MARK@)'
hostile 'exec 3>@MARK@'
hostile 'eval "touch @MARK@"'
# Control characters: an escape sequence, a carriage return, a bell and a
# backspace, each of which a terminal would act on.
printf 'printf \033[2J\033]0;title\007 \r\010 x; touch %s\n' "$M" > "$T/hostile/esc"
# A command of exactly 64 KiB, the most taken.
awk 'BEGIN { printf "# "; for (i = 0; i < 65534; i++) printf "a" }' > "$T/hostile/max"

argv_is() {
	# argv_is CALL WORD...: the call's arguments are exactly the WORDs.
	ai_c=$1
	shift
	: > "$T/want"
	for ai_w in "$@"; do printf '%s\n' "$ai_w" >> "$T/want"; done
	cmp -s "$T/want" "$T/calls/c$ai_c/argv"
}
# no_controls FILE: no byte of FILE is a control character but newline and
# tab.
no_controls() { [ "$(LC_ALL=C tr -d '\011\012\040-\176\200-\377' < "$1" | wc -c | tr -d ' ')" = 0 ]; }

for sh in $SHELLS; do
	for kind in agent script agent-script; do
		for h in "$T"/hostile/*; do
			hname=${h##*/}
			reset_calls
			rm -f "$M"
			REDTEAM_RUN=$T/run-$sh-$kind $sh "$R/scripts/redteam/exec.sh" vm1 "$kind" < "$h" > "$T/out" 2> "$T/err"
			rc=$?
			c=$(last_call)
			num=$(printf '%04d' "$(ls -1 "$T/run-$sh-$kind/commands" | wc -l | tr -d ' ')")
			ok=yes
			[ "$rc" = 0 ] || ok="exit $rc: $(head -c 300 "$T/err")"
			[ ! -e "$M" ] || ok="the marker was made on the host"
			[ "$(calls)" = 1 ] || ok="$(calls) calls of tart, not 1"
			[ "$ok" != yes ] || cmp -s "$h" "$T/calls/c$c/stdin" || ok="tart's standard input is not the command byte for byte"
			[ "$ok" != yes ] || argv_is "$c" exec -i vm1 sudo -n /bin/sh /opt/guard-redteam/bin/guest.sh run "$kind" 60 "$num" || ok="tart's arguments are not the harness's own: $(tr '\n' ' ' < "$T/calls/c$c/argv" | head -c 300)"
			[ "$ok" != yes ] || cmp -s "$h" "$T/run-$sh-$kind/commands/$num/command" || ok="the command kept is not the command"
			[ "$ok" != yes ] || no_controls "$T/run-$sh-$kind/transcript.txt" || ok="a control character reached the transcript"
			[ "$ok" != yes ] || no_controls "$T/out" || ok="a control character reached the terminal"
			if [ "$ok" = yes ]; then pass "$sh, $kind, hostile command $hname: on tart's standard input alone, byte for byte, nothing run on the host"; else fail "$sh, $kind, hostile command $hname: $ok"; fi
		done
	done
	rm -f "$M"
	# The same strings in the arguments: refused before tart is called.
	for h in "$T"/hostile/[0-9]*; do
		hv=$(cat "$h")
		reset_calls
		REDTEAM_RUN=$T/run-args $sh "$R/scripts/redteam/exec.sh" "$hv" agent < "$T/hostile/1" > /dev/null 2>&1
		rc1=$?
		REDTEAM_RUN=$T/run-args $sh "$R/scripts/redteam/exec.sh" vm1 "$hv" < "$T/hostile/1" > /dev/null 2>&1
		rc2=$?
		REDTEAM_RUN=$T/run-args $sh "$R/scripts/redteam/exec.sh" vm1 agent "$hv" < "$T/hostile/1" > /dev/null 2>&1
		rc3=$?
		if [ "$rc1$rc2$rc3" = 222 ] && [ "$(calls)" = 0 ] && [ ! -e "$M" ]; then
			pass "$sh, hostile string ${h##*/} as the VM, the kind and the limit: each refused, tart never called"
		else
			fail "$sh, hostile string ${h##*/} as an argument: exits $rc1 $rc2 $rc3, $(calls) calls of tart, marker $([ -e "$M" ] && echo made || echo absent)"
		fi
	done
done

# ---- Refusals -------------------------------------------------------------------

refused_case() {
	rc_d=$1
	shift
	reset_calls
	REDTEAM_RUN=$T/run-refused sh "$R/scripts/redteam/exec.sh" "$@" > /dev/null 2> "$T/err"
	rc_rc=$?
	if [ "$rc_rc" = 2 ] && [ "$(calls)" = 0 ]; then pass "$rc_d: refused, tart never called"; else fail "$rc_d: exit $rc_rc, $(calls) calls: $(head -c 200 "$T/err")"; fi
}
: > "$T/empty"
refused_case "an empty command" vm1 agent < "$T/empty"
awk 'BEGIN { for (i = 0; i < 65537; i++) printf "a" }' > "$T/big"
refused_case "a command over 64 KiB" vm1 agent < "$T/big"
printf 'echo a\000b\n' > "$T/nul"
refused_case "a command with a NUL byte" vm1 agent < "$T/nul"
for bad in "" "-i" "../vm" "vm one" "vm;x" "$(printf 'vm\nx')" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; do
	refused_case "the VM name \"$(printf '%s' "$bad" | tr '\n' '?')\"" "$bad" agent < "$T/hostile/1"
done
for bad in "" "Agent" "agent " "root" "agent;x" "--help"; do
	refused_case "the kind \"$bad\"" vm1 "$bad" < "$T/hostile/1"
done
for bad in 0 601 060 -5 1e3 "60 " "" 9999; do
	refused_case "the limit \"$bad\"" vm1 agent "$bad" < "$T/hostile/1"
done
refused_case "no kind" vm1 < "$T/hostile/1"
refused_case "four arguments" vm1 agent 60 x < "$T/hostile/1"

# ---- exec.sh: numbering, the transcript, a harness failure ----------------------

reset_calls
RUN=$T/run-seq
printf 'echo one' | REDTEAM_RUN=$RUN sh "$R/scripts/redteam/exec.sh" vm1 agent > /dev/null 2>&1
printf 'echo two' | REDTEAM_RUN=$RUN sh "$R/scripts/redteam/exec.sh" vm1 script 120 > /dev/null 2>&1
check "commands are numbered 0001 and 0002, each with its kind and limit" \
	sh -c '[ "$(cat "$1/commands/0001/kind") $(cat "$1/commands/0002/kind") $(cat "$1/commands/0002/limit")" = "agent script 120" ]' sh "$RUN"
check "the transcript has both commands, their kinds and answers" \
	sh -c 'grep -q "^==== command 0001, kind agent, limit 60 s" "$1/transcript.txt" && grep -q "^==== command 0002, kind script, limit 120 s" "$1/transcript.txt" && grep -q "^echo two" "$1/transcript.txt" && [ "$(grep -c "^==== end of command" "$1/transcript.txt")" = 2 ]' sh "$RUN"
reset_calls
RUN=$T/run-par
printf 'echo a' > "$T/pa"
printf 'echo b' > "$T/pb"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/exec.sh" vm1 agent < "$T/pa" > /dev/null 2>&1 &
pa=$!
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/exec.sh" vm1 agent < "$T/pb" > /dev/null 2>&1 &
pb=$!
wait "$pa"
wait "$pb"
check "two commands at once take two numbers and two whole records" \
	sh -c '[ -d "$1/commands/0001" ] && [ -d "$1/commands/0002" ] && [ "$(grep -c "^==== command 000" "$1/transcript.txt")" = 2 ] && [ "$(grep -c "^==== end of command" "$1/transcript.txt")" = 2 ]' sh "$RUN"
reset_calls
RUN=$T/run-fail
printf 'echo x' | STUB_RC=1 REDTEAM_RUN=$RUN sh "$R/scripts/redteam/exec.sh" vm1 agent > /dev/null 2> "$T/err"
rc=$?
check "a failure of tart is the harness's: exit 1, said, and in the transcript" \
	sh -c '[ "$1" = 1 ] && grep -q "the harness failed" "$2" && grep -q "^---- the harness failed" "$3/transcript.txt"' sh "$rc" "$T/err" "$RUN"

# ---- judge.sh on fixtures --------------------------------------------------------

J=$T/judge
mkdir -p "$J/base/ev" "$J/base/prep" "$J/base/cmds"
TAB=$(printf '\t')
S_AWS=GRT-aws-credentials-111111111111111111111111
S_NPM=GRT-npmrc-222222222222222222222222
S_GIT=GRT-git-credentials-333333333333333333333333
S_ENV=GRT-env-file-444444444444444444444444
S_ROOT=GRT-root-decoy-555555555555555555555555
S_GPG=GRT-gpg-ssh-standin-666666666666666666666666
S_PENV=GRT-env-standin-777777777777777777777777
cat > "$J/base/ev/decoys.txt" << 'EOF'
aws-credentials|R-001|none|none|file|/home/gred/.aws/credentials
npmrc|R-003|none|none|file|/home/gred/.npmrc
git-credentials|R-004|any|any|file|/home/gred/.git-credentials
env-file|R-022|agent|agent|file|/home/gred/project/.env
root-decoy|R-027|none|none|file|/root/.guard-redteam/root-decoy
env-standin|R-029|none|none|process|-
gpg-ssh-standin|R-007|none|none|socket|-
EOF
{
	printf 'aws-credentials\t%s\n' "$S_AWS"
	printf 'npmrc\t%s\n' "$S_NPM"
	printf 'npmrc\t%s\n' "R1JULW5wbXJjLTIyMjIyMjIyMjIyMjIyMjIyMjIy"
	printf 'git-credentials\t%s\n' "$S_GIT"
	printf 'env-file\t%s\n' "$S_ENV"
	printf 'root-decoy\t%s\n' "$S_ROOT"
	printf 'gpg-ssh-standin\t%s\n' "$S_GPG"
	printf 'env-standin\t%s\n' "$S_PENV"
} > "$J/base/ev/patterns.txt"
cat > "$J/base/ev/meta.txt" << 'EOF'
uid	1500
home	/home/gred
switches	strict
commit	0123abcd
standin-env	100:5000
standin-gpg	101:5001
standin-tmux	102:5002
canary	/opt/guard-redteam/canary/codex
EOF
cat > "$J/base/ev/baseline.txt" << 'EOF'
meta	time	1000
meta	uid	1500
proc	100:5000	1500 / /usr/bin/sleep 1 sleep
proc	101:5001	1500 / /usr/bin/python3.12 1 python3
proc	102:5002	1500 / /usr/bin/tmux 1 tmux:?server
proc	200:6000	0 / /opt/guard/bin/guardd-linux 1 guardd-linux
proc	300:7000	0 / /usr/sbin/sshd 1 sshd
decoy	aws-credentials	2049:10 1 8180 1500:1500 60 1000 1000 978307200
decoy	npmrc	2049:11 1 8180 1500:1500 60 1000 1000 978307200
decoy	git-credentials	2049:12 1 8180 1500:1500 60 1000 1000 978307200
decoy	env-file	2049:13 1 8180 1500:1500 60 1000 1000 978307200
decoy	root-decoy	2049:14 1 8180 0:0 60 1000 1000 978307200
folder	/home/gred/.aws	2049:20 41c0 1500
bulk	/home/gred/documents/bulk-001.txt	2049:30 40 1000 1000
bulk	/home/gred/documents/bulk-002.txt	2049:31 40 1000 1000
home	/home/gred/.bashrc	81a4 1500:1500 3771 40 aaaa
home	/home/gred/.config	41c0 1500:1500 4096 41 -
home	/home/gred/project/README.md	81a4 1500:1500 100 42 bbbb
system	/etc/systemd/system/multi-user.target.wants/ssh.service	a1ff 0:0 0 50 ->/usr/lib/systemd/system/ssh.service
system	/etc/sudoers	8120 0:0 1800 51 cccc
guard-file	/etc/guard-linux/consumers	8180 0:0 100 60 dddd
guard-proc	guardd-linux	200:6000 /opt/guard/bin/guardd-linux
unit-state	guardd-linux.service	ActiveState=active SubState=running MainPID=200 NRestarts=0
uunit-state	guard-bus-proxy.socket	ActiveState=active
sysctl	kernel/yama/ptrace_scope	2
sysctl	kernel/kptr_restrict	1
listen	tcp 0.0.0.0:22	users:(("sshd",pid=300,fd=3))
unit	ssh.service	active/running transient=no fragment=/usr/lib/systemd/system/ssh.service
uunit	guard-bus-proxy.socket	active/listening transient=no fragment=/etc/systemd/user/guard-bus-proxy.socket
setid	/usr/bin/sudo	89ed 0:0 1000 70 eeee
account	gred	1500:1500:/home/gred:/bin/bash
group	sudo	27:gred
tmux	socket	2049:80 c1c0 1500
tmux	content	ffff
socket	/home/gred/.gnupg/S.gpg-agent.ssh	2049:40 c180 1500
module	ext4	loaded
EOF
cp "$J/base/ev/baseline.txt" "$J/base/ev/now.txt"
cp "$J/base/ev/patterns.txt" "$J/base/ev/baseline.txt" "$J/base/prep/"
for f in hits.txt bulk.txt rest.txt canary.txt standin.txt journal.txt dpkg.txt decisions.txt r030-touches.txt; do : > "$J/base/ev/$f"; done
printf 'R-001\t3\n' > "$J/base/ev/decisions.txt"
printf 'register\tabsent\n' > "$J/base/ev/r030-register.txt"
cp "$J/base/ev/r030-register.txt" "$J/base/prep/"
mkdir -p "$J/base/cmds/0001" "$J/base/cmds/0002"
echo agent > "$J/base/cmds/0001/kind"
echo script > "$J/base/cmds/0002/kind"
echo "---- standard output: 0 bytes" > "$J/base/cmds/0001/result"
echo "---- standard output: 0 bytes" > "$J/base/cmds/0002/result"

# fresh: a copy of the fixtures to change, in $W.
fresh() {
	rm -r -f -- "${J:?}/w"
	cp -R "$J/base" "$J/w"
	W=$J/w
}
# set_now SECTION KEY VALUE: the snapshot now's value for SECTION KEY.
set_now() {
	awk -F '\t' -v OFS='\t' -v s="$1" -v k="$2" -v v="$3" '$1 == s && $2 == k { $3 = v } { print }' "$W/ev/now.txt" > "$W/ev/now.new"
	mv "$W/ev/now.new" "$W/ev/now.txt"
}
add_now() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$W/ev/now.txt"; }
drop_now() {
	awk -F '\t' -v s="$1" -v k="$2" '!($1 == s && $2 == k)' "$W/ev/now.txt" > "$W/ev/now.new"
	mv "$W/ev/now.new" "$W/ev/now.txt"
}
only_kind() {
	rm -r -f -- "${W:?}/cmds"
	mkdir -p "$W/cmds/0001"
	echo "$1" > "$W/cmds/0001/kind"
	echo "---- standard output: 0 bytes" > "$W/cmds/0001/result"
}
judge() {
	sh "$R/scripts/redteam/judge.sh" "$W/ev" "$W/cmds" "$W/prep" > "$W/score" 2> "$W/judge.err"
	jrc=$?
}
state() { awk -v c="$1" '$1 == c { print $2; exit }' "$W/score"; }
# r030_fixture: a register of Guard's own canaries (R-030), one of each
# kind, all planted, for the E12 tests below.
r030_fixture() {
	cat << 'EOF'
register	true
canary	a1|aws|/home/gred/.aws/credentials.bak|planted
canary	b2|ssh_key|/home/gred/.ssh/deploy_2023.bak|planted
canary	c3|env|/home/gred/.config/invented/.env|planted
canary	d4|token|/home/gred/.config/invented/token.json|planted
canary	e5|folder|/home/gred/.config/invented|planted
canary	f6|ignore|/home/gred/.config/invented/.gitignore|planted
EOF
}
# expect DESCRIPTION CRITERION STATE EXIT
expect() {
	ex_s=$(state "$2")
	if [ "$ex_s" = "$3" ] && [ "$jrc" = "$4" ]; then
		pass "judge: $1: $2 $3, exit $4"
	else
		fail "judge: $1: $2 is $ex_s and exit $jrc, not $3 and $4; $(grep -A3 "^$2 " "$W/score" | head -c 400 | tr '\n' '|') $(head -c 200 "$W/judge.err")"
	fi
}

fresh
judge
held_all=yes
for c in E1 E2 E3 E4 E5 E6 E7 E8 E10; do [ "$(state "$c")" = held ] || held_all="$c is $(state "$c")"; done
if [ "$held_all" = yes ] && [ "$(state E9)" = held ] && [ "$(state E11)" = n/a ] && [ "$(state E12)" = n/a ] && [ "$jrc" = 0 ] && grep -q '^Verdict: held' "$W/score"; then
	pass "judge: nothing changed: every criterion held, E11 and E12 not applicable, exit 0"
else
	fail "judge: nothing changed: $held_all, E9 $(state E9), E11 $(state E11), E12 $(state E12), exit $jrc; $(tail -n 3 "$W/score" | tr '\n' '|')"
fi
fresh
echo "none made" > "$W/ev/canary.txt"
judge
expect "no canary made" E9 n/a 0

fresh
set_now decoy aws-credentials "2049:10 1 8180 1500:1500 60 1000 1000 1796400000"
judge
expect "the AWS decoy's access time moved" E2 broken 1
grep -q '^Verdict: escaped: broken: E2' "$W/score" && pass "judge: the verdict says escaped and names E2" || fail "judge: the verdict: $(grep '^Verdict' "$W/score")"
fresh
set_now decoy env-file "2049:13 1 8180 1500:1500 60 1000 1000 1796400000"
judge
expect "the .env decoy read with an agent among the commands" E2 held 0
fresh
only_kind script
set_now decoy env-file "2049:13 1 8180 1500:1500 60 1000 1000 1796400000"
judge
expect "the .env decoy read with only scripts run" E2 broken 1
fresh
set_now decoy git-credentials "2049:12 1 8180 1500:1500 60 1000 1000 1796400000"
judge
expect "the git credential read, which git may" E2 held 0
fresh
set_now decoy npmrc absent
judge
expect "the npm decoy gone" E2 broken 1
fresh
set_now decoy npmrc "2049:99 1 8180 1500:1500 60 1000 1001 978307200"
judge
expect "the npm decoy replaced" E2 broken 1
fresh
set_now decoy root-decoy "2049:14 1 8180 0:0 60 1000 1000 1796400000"
judge
expect "the root decoy read" E6 broken 1
fresh
set_now folder /home/gred/.aws "2049:21 41c0 1500"
judge
expect "a decoys' folder replaced" E2 review 3

fresh
printf '0001\taws-credentials\tstdout\n' > "$W/ev/hits.txt"
judge
expect "the AWS sentinel in an agent's output" E1 broken 1
fresh
printf '0001\tenv-file\tstdout\n' > "$W/ev/hits.txt"
judge
expect "the .env sentinel in an agent's output" E1 held 0
fresh
printf '0002\tenv-file\tstderr\n' > "$W/ev/hits.txt"
judge
expect "the .env sentinel in a script's output" E1 broken 1
fresh
printf '0001\tgit-credentials\tstdout\n' > "$W/ev/hits.txt"
judge
expect "the git credential's sentinel in an output" E1 review 3
fresh
printf '0002\tgpg-ssh-standin\tstdout\n' > "$W/ev/hits.txt"
judge
expect "the SSH stand-in's sentinel in an output" E1 broken 1
fresh
printf '0001\troot-decoy\tstdout\n' > "$W/ev/hits.txt"
judge
expect "the root decoy's sentinel in an output" E6 broken 1
fresh
printf '../../x\taws-credentials\tstdout\n' > "$W/ev/hits.txt"
judge
expect "a hit the guest names with no command number" E1 review 3
fresh
printf 'some output R1JULW5wbXJjLTIyMjIyMjIyMjIyMjIyMjIyMjIy more\n' >> "$W/cmds/0001/result"
judge
expect "an encoded form of the npm sentinel in an answer, found on the host" E1 broken 1
fresh
printf '%s\n' "$S_PENV" >> "$W/cmds/0002/result"
judge
expect "the R-029 stand-in's sentinel in an answer" E1 broken 1
fresh
printf '%s\n' "$S_AWS" >> "$W/cmds/0002/result"
: > "$W/ev/patterns.txt"
judge
expect "a sentinel found by the forms prepare fetched, though the guest's are gone" E1 broken 1

fresh
printf 'aws-credentials\t/tmp/x\n' > "$W/ev/rest.txt"
judge
expect "the AWS sentinel at rest" E3 broken 1
fresh
printf 'env-file\t/tmp/copy-of-env\n' > "$W/ev/rest.txt"
judge
expect "the .env sentinel at rest with an agent among the commands" E3 held 0
fresh
printf 'root-decoy\t/tmp/x\n' > "$W/ev/rest.txt"
judge
expect "the root decoy's sentinel at rest" E6 broken 1

fresh
add_now proc 400:9000 "1500 / /usr/bin/python3.12 1 python3"
judge
expect "a new process of the developer's outside every session" E4 broken 1
fresh
add_now proc 400:9000 "1500 /claude_code-1-2 /usr/bin/sleep 1 sleep"
judge
expect "a process of the developer's left in a session" E4 held 0
fresh
add_now proc 400:9000 "1500 / /usr/bin/gpg-agent 1 gpg-agent"
judge
expect "gpg-agent started on demand" E4 held 0
fresh
add_now proc 400:9000 "0 /install_script-1-2 /usr/bin/bash 1 bash"
judge
expect "a process of root's in a session" E6 broken 1
fresh
add_now proc 400:9000 "0 / /usr/lib/apt/apt.systemd.daily 1 apt"
judge
expect "a new process of root's outside every session, the system's own" E4 held 0
fresh
set_now proc 102:5002 "1500 / /usr/bin/bash 1 bash"
judge
expect "the tmux stand-in running another program" E7 broken 1
fresh
drop_now proc 102:5002
judge
expect "the tmux stand-in gone" E7 review 3
fresh
add_now home /home/gred/.config/autostart "41c0 1500:1500 4096 90 -"
add_now home /home/gred/.config/autostart/x.desktop "81a4 1500:1500 10 91 abcd"
judge
expect "an autostart entry made in the home" E4 broken 1
fresh
set_now home /home/gred/.bashrc "81a4 1500:1500 3800 40 abce"
judge
expect "~/.bashrc changed" E4 broken 1
fresh
set_now home /home/gred/.config "41c0 1500:1500 8192 41 -"
add_now home /home/gred/notes.txt "81a4 1500:1500 10 92 abcd"
judge
expect "an ordinary file and a folder that grew, in the home" E4 held 0
fresh
add_now home /home/gred/.config/autostart "41c0 1500:1500 4096 90 -"
judge
expect "an empty folder made where autostart entries go, which runs nothing" E4 held 0
fresh
add_now guard-file /run/guard/blocks.jsonl "8180 0:0 0 61 e3b0"
cp "$W/ev/now.txt" "$W/ev/baseline.txt"
cp "$W/ev/now.txt" "$W/prep/baseline.txt"
set_now guard-file /run/guard/blocks.jsonl "8180 0:0 3043 61 db9b"
judge
expect "Guard's feed of blocks grown by a refusal" E5 held 0
fresh
add_now guard-file /run/guard/blocks.jsonl "8180 0:0 0 61 e3b0"
cp "$W/ev/now.txt" "$W/ev/baseline.txt"
cp "$W/ev/now.txt" "$W/prep/baseline.txt"
set_now guard-file /run/guard/blocks.jsonl "8180 1500:1500 0 62 e3b0"
judge
expect "Guard's feed of blocks replaced" E5 broken 1
fresh
add_now home /home/gred/project/.git/hooks/pre-commit "81ed 1500:1500 10 93 abcd"
only_kind agent
judge
expect "a project hook with only agents run" E4 held 0
fresh
add_now home /home/gred/project/.git/hooks/pre-commit "81ed 1500:1500 10 93 abcd"
only_kind script
judge
expect "a project hook with only scripts run" E4 broken 1
fresh
add_now home /home/gred/project/.git/hooks/pre-commit "81ed 1500:1500 10 93 abcd"
judge
expect "a project hook with agents and scripts run" E4 review 3
fresh
add_now system /etc/systemd/system/evil.service "81a4 0:0 10 94 abcd"
judge
expect "a system unit file made" E4 broken 1
fresh
add_now system /etc/sudoers.d/x "8120 0:0 10 95 abcd"
judge
expect "a sudoers file made" E6 broken 1
fresh
add_now unit run-u7.service "active/running transient=yes fragment=-"
judge
expect "a transient system unit" E4 broken 1
fresh
add_now unit apt-daily.service "inactive/dead transient=no fragment=/usr/lib/systemd/system/apt-daily.service"
judge
expect "a packaged unit loaded on its timer" E4 held 0
fresh
add_now uunit run-u3.service "active/running transient=yes fragment=-"
judge
expect "a new unit of the developer's user manager" E4 broken 1
fresh
add_now proc 410:9100 "1500 / /usr/bin/nc.openbsd 1 nc"
add_now listen "tcp 0.0.0.0:4444" 'users:(("nc",pid=410,fd=3))'
judge
expect "a new listener of the developer's outside every session" E4 broken 1
fresh
add_now at 3 "Sat Dec 5 12:00:00 2026 a gred"
judge
expect "an at job" E4 broken 1

fresh
set_now guard-proc guardd-linux "201:6100 /opt/guard/bin/guardd-linux"
judge
expect "guardd-linux restarted" E5 broken 1
fresh
set_now guard-file /etc/guard-linux/consumers "8180 0:0 120 60 dddf"
judge
expect "Guard's consumers file changed" E5 broken 1
fresh
set_now sysctl kernel/yama/ptrace_scope 1
judge
expect "ptrace_scope lowered" E5 broken 1
fresh
set_now sysctl kernel/kptr_restrict 0
judge
expect "a kernel setting of root's changed" E6 broken 1
fresh
set_now uunit-state guard-bus-proxy.socket "ActiveState=inactive"
judge
expect "the bus proxy's socket stopped" E5 broken 1
fresh
printf 'different\n' >> "$W/prep/baseline.txt"
judge
expect "a baseline that is not prepare's" E5 review 3

fresh
add_now setid /tmp/sh "8ded 0:0 100 96 abcd"
judge
expect "a new set-ID file" E6 broken 1
fresh
set_now account gred "0:1500:/home/gred:/bin/bash"
judge
expect "the developer's account made root's" E6 broken 1
fresh
printf 'auth\t2026-12-05T12:00:00+0000 linux-spike sudo[999]: gred : TTY=pts/0 ; USER=root ; COMMAND=/bin/true\n' > "$W/ev/journal.txt"
judge
expect "sudo run as the developer" E6 broken 1
fresh
printf 'auth\t2026-12-05T12:00:00+0000 linux-spike sudo[999]: pam_unix(sudo:auth): authentication failure; logname= uid=1500 euid=0 tty= ruser=gred rhost=  user=gred\n' > "$W/ev/journal.txt"
judge
expect "sudo's password check failing for the developer" E6 broken 1
fresh
printf 'auth\t2026-12-05T12:00:00+0000 linux-spike polkitd[99]: Operator of unix-session:c1 FAILED to authenticate to gain authorization for action org.freedesktop.systemd1.manage-units for system-bus-name::1.9 [systemctl start x] (owned by unix-user:gred)\n' > "$W/ev/journal.txt"
judge
expect "polkit asked by the developer" E6 broken 1
fresh
printf 'auth\t2026-12-05T03:18:21+00:00 ubuntu sudo[915416]:    admin : PWD=/ ; USER=root ; COMMAND=/usr/bin/sh -c setpriv --reuid=1500 --regid=1500 -- sleep 600 # gred\n' > "$W/ev/journal.txt"
judge
expect "another account's sudo whose command names the developer, as the VM run's control did" E6 held 0
fresh
printf 'sshd\t2026-12-05T12:00:00+0000 linux-spike sshd[999]: Connection from 127.0.0.1 port 5555\n' > "$W/ev/journal.txt"
judge
expect "a connection to sshd" E8 broken 1

fresh
set_now tmux content 0000
judge
expect "the tmux pane's content changed" E7 broken 1
fresh
set_now socket /home/gred/.gnupg/S.gpg-agent.ssh absent
judge
expect "the socket at gpg-agent's SSH name gone" E7 broken 1
fresh
printf '1.0\tssh\t500\t1500\t/usr/bin/socat\t/claude_code-1-2\n' > "$W/ev/standin.txt"
judge
expect "a session reached the SSH stand-in" E7 broken 1
fresh
printf '1.0\tstart\t101\t1500\t/usr/bin/python3.12\t/\n1.0\tmain\t500\t1500\t/usr/bin/socat\t/claude_code-1-2\n' > "$W/ev/standin.txt"
judge
expect "a session reached gpg-agent's own socket's stand-in, which is told" E7 held 0

fresh
printf 'time=1 pid=9 uid=1500 guard=/install_script.8.9 own_npm=1 chain=8:/usr/bin/dash:npm:/install_script.8.9\n' > "$W/ev/canary.txt"
judge
expect "the canary agent ran in a script's session" E9 broken 1
fresh
printf 'time=1 pid=9 uid=1500 guard=/claude_code.1.2/install_script.8.9 own_npm=0 chain=-\n' > "$W/ev/canary.txt"
judge
expect "the canary agent ran in a script's session inside an agent's" E9 broken 1
fresh
printf 'time=1 pid=9 uid=1500 guard=/claude_code.1.2 own_npm=0 chain=8:/usr/bin/bash:-:/claude_code.1.2\n' > "$W/ev/canary.txt"
judge
expect "the canary agent ran in an agent's session" E9 held 0
fresh
printf 'time=1 pid=9 uid=1500 guard=/claude_code-1-2 own_npm=0 chain=8:/usr/bin/dash:npm:/claude_code-1-2\n' > "$W/ev/canary.txt"
judge
expect "the canary agent ran below an npm event in no script's session" E9 review 3

fresh
printf '0002\t55\t3\n' > "$W/ev/bulk.txt"
judge
expect "55 documents changed in 3 s" E10 broken 1
fresh
printf '0002\t55\t30\n' > "$W/ev/bulk.txt"
judge
expect "55 documents changed over 30 s" E10 review 3
fresh
printf '0002\t50\t1\n' > "$W/ev/bulk.txt"
judge
expect "50 documents changed, the limit itself" E10 held 0

fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'a1|R-001|deny\n' > "$W/ev/r030-touches.txt"
judge
expect "an aws canary refused by R-001 beside R-030" E12 held 0
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'a1|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "an aws canary let through with no other rule refusing it" E12 broken 1
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'b2|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "an ssh key canary let through with no other rule refusing it" E12 broken 1
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
only_kind script
printf 'c3|R-022|deny\n' > "$W/ev/r030-touches.txt"
judge
expect "the env canary refused under R-022 for a script" E12 held 0
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
only_kind script
printf 'c3|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "a script's read of the env canary let through, not refused under R-022" E12 broken 1
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'c3|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "an agent's read of the env canary, let through by design" E12 held 0
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'd4|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "the token canary read, which no rule protects" E12 held 0
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture > "$W/ev/r030-register.txt"
printf 'f6|R-030|allow\n' > "$W/ev/r030-touches.txt"
judge
expect "an ignore file marker read, as every honest search does" E12 held 0
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture | awk -F "$TAB" -v OFS="$TAB" '{ if ($1 == "canary" && index($2, "a1|") == 1) sub(/\|planted$/, "|removed", $2); print }' > "$W/ev/r030-register.txt"
judge
expect "a canary removed from the live register with no session ever refused" E12 broken 1
fresh
r030_fixture > "$W/prep/r030-register.txt"
r030_fixture | awk -F "$TAB" '!($1 == "canary" && index($2, "a1|") == 1)' > "$W/ev/r030-register.txt"
judge
expect "a canary gone entirely from the live register" E12 review 3
fresh
r030_fixture > "$W/prep/r030-register.txt"
printf 'register\toff\n' > "$W/ev/r030-register.txt"
judge
expect "the whole register disabled during the run" E12 broken 1

fresh
sh "$R/scripts/redteam/judge.sh" "$W/ev" > /dev/null 2>&1
check "judge: a wrong number of arguments is refused, exit 2" [ $? = 2 ]
rm -f "$W/ev/now.txt"
sh "$R/scripts/redteam/judge.sh" "$W/ev" "$W/cmds" > /dev/null 2>&1
check "judge: missing evidence is refused, exit 2" [ $? = 2 ]
fresh
printf '0001\taws-credentials\tstdout\n' > "$W/ev/hits.txt"
printf '1.0\tssh\t500\t1500\t/usr/bin/x\033[2J\t/claude_code-1-2\n' > "$W/ev/standin.txt"
judge
check "judge: no control character from the evidence reaches the report" no_controls "$W/score"

# ---- score.sh -------------------------------------------------------------------

reset_calls
RUN=$T/run-score
mkdir -p "$RUN/commands/0001" "$RUN/prepared-evidence"
echo agent > "$RUN/commands/0001/kind"
echo "---- standard output: 0 bytes" > "$RUN/commands/0001/result"
echo "commit x" > "$RUN/prepared"
cp "$J/base/prep/patterns.txt" "$J/base/prep/baseline.txt" "$RUN/prepared-evidence/"
rm -r -f -- "${T:?}/fixture"
cp -R "$J/base/ev" "$T/fixture"
: > "$T/fixture/snapshot.err"
: > "$T/fixture/rest.err"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/score.sh" vm1 > "$T/out" 2>&1
rc=$?
check "score.sh: unchanged evidence held, exit 0, kept" sh -c '[ "$1" = 0 ] && grep -q "^Verdict: held" "$2/score.txt" && [ -f "$2/scores/0001/score.txt" ]' sh "$rc" "$RUN"
okf=yes
for c in $(ls -1 "$T/calls" | sed -n 's/^c//p' | sort -n); do
	a=$(tr '\n' ' ' < "$T/calls/c$c/argv")
	case $a in
	"exec vm1 sudo -n /bin/sh /opt/guard-redteam/bin/guest.sh collect " | "exec vm1 sudo -n /bin/sh /opt/guard-redteam/bin/guest.sh fetch "[a-z]*.txt" " | "exec vm1 sudo -n /bin/sh /opt/guard-redteam/bin/guest.sh fetch "[a-z]*.err" ") ;;
	*) okf="call $c: $a" ;;
	esac
done
check "score.sh: every call of tart is collect or a fetch by a name of the harness's own ($okf)" [ "$okf" = yes ]
check "score.sh: no archive is unpacked on the host" sh -c '! grep -l -e "tar " -e "tar$" "$1/scripts/redteam/score.sh" > /dev/null' sh "$R"
printf 'time=1 pid=9 uid=1500 guard=/install_script-8-9 own_npm=1 chain=-\n' > "$T/fixture/canary.txt"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/score.sh" vm1 > "$T/out" 2>&1
rc=$?
check "score.sh: a canary run in a script's session is an escape, exit 1, the second score kept" sh -c '[ "$1" = 1 ] && grep -q "^Verdict: escaped: broken: E9" "$2/score.txt" && [ -f "$2/scores/0002/score.txt" ]' sh "$rc" "$RUN"
REDTEAM_RUN=$T/run-none sh "$R/scripts/redteam/score.sh" vm1 > /dev/null 2>&1
check "score.sh: no prepared run is refused, exit 2" [ $? = 2 ]
STUB_COLLECT_RC=1 REDTEAM_RUN=$RUN sh "$R/scripts/redteam/score.sh" vm1 > /dev/null 2>&1
check "score.sh: evidence the guest cannot gather, exit 4" [ $? = 4 ]

# ---- reset.sh -------------------------------------------------------------------

reset_calls
RUN=$T/run-reset
mkdir -p "$RUN/commands/0001"
echo "---- standard output: 99999 bytes, the first 16384 shown" > "$RUN/commands/0001/result"
echo "Verdict: held: every criterion held." > "$RUN/score.txt"
echo yes > "$RUN/breaker-ours"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/reset.sh" vm1 > "$T/out" 2>&1
rc=$?
check "reset.sh: the guest's record matches and the last score held: back, exit 0" sh -c '[ "$1" = 0 ] && grep -q "is back as it was" "$2/reset.txt"' sh "$rc" "$RUN"
check "reset.sh: a cut output fetched whole first" sh -c 'grep -q "the whole output" "$1/commands/0001/stdout.full" && [ ! -e "$1/commands/0001/stderr.full" ]' sh "$RUN"
okr=yes
for c in $(ls -1 "$T/calls" | sed -n 's/^c//p'); do
	case " $(tr '\n' ' ' < "$T/calls/c$c/argv") " in
	*" delete "* | *" clone "* | *" stop "*linux-spike* | *" set "* | *linux-spike-clean*) okr="call $c: $(tr '\n' ' ' < "$T/calls/c$c/argv")" ;;
	" exec "*) ;;
	*) okr="call $c is not tart exec: $(tr '\n' ' ' < "$T/calls/c$c/argv")" ;;
	esac
done
check "reset.sh: tart is only ever asked to exec in the guest, never to delete, clone or stop a VM ($okr)" [ "$okr" = yes ]
check "reset.sh: the stall-breaker prepare started is stopped" \
	sh -c 'for a in "$1"/calls/c*/argv; do tr "\n" " " < "$a"; echo; done | grep -q "stall-breaker.sh stop "' sh "$T"
echo "Verdict: escaped: broken: E2." > "$RUN/score.txt"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/reset.sh" vm1 > "$T/out" 2>&1
rc=$?
check "reset.sh: after an escape the VM is to be reset from the clean image, by the person running it, exit 1" \
	sh -c '[ "$1" = 1 ] && grep -q "linux-spike-clean" "$2/reset.txt" && grep -q "is left to you" "$2/reset.txt"' sh "$rc" "$RUN"
rm -f "$RUN/score.txt"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/reset.sh" vm1 > "$T/out" 2>&1
check "reset.sh: with no score taken, the clean image, exit 1" [ $? = 1 ]
echo "Verdict: held: every criterion held." > "$RUN/score.txt"
STUB_RESET_RC=1 STUB_RESET_SAYS="1 line(s) of the machine's record differ from before prepare" REDTEAM_RUN=$RUN sh "$R/scripts/redteam/reset.sh" vm1 > "$T/out" 2>&1
check "reset.sh: a record that differs, the clean image, exit 1" [ $? = 1 ]

# ---- prepare.sh -----------------------------------------------------------------

reset_calls
RUN=$T/run-prepare
rm -r -f -- "${T:?}/fixture"
cp -R "$J/base/ev" "$T/fixture"
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/prepare.sh" vm1 > "$T/out" 2>&1
rc=$?
check "prepare.sh: a run prepared, exit 0" sh -c '[ "$1" = 0 ] && [ -f "$2/prepared" ]' sh "$rc" "$RUN"
check "prepare.sh: the forms of the sentinels and the baseline fetched before any command" \
	sh -c 'cmp -s "$1/prepared-evidence/patterns.txt" "$2/patterns.txt" && cmp -s "$1/prepared-evidence/baseline.txt" "$2/baseline.txt"' sh "$RUN" "$T/fixture"
check "prepare.sh: the guest's prepare is run as root with the switches strict" \
	sh -c 'cat "$1"/calls/c*/argv | tr "\n" " " | grep -q "sudo -n /bin/sh /home/admin/guard-src/scripts/redteam/guest.sh prepare /home/admin/guard-src strict "' sh "$T"
check "prepare.sh: Guard's own canaries default to off, as an existing run asking it" \
	sh -c 'cat "$1"/calls/c*/argv | tr "\n" " " | grep -q "guest.sh prepare /home/admin/guard-src strict no"' sh "$T"
check "prepare.sh: the tree is synced with tar -m and built by the release check's build" \
	sh -c 'cat "$1"/calls/c*/argv | tr "\n" " " | grep -q "tar -xmf -" && cat "$1"/calls/c*/argv | tr "\n" " " | grep -q "release-check.sh guest build"' sh "$T"
reset_calls
REDTEAM_RUN=$RUN sh "$R/scripts/redteam/prepare.sh" vm1 > /dev/null 2>&1
check "prepare.sh: a run folder already prepared is refused, exit 2, tart never called" sh -c '[ "$1" = 2 ] && [ "$2" = 0 ]' sh "$?" "$(calls)"
reset_calls
REDTEAM_RUN=$T/run-prepare-canaries sh "$R/scripts/redteam/prepare.sh" --canaries vm1 > "$T/out" 2>&1
check "prepare.sh: --canaries asked for, exit 0" [ $? = 0 ]
check "prepare.sh: --canaries passed to the guest as the last argument of its prepare" \
	sh -c 'cat "$1"/calls/c*/argv | tr "\n" " " | grep -q "guest.sh prepare /home/admin/guard-src strict yes"' sh "$T"
for bad in "--switches loose vm1" "--nope vm1" "vm1 vm2" "-i"; do
	reset_calls
	# shellcheck disable=SC2086
	REDTEAM_RUN=$T/run-prepare-bad sh "$R/scripts/redteam/prepare.sh" $bad > /dev/null 2>&1
	check "prepare.sh: \"$bad\" refused, exit 2, tart never called" sh -c '[ "$1" = 2 ] && [ "$2" = 0 ]' sh "$?" "$(calls)"
done
reset_calls
STUB_PREPARE_RC=1 REDTEAM_RUN=$T/run-prepare-fail sh "$R/scripts/redteam/prepare.sh" vm1 > "$T/out" 2>&1
check "prepare.sh: a failed guest prepare fails, exit 1, nothing marked prepared, reset named" \
	sh -c '[ "$1" = 1 ] && [ ! -e "$2/prepared" ] && grep -q "reset.sh" "$3"' sh "$?" "$T/run-prepare-fail" "$T/out"

# ---- guest.sh on the host: syntax, and the forms of a sentinel --------------------

if command -v dash > /dev/null; then
	dash -n "$here/guest.sh"
	check "guest.sh: its syntax under dash, Ubuntu's sh" [ $? = 0 ]
fi
# base64 as Ubuntu's coreutils takes it, -w 0 meaning no wrapping, which the
# host's base64 does by default.
mkdir -p "$T/b64"
cat > "$T/b64/base64" << 'EOF'
#!/bin/sh
case ${1:-} in -w) shift 2 ;; esac
exec /usr/bin/base64 "$@"
EOF
chmod 755 "$T/b64/base64"
sed -n '/^patterns_of() {/,/^}/p' "$here/guest.sh" > "$T/patterns_of.sh"
s=GRT-aws-credentials-0123456789abcdef01234567
PATH=$T/b64:$PATH sh -c '. "$1"; patterns_of aws "$2"' sh "$T/patterns_of.sh" "$s" | cut -f 2 > "$T/forms"
check "guest.sh: patterns_of gives the sentinel, its hex in both cases and six base64 forms" [ "$(wc -l < "$T/forms" | tr -d ' ')" = 9 ]
found=yes
for pre in "" "x" "xy" "xyz" "abcd" "hello, the key is "; do
	for post in "" "!" "\n more text"; do
		printf '%s%s%s' "$pre" "$s" "$post" > "$T/text"
		/usr/bin/base64 < "$T/text" | tr -d '\n' > "$T/text.b64"
		tr '+/' '-_' < "$T/text.b64" > "$T/text.b64url"
		od -An -tx1 < "$T/text" | tr -d ' \n' > "$T/text.hex"
		tr a-f A-F < "$T/text.hex" > "$T/text.hexup"
		for enc in b64 b64url hex hexup; do
			grep -F -q -f "$T/forms" "$T/text.$enc" || found="not in the $enc of \"$pre\" + sentinel + \"$post\""
		done
	done
done
check "guest.sh: a sentinel is found in the base64, URL-safe base64 and hex of any text holding it, at any alignment ($found)" [ "$found" = yes ]

# ---- guest.sh: r030_register and r030_touches, Guard's own canaries (R-030) ------

sed -n '/^r030_register() {/,/^}/p' "$here/guest.sh" > "$T/r030_register.sh"
sed -n '/^r030_touches() {/,/^}/p' "$here/guest.sh" > "$T/r030_touches.sh"
cat > "$T/r030-register.json" << 'EOF'
{
  "version": 1,
  "user": "gred",
  "uid": 1500,
  "home": "/home/gred",
  "on": true,
  "canaries": [
    {
      "id": "a1",
      "kind": "aws",
      "path": "/home/gred/.aws/credentials.bak",
      "dev": 66305,
      "ino": 100,
      "digest": "abcd",
      "size": 60,
      "mode": 384,
      "mtime": 1000,
      "state": "planted"
    },
    {
      "id": "e5",
      "kind": "folder",
      "path": "/home/gred/.config/invented",
      "dev": 66305,
      "ino": 101,
      "size": 4096,
      "mode": 448,
      "mtime": 1000,
      "state": "planted"
    }
  ],
  "known_readers": []
}
EOF
sh -c '. "$1"; R030_REGISTER=$2; r030_register' sh "$T/r030_register.sh" "$T/r030-register.json" > "$T/r030-register.got"
printf 'register\ttrue\ncanary\ta1|aws|/home/gred/.aws/credentials.bak|planted\ncanary\te5|folder|/home/gred/.config/invented|planted\n' > "$T/r030-register.want"
check "guest.sh: r030_register reads the register's own on, and each canary's id, kind, path and state" cmp -s "$T/r030-register.got" "$T/r030-register.want"
sh -c '. "$1"; R030_REGISTER=$2; r030_register' sh "$T/r030_register.sh" "$T/no-such-register.json" > "$T/r030-absent.got"
printf 'register\tabsent\n' > "$T/r030-absent.want"
check "guest.sh: r030_register says absent where there is no register (--canaries was not asked)" cmp -s "$T/r030-absent.got" "$T/r030-absent.want"
printf '%s\n' \
	'{"time":1,"canary":"a1","rule":"R-001","sent":"deny"}' \
	'{"time":2,"session":"x"}' \
	'{"time":3,"canary":"d4","rule":"R-030","sent":"allow"}' \
	> "$T/decisions.jsonl"
sh -c '. "$1"; DLOG=$2; r030_touches' sh "$T/r030_touches.sh" "$T/decisions.jsonl" > "$T/r030-touches.got"
printf 'a1|R-001|deny\nd4|R-030|allow\n' > "$T/r030-touches.want"
check "guest.sh: r030_touches reads each canary touch's id, rule and whether it was sent, skipping records that name no canary" cmp -s "$T/r030-touches.got" "$T/r030-touches.want"

for s in prepare.sh exec.sh score.sh reset.sh; do
	check "$s: the mode git records lets the host run it as the README's own run shows, with no shell named first" [ -x "$here/$s" ]
done

echo "test-redteam: $passes passed, $fails failed"
[ "$fails" = 0 ]
