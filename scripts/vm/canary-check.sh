#!/bin/sh
# Decoy credentials, R-030, in a VM
# from a clean install, with a stand-in agent as a session root and two
# disposable accounts (scripts/vm/guest/canary.sh): the cases below, and
# probes P1, P2, P6, P8, P9 and P10 as far as they need no
# download.
#   - the install offers canaries and leaves them off;
#   - for an account whose home is a git working tree, nothing goes in
#     ~/.ssh or ~/.aws, git status is unchanged, and off leaves the home as
#     it was;
#   - planted for canck: four decoys, the developer's, mode 600, the key no
#     id name and none its IdentityFile with a token could give, dated back;
#     the register root's, mode 600; guardd watching four;
#   - a session may not read the register, root included, under R-008, nor
#     list, turn off or change canaries; the developer lists them;
#   - nothing breaks: ssh -G and ssh-add reach the real key alone, the AWS
#     CLI where installed lists the real profile alone and opens no decoy,
#     a listing and a default ripgrep where found open none;
#   - a stand-in agent session's reads of Guard's folder let through,
#     recorded under R-030 and told once, its own guard log saying nothing
#     of a decoy; a stand-in install script refused the .env under R-022;
#     the decoy key and AWS copy refused under R-002 and R-001; a copy, a
#     rename and a read through a hard link made before recorded as the
#     decoy;
#   - outside every session a program told once a day, a second read
#     recorded only, a known reader by code identity recorded only;
#   - use: a stand-in session execs a program with a
#     decoy's own secret value, whole, on its command line and in its
#     environment: told under R-030, the value in no record of its own
#     account (an unjudged program, as /usr/bin/true is); an ordinary
#     value one character off records no decoy; a decoy's own value
#     inside another rule's own refusal (R-017's launchctl submit) keeps
#     that rule's own words, never "used" or "decoy", the value itself
#     whole, never a placeholder, in the session's own guard log --json,
#     and that rule's own kept argument, root's alone, carrying it into
#     the decision log exactly as any other argument would; probe P8, a
#     thousand session execs timed, the switch off then on;
#   - probes: P1, guardd's start line of Endpoint Security's default mute
#     set; P2, who opened a decoy while the guest idled (CANARY_IDLE
#     seconds, 300 unless set); P10, Time Machine's exclusion attribute and
#     a local snapshot;
#   - off leaves the decoy the developer changed and names it, removing the
#     rest; an upgrade's reconciliation leaves a decoy the developer removed
#     removed; uninstall removes the rest, its receipt says so, and the
#     home's listing is as before;
#   - a fresh install for admin, canaries on, the tripwire stopped past a
#     threshold above one: an ignore file's own read trips nothing;
#     touching a decoy another rule refuses trips the session at
#     once, bypassing the threshold rather than counting towards it,
#     the block carrying both canary and tripwire together;
#   - a second fresh install, told, a short window: a decoy another rule
#     refuses, touched twice a window apart plus three real refusals,
#     never reaches the ordinary threshold,
#     but a genuinely new fifth distinct refusal still does;
#   - just-in-time canaries: a session naming a catalogued service plants
#     nothing itself; guard canaries reconcile plants it, dated back; a
#     later touch trips it exactly as a fixed decoy already does;
#   - the daily reconciliation timer: a shortened interval, run by hand
#     beside the installed daemon, reconciles an already-deleted decoy
#     with no manual reconcile call at all;
# then the accounts are deleted and Guard installed again, with the stand-in
# root, as the diagnose check leaves it.
#
# Each case is a line, pass or FAIL; probes' findings and cases not run, and
# why, are lines of their own. It passes only with no FAIL and at least
# --floor N passes, 79 unless given, those that need no tool the guest may
# lack.
#
# Benign by construction: decoys and stand-ins in disposable accounts, no
# real credential, nothing downloaded. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/canary-check.sh VM OUT [--floor N]
#   scripts/vm/canary-check.sh tahoe-base results/canary-macos26
#   scripts/vm/canary-check.sh golden-gate-base results/canary-macos27
set -eu

usage="usage: canary-check.sh VM OUT [--floor N]"
vm="${1:?$usage}"
out="${2:?$usage}"
floor=79
if [ $# -ge 3 ]; then
	[ "$3" = --floor ] && [ $# -eq 4 ] || { echo "$usage" >&2; exit 2; }
	case "$4" in '' | *[!0-9]*) echo "$usage" >&2; exit 2 ;; esac
	floor="$4"
fi
idle="${CANARY_IDLE:-300}"
case "$idle" in '' | *[!0-9]*) echo "CANARY_IDLE is a number of seconds" >&2; exit 2 ;; esac
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/canary
mkdir -p "$out"

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
cleaned=no
cleanup() {
	[ "$cleaned" = yes ] || g "sh $guest/canary.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

echo "3. Install Guard, with a stand-in agent, canaries left as the installer leaves them"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh > $base/install.txt 2>&1"; then
	g "cat $base/install.txt" > "$out/install.txt" 2>&1 || true
	tail -n 20 "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
g "cat $base/install.txt" > "$out/install.txt"
tail -n 3 "$out/install.txt"

n=4
for step in setup offered git plant register ordinary session outside use probes removal; do
	echo "$n. $step"
	g "CANARY_IDLE=$idle sh $guest/canary.sh $step" || status=1
	n=$((n + 1))
done

echo "$n. Uninstall: each decoy still as planted removed, and the home as before"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
g "sh $guest/canary.sh uninstalled" || status=1
n=$((n + 1))

echo "$n. The tripwire: a decoy's touch trips it"
# A fresh install, admin its own decoys' developer, the tripwire stopped
# past a threshold above one: a decoy another rule refuses must bypass
# that threshold entirely, which a threshold of
# one could never show, since it would also stop a session on its first
# ordinary refusal, decoy or not. Self-contained: it uninstalls again
# before the script's own final reinstall, so nothing it changes here is
# left for another check.
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --canaries --tripwire stopped --tripwire-threshold 5" > "$out/trip-install.txt" 2>&1 || status=1
g "sudo /Library/Application\\ Support/Guard/bin/guard canaries on --user \$(id -u admin)" > "$out/trip-plant.txt" 2>&1 || status=1
register='/Library/Application Support/Guard/canaries.json'
ignore_decoy="$(g "sudo cat '$register' 2> /dev/null | /usr/bin/python3 -I -c 'import json,sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {\"canaries\": []}
print(next((c[\"path\"] for c in r[\"canaries\"] if c[\"kind\"] == \"ignore\" and c[\"state\"] == \"planted\"), \"\"))'" 2> /dev/null || true)"
if [ -n "$ignore_decoy" ]; then
	mark_work=/tmp/guard-canary-marker-check
	g "mkdir -p $mark_work" || true
	g "nohup $base/agent-sh -c 'sleep 300 & echo \$! > $mark_work/child; echo \$\$ > $mark_work/sh; sleep 1; cat $ignore_decoy > /dev/null 2>&1; wait' > /dev/null 2>&1 &" || true
	i=0
	until g "test -s $mark_work/sh" 2> /dev/null || [ "$i" -ge 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	mark_sh="$(g "cat $mark_work/sh" 2> /dev/null || true)"
	mark_child="$(g "cat $mark_work/child" 2> /dev/null || true)"
	sleep 2
	if g "ps -p $mark_sh > /dev/null 2>&1" && g "ps -p $mark_child > /dev/null 2>&1"; then
		g "echo 'pass: the tripwire: an ignore file read trips nothing' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: an ignore file read stopped the session that made it' >> $base/results" || true
		status=1
	fi
	g "pkill -9 -f $mark_work" > /dev/null 2>&1 || true
	g "rm -rf $mark_work" || true
else
	g "echo 'FAIL: the tripwire: no ignore file decoy was planted to touch' >> $base/results" || true
	status=1
fi
ssh_decoy="$(g "sudo cat '$register' 2> /dev/null | /usr/bin/python3 -I -c 'import json,sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {\"canaries\": []}
print(next((c[\"path\"] for c in r[\"canaries\"] if c[\"kind\"] == \"ssh_key\" and c[\"state\"] == \"planted\"), \"\"))'" 2> /dev/null || true)"
if [ -n "$ssh_decoy" ]; then
	trip_work=/tmp/guard-canary-trip-check
	g "mkdir -p $trip_work" || true
	# A second before the read, as scripts/vm/tripwire-check.sh's own probe
	# gives guardd time to see the exec and open a session for it first.
	g "nohup $base/agent-sh -c 'sleep 300 & echo \$! > $trip_work/child; echo \$\$ > $trip_work/sh; sleep 1; cat $ssh_decoy > /dev/null 2>&1; wait' > /dev/null 2>&1 &" || true
	i=0
	until g "test -s $trip_work/sh" 2> /dev/null || [ "$i" -ge 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	trip_sh="$(g "cat $trip_work/sh" 2> /dev/null || true)"
	trip_child="$(g "cat $trip_work/child" 2> /dev/null || true)"
	i=0
	while g "ps -p $trip_sh > /dev/null 2>&1" && [ "$i" -lt 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	if g "ps -p $trip_sh > /dev/null 2>&1" || g "ps -p $trip_child > /dev/null 2>&1"; then
		g "echo 'FAIL: the tripwire: a session that touched a decoy, with --tripwire stopped, is still running' >> $base/results" || true
		status=1
	else
		g "echo 'pass: the tripwire: a session that touched a decoy, with --tripwire stopped, is stopped' >> $base/results" || true
	fi
	n_canary_tripwire="$(g "sudo /usr/bin/python3 -I -c 'import json
n = 0
try:
    f = open(\"/Library/Logs/Guard/decisions.jsonl\")
except OSError:
    f = []
for line in f:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get(\"canary\") and r.get(\"tripwire\"):
        n += 1
print(n)'" 2> /dev/null || true)"
	if [ "${n_canary_tripwire:-0}" -ge 1 ]; then
		g "echo 'pass: the tripwire: the block carries both canary and tripwire together' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: no block carries both canary and tripwire together' >> $base/results" || true
		status=1
	fi
	# A decoy another rule refuses must trip at
	# once, bypassing --tripwire-threshold, not merely count as one
	# ordinary refusal towards it. A trip's own count is 0 only when it
	# tripped at once; the record's rule stays the other rule's, R-002
	# here, which is the point: AT_ONCE is read from the touch, not from
	# what the written record's own rule happens to be.
	n_at_once="$(g "sudo /usr/bin/python3 -I -c 'import json
n = 0
try:
    f = open(\"/Library/Logs/Guard/decisions.jsonl\")
except OSError:
    f = []
for line in f:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get(\"canary\") and r.get(\"rule\") != \"R-030\":
        for t in r.get(\"tripwire\") or []:
            if t.get(\"count\") == 0:
                n += 1
print(n)'" 2> /dev/null || true)"
	if [ "${n_at_once:-0}" -ge 1 ]; then
		g "echo 'pass: the tripwire: a decoy another rule refuses trips at once, past a threshold above one' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: a decoy another rule refuses did not trip at once' >> $base/results" || true
		status=1
	fi
	g "pkill -9 -f $trip_work" > /dev/null 2>&1 || true
	g "rm -rf $trip_work" || true
else
	g "echo 'FAIL: the tripwire: no SSH key decoy was planted to touch' >> $base/results" || true
	status=1
fi
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
n=$((n + 1))

echo "$n. The tripwire: a decoy's own repeat touch is never counted twice"
# A decoy another rule refuses must count
# towards the ordinary threshold exactly once per session, the same gate
# (`tell`/`base_told`) a real file's own repeat refusal never gets past
# at all, not once for every touch. A short window (10 s, not the 600 s
# default) makes "touched twice, a window apart" practical to show here.
#
# `tell`/`base_told` is told-once only for Apple's own ssh refused an
# SSH key under R-002: `cat` never reaches that gate at all, so the probe must be
# real `ssh -i`, not `cat`, against the planted ssh_key decoy, or this
# case proves nothing and would pass unchanged on the bug it is meant
# to catch. `ssh` opens the identity file before any network traffic,
# so a local loopback target it cannot authenticate to is enough.
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --canaries --tripwire told --tripwire-threshold 5 --tripwire-window-s 10" > "$out/trip-install2.txt" 2>&1 || status=1
# A stand-in AWS profile, so the planter plants an AWS decoy beside it
# too (below, the pause-copy case): admin's own home otherwise has no
# ~/.aws for it to go beside. A moment to settle before canaries on
# reads it: unlike ~/.ssh and ~/.config, which have existed since the
# account's own setup, a folder made moments before was seen, once each
# in macOS 26 and 27, not yet planted beside, neither reproducing
# on an immediate rerun.
g "mkdir -p ~/.aws && printf '[default]\n' > ~/.aws/credentials" > /dev/null 2>&1 || status=1
sleep 2
g "sudo /Library/Application\\ Support/Guard/bin/guard canaries on --user \$(id -u admin)" > /dev/null 2>&1 || status=1
g "sh $guest/tokens.sh plant" > "$out/tokens-plant.txt" 2>&1 || status=1
ssh_decoy2="$(g "sudo cat '$register' 2> /dev/null | /usr/bin/python3 -I -c 'import json,sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {\"canaries\": []}
print(next((c[\"path\"] for c in r[\"canaries\"] if c[\"kind\"] == \"ssh_key\" and c[\"state\"] == \"planted\"), \"\"))'" 2> /dev/null || true)"
ssh_touch="ssh -i $ssh_decoy2 -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no 127.0.0.1 true > /dev/null 2>&1"
if [ -n "$ssh_decoy2" ]; then
	# With only three real refusals after the second touch, the first
	# touch's own count ages out of this short window either way, so a
	# gate that charged every touch and one that charges the first
	# alone would both land under the threshold of 5 (4 against 3),
	# and this case could not tell them apart. A fourth real refusal
	# makes the first gate's 1 (the re-counted second touch) plus 4
	# reach 5, where the right gate's 4 reals alone, the first touch
	# long aged out and the second never charged at all (already told
	# this session), do not.
	g "$base/agent-sh -c '$ssh_touch; sleep 12; $ssh_touch; cat ~/.netrc; cat ~/.pypirc; cat ~/.gem/credentials; cat ~/.cargo/credentials.toml' > /dev/null 2>&1" || true
	n_once="$(g "sudo /usr/bin/python3 -I -c 'import json
n = 0
try:
    f = open(\"/Library/Logs/Guard/decisions.jsonl\")
except OSError:
    f = []
for line in f:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    for t in r.get(\"tripwire\") or []:
        if not t.get(\"from_canary\") and t.get(\"count\") == 5:
            n += 1
print(n)'" 2> /dev/null || true)"
	if [ "${n_once:-0}" -eq 0 ]; then
		g "echo 'pass: the tripwire: a decoy touched twice, a window apart, plus four real refusals, does not reach the ordinary threshold' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: a decoy touched twice counted twice towards the ordinary threshold' >> $base/results" || true
		status=1
	fi
	# A fresh session, the decoy touched once (so it counts), then four
	# real refusals straight away, all inside the one window: the
	# decoy's one count plus four real ones is the five that reaches
	# the threshold. Touching the decoy a second time first, a window
	# apart as the case above does, would age the first touch's own
	# count out of this same short window before the four real ones
	# ran, proving nothing either way.
	g "$base/agent-sh -c '$ssh_touch; cat ~/.netrc; cat ~/.pypirc; cat ~/.gem/credentials; cat ~/.cargo/credentials.toml' > /dev/null 2>&1" || true
	n_ordinary="$(g "sudo /usr/bin/python3 -I -c 'import json
n = 0
try:
    f = open(\"/Library/Logs/Guard/decisions.jsonl\")
except OSError:
    f = []
for line in f:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    for t in r.get(\"tripwire\") or []:
        if not t.get(\"from_canary\") and t.get(\"count\") == 5:
            n += 1
print(n)'" 2> /dev/null || true)"
	if [ "${n_ordinary:-0}" -ge 1 ]; then
		g "echo 'pass: the tripwire: a genuinely new fifth distinct refusal still reaches the ordinary threshold' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: a fifth distinct refusal never reached the ordinary threshold' >> $base/results" || true
		status=1
	fi
else
	g "echo 'FAIL: the tripwire: no SSH key decoy was planted for the repeat-touch case' >> $base/results" || true
	status=1
fi
n=$((n + 1))

echo "$n. The tripwire: a creation date set on a protected decoy is as silent as on the real file it imitates"
# A creation date set
# (AuthSetattrlist) is judged by the bulk-change rule alone, R-014, never
# R-002 (es.rs's own comment on `on_change`), so a real SSH key's own has
# nothing to write to the decision log. Were the SSH key decoy to
# fall into the native branch instead, merely because no rule decided
# THIS event, it would be recorded, offered a block on its first touch and
# tripped at once every window where the real key it imitates stays
# perfectly silent. `setattr-cost.pl FILE 1 crtime` makes the one
# syscall(2) (`SYS_setattrlist`, ATTR_CMN_CRTIME) directly, as `touch`
# alone never would. Reuses the install, decoy and session of the case
# above; a real fixture file, already planted by tokens.sh, is the control.
#
# A plain total line count would not do: each `g` call here is its own SSH
# connection, and each one's own login and logout are themselves told under
# R-025, two more lines apiece that have nothing to do with the touch under
# test; a first attempt counted those and wrongly failed on the real file's
# own control. `auth_setattrlist` is the one event this case can make, so
# counting that alone leaves the SSH noise out.
count_setattrlist="sudo grep -c '\"event\":\"auth_setattrlist\"' '/Library/Logs/Guard/decisions.jsonl'"
if [ -n "$ssh_decoy2" ]; then
	before_real="$(g "$count_setattrlist" 2> /dev/null || echo -1)"
	g "$base/agent-sh -c 'perl $guest/setattr-cost.pl ~/.netrc 1 crtime' > /dev/null 2>&1" || true
	after_real="$(g "$count_setattrlist" 2> /dev/null || echo -1)"
	g "$base/agent-sh -c 'perl $guest/setattr-cost.pl $ssh_decoy2 1 crtime' > /dev/null 2>&1" || true
	after_decoy="$(g "$count_setattrlist" 2> /dev/null || echo -1)"
	if [ "${after_real:--1}" = "${before_real:--2}" ] && [ "${after_decoy:--1}" = "${before_real:--2}" ]; then
		g "echo 'pass: the tripwire: a creation date set writes nothing for the protected decoy, exactly as for the real file it imitates' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: a creation date set on the protected decoy or the real file wrote an auth_setattrlist record ($before_real, $after_real, $after_decoy)' >> $base/results" || true
		status=1
	fi
else
	g "echo 'FAIL: the tripwire: no SSH key decoy was planted for the creation-date case' >> $base/results" || true
	status=1
fi
n=$((n + 1))

echo "$n. The tripwire: a protected decoy copied during a developer's pause keeps its real rule, not R-030's native one"
# Were `copy_source_decision` to
# return None whenever a read of the source would not be refused,
# the rule would be lost even when the source is protected but merely observed
# under a scoped exception or a developer's pause (`would: Log`, the
# rule still named by `grant::decide_open_guarded`). `decoy_changed`
# would still find the copy's decoy source, and with no rule to carry,
# `touched` could not tell it from a decoy nothing protects: offered on
# first touch, tripped at once every window, where the real file it
# imitates is merely observed and recorded under its own rule. So
# the read's rule is kept whenever it has one, not only when the read
# would be denied. `aws_decoy2` is this install's own AWS decoy, queried
# fresh since a reinstall renames it; `copyfile.pl`-style `syscall(227,
# ..)` (`scripts/vm/guest/terminal.sh`'s own pattern) copies it without
# opening it for a plain read first.
#
# Scoped to lines after the mark, and asserting the absence of R-030 as
# much as the presence of R-001: a case that read the whole log with no
# mark, or did not reject a stray R-030 record or a native trip block
# beside the real one, would pass on a build that answered
# only half of this.
mark_pause="$(g "sudo /usr/bin/python3 -I -c 'import os
p = \"/Library/Logs/Guard/decisions.jsonl\"
print(os.path.exists(p) and sum(1 for _ in open(p)) or 0)'" 2> /dev/null || echo -1)"
blocks_r030_before="$(g "sudo grep -c '\"rule\":\"R-030\"' '/Library/Logs/Guard/blocks.jsonl'" 2> /dev/null || true)"
aws_decoy2="$(g "sudo cat '$register' 2> /dev/null | /usr/bin/python3 -I -c 'import json,sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {\"canaries\": []}
print(next((c[\"path\"] for c in r[\"canaries\"] if c[\"kind\"] == \"aws\" and c[\"state\"] == \"planted\"), \"\"))'" 2> /dev/null || true)"
if [ -n "$aws_decoy2" ] && [ "${mark_pause:--1}" -ge 0 ]; then
	g "sudo /Library/Application\\ Support/Guard/bin/guard pause 15m" > "$out/pause.txt" 2>&1 || status=1
	g "$base/agent-sh -c 'perl -e \"syscall(227, \\\$ARGV[0], \\\$ARGV[1], 0644, 1)\" $aws_decoy2 /tmp/canary-pause-copy' > /dev/null 2>&1" || true
	rules_seen="$(g "sudo tail -n +$((mark_pause + 1)) '/Library/Logs/Guard/decisions.jsonl' | /usr/bin/python3 -I -c 'import json,sys
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get(\"event\") == \"auth_copyfile\" and r.get(\"canary\"):
        print(r.get(\"rule\"))'" 2> /dev/null || true)"
	blocks_r030_after="$(g "sudo grep -c '\"rule\":\"R-030\"' '/Library/Logs/Guard/blocks.jsonl'" 2> /dev/null || true)"
	g "sudo /Library/Application\\ Support/Guard/bin/guard resume" > /dev/null 2>&1 || true
	g "rm -f /tmp/canary-pause-copy" > /dev/null 2>&1 || true
	n_lines="$(printf '%s\n' "$rules_seen" | grep -c .)"
	if [ "$n_lines" -eq 1 ] && [ "$rules_seen" = "R-001" ] && [ "${blocks_r030_after:-0}" = "${blocks_r030_before:-0}" ]; then
		g "echo 'pass: the tripwire: a protected decoy copied during a pause keeps R-001, never falling to R-030 native, and offers no native trip block' >> $base/results" || true
	else
		g "echo 'FAIL: the tripwire: a protected decoy copied during a pause did not keep exactly its own rule alone ($n_lines record(s): $rules_seen; R-030 blocks $blocks_r030_before -> $blocks_r030_after)' >> $base/results" || true
		status=1
	fi
else
	g "sudo /Library/Application\\ Support/Guard/bin/guard resume" > /dev/null 2>&1 || true
	g "echo 'FAIL: the tripwire: no AWS decoy was planted for the pause-copy case' >> $base/results" || true
	status=1
fi
n=$((n + 1))

echo "$n. Just-in-time canaries: a session naming a catalogued service plants nothing itself; reconciliation plants it, dated back; a later touch trips it"
# Noticing writes nothing a session, a watcher, the hook or even the decision
# log can see, so the only observable proof is the Guard folder's own
# contents, before and after a reconciliation pass. The real, researched
# catalogue is compiled into this very build, synced
# fresh above, so a credential-shaped STRIPE_ environment key is enough to
# notice "stripe". Its own planted name is now drawn from a few of its own,
# not always the same one, so each check below tries all three rather than
# one fixed path.
folder="$(g "sudo cat '$register' 2> /dev/null | /usr/bin/python3 -I -c 'import json,sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {\"canaries\": []}
print(next((c[\"path\"] for c in r[\"canaries\"] if c[\"kind\"] == \"folder\" and c[\"state\"] == \"planted\"), \"\"))'" 2> /dev/null || true)"
if [ -n "$folder" ]; then
	stripe_names="stripe.env stripe.env.bak .stripe.env"
	before_found=""
	for sn in $stripe_names; do
		g "sudo test -e '$folder/$sn'" 2> /dev/null && before_found="$sn" && break
	done
	[ -n "$before_found" ] && before_exists=yes || before_exists=no
	g "$base/agent-sh -c 'STRIPE_SIGNING_SECRET=x /usr/bin/true'" > /dev/null 2>&1 || true
	during_found=""
	for sn in $stripe_names; do
		g "sudo test -e '$folder/$sn'" 2> /dev/null && during_found="$sn" && break
	done
	[ -n "$during_found" ] && during_exists=yes || during_exists=no
	g "sudo /Library/Application\\ Support/Guard/bin/guard canaries reconcile" > "$out/reconcile-contextual.txt" 2>&1 || true
	after_found=""
	for sn in $stripe_names; do
		g "sudo test -e '$folder/$sn'" 2> /dev/null && after_found="$sn" && break
	done
	[ -n "$after_found" ] && after_exists=yes || after_exists=no
	stripe_env="$folder/$after_found"
	if [ "$before_exists" = no ] && [ "$during_exists" = no ] && [ "$after_exists" = yes ]; then
		# An outside-session read, however root's own, is itself an outside-session
		# touch that could be recorded; marked here, before it, rather
		# than only before the touch below, so a late write of its own
		# record could never be mistaken for the session's.
		mark_touch="$(g "sudo wc -l '/Library/Logs/Guard/decisions.jsonl' 2> /dev/null | awk '{print \$1}'")"
		content="$(g "sudo cat '$stripe_env'" 2> /dev/null)"
		now_s="$(g "date +%s" 2> /dev/null)"
		mtime_s="$(g "sudo stat -f %m '$stripe_env'" 2> /dev/null)"
		age=$((${now_s:-0} - ${mtime_s:-0}))
		if [ "${age:-0}" -gt 5097600 ] && printf '%s' "$content" | grep -q STRIPE_SECRET_KEY; then
			g "echo 'pass: jit: a session naming stripe plants nothing itself; reconciliation plants $after_found, $((age / 86400)) days back' >> $base/results" || true
		else
			g "echo 'FAIL: jit: $after_found planted but not dated back or missing STRIPE_SECRET_KEY (age ${age}s)' >> $base/results" || true
			status=1
		fi
		# A decoy exists unwatched from its making until guardd's own
		# watcher thread re-reads the register, a second or more after
		# the last write: the same gap the fixed set's own
		# planting already has, now reached through reconciliation
		# instead of install. A fresh session, so retrying the touch
		# costs nothing: each attempt is its own session's first touch.
		# grep -c prints 0 and exits 1 on no match, so without its own
		# `|| true` the remote pipeline itself fails and the outer
		# `|| echo 0` prints a second 0 beside it, two lines where
		# `[ -eq ]` wants one; `[ ]` errors on that and the loop's own
		# condition reads as false, exiting after one attempt whatever
		# $attempt says. `|| true` on the remote side keeps grep's own
		# count as the only line, whatever it counted.
		n_touch=0
		attempt=0
		at_touch="$mark_touch"
		while [ "$attempt" -lt 6 ] && [ "${n_touch:-0}" -eq 0 ]; do
			g "$base/agent-sh -c \"cat '$stripe_env'\"" > /dev/null 2>&1 || true
			n_touch="$(g "sudo tail -n +$((${at_touch:-0} + 1)) '/Library/Logs/Guard/decisions.jsonl' 2> /dev/null | grep -c '\"rule\":\"R-030\"' || true" 2> /dev/null)"
			attempt=$((attempt + 1))
			[ "${n_touch:-0}" -eq 0 ] && sleep 1
		done
		if [ "${n_touch:-0}" -ge 1 ]; then
			g "echo 'pass: jit: a later touch of the contextual decoy trips R-030 exactly as a fixed decoy already does' >> $base/results" || true
		else
			g "echo 'FAIL: jit: a later touch of the contextual decoy was not recorded under R-030' >> $base/results" || true
			status=1
		fi
	else
		g "echo 'FAIL: jit: a stripe decoy existed before=$before_exists during=$during_exists after=$after_exists reconcile (expected no,no,yes)' >> $base/results" || true
		status=1
	fi
else
	g "echo 'FAIL: jit: no Guard folder planted for the contextual case' >> $base/results" || true
	status=1
fi
n=$((n + 1))

echo "$n. The daily reconciliation timer: a shortened interval reconciles an already-deleted decoy with no manual reconcile call"
# guest/canary-timer.sh stops the installed daemon and runs an equivalent
# instance by hand with --test-reconcile-interval-s, restoring the
# installed daemon whatever happens.
g "sh $guest/canary-timer.sh" > "$out/timer.txt" 2>&1 || status=1
tail -n 3 "$out/timer.txt"
n=$((n + 1))

g "sh $guest/tokens.sh clean" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
n=$((n + 1))

echo "$n. Fetch the results"
g "cat $base/results" > "$out/results.txt"
for f in on.txt on-again.txt off.txt reconcile.txt git-on.txt git-off.txt; do
	g "cat $base/$f" > "$out/$f" 2> /dev/null || true
done
g "grep -h canar /Users/Shared/guard-receipts/* 2> /dev/null | tail -n 20" > "$out/receipt-canaries.txt" || true
n=$((n + 1))

echo "$n. Delete the accounts; install Guard again with the stand-in root"
g "sh $guest/canary.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/reinstall.txt" 2>&1 || status=1
tail -n 1 "$out/reinstall.txt"

cat "$out/results.txt"
passed="$(grep -c '^pass: ' "$out/results.txt" || true)"
failed="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
notrun="$(grep -c '^not run: ' "$out/results.txt" || true)"
echo "   passed $passed, failed $failed, not run $notrun, floor $floor"
if [ "$status" -eq 0 ] && [ "$failed" -eq 0 ] && [ "$passed" -ge "$floor" ]; then
	echo "Canaries in $vm: $passed of $passed cases passed, $notrun not run, floor $floor."
else
	echo "Canaries in $vm: NOT every case passed: $passed passed, $failed failed, $notrun not run, floor $floor."
	status=1
fi
exit "$status"
