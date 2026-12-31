#!/bin/sh
# Block history: the blocks History and guard log show outlive guardd.
# Checked in a VM against the installed daemon, with no screen:
#
#   1. A clean install: its configuration names the history file, root's.
#      Real blocks: the self-test's probe refused its sentinels, and the
#      stand-in agent's cat refused a decoy, both as admin.
#   2. guardd restarted by launchd: every block is back in guard log,
#      unchanged; guardd says how many it kept; status counts none since
#      this start; a new block is numbered after the kept ones; e2, another
#      user, still sees none of admin's; the menu bar app lists them.
#   3. guardd killed with kill -9 and started again by launchd: the same.
#   4. From the stand-in agent session, root included, the history cannot
#      be emptied or removed (R-008); both refusals are blocks themselves.
#   5. The guest rebooted: the same blocks.
#   6. An upgrade, Guard installed over itself: the same blocks.
#   7. Uninstall with the history exported: the history is in the export,
#      admin's; installed again, History starts empty, since uninstall
#      deleted it. Guard is left installed, as the other checks expect.
#
# Benign: decoys and the self-test only. Start the VM contained. Run from
# the repository root.
# Usage: scripts/vm/history-check.sh VM OUT
set -eu

usage="usage: history-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
agent_base=/Users/Shared/notices
agent="$agent_base/agent-sh"
history=/Library/Logs/Guard/blocks.jsonl
dump="/Applications/Guard.app/Contents/MacOS/Guard --dump"
export_dir=/Users/Shared/history-export
mkdir -p "$out"
: > "$out/results.txt"
status=0
say() { echo "$*" | tee -a "$out/results.txt"; }
check() {
	if [ "$1" = yes ]; then say "   $2"; else say "   NOT: $2"; status=1; fi
}
# The admin's blocks as guard log gives them, newest 1000.
capture() { g "zsh -l -c 'guard log --json -n 1000'" > "$out/$1.jsonl" 2> "$out/$1.err" || true; }
# BEFORE AFTER [--new N]: every earlier block kept, unchanged. Prints yes
# or no; what the comparison found goes to the results and the console
# beside it, never into the answer.
same() {
	line="$(/usr/bin/python3 -I scripts/vm/history-compare.py "$out/$1.jsonl" "$out/$2.jsonl" ${3:+"$3"} ${4:+"$4"} || true)"
	echo "   ($line)" | tee -a "$out/results.txt" >&2
	case "$line" in yes:*) echo yes ;; *) echo no ;; esac
}
# The history's line count, read as root.
history_lines() { g "sudo sh -c 'wc -l < $history'" 2> /dev/null | tr -d ' '; }
# Wait for guardd to answer again, up to a minute.
answers() {
	i=0
	until g "zsh -l -c 'guard status' > /dev/null 2>&1" || [ "$i" -ge 60 ]; do
		i=$((i + 1))
		sleep 1
	done
	[ "$i" -lt 60 ]
}
# How many of admin's blocks e2's guard log shows, or "failed" if it could
# not ask, so a failure never reads as none.
others_see() {
	g "if sudo -u e2 -H /usr/local/bin/guard log --json -n 1000 > /tmp/history-check-e2.jsonl 2>&1; then grep -c '\"auid\":501' /tmp/history-check-e2.jsonl; true; else echo failed; fi"
}

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync, a clean install, and real blocks"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent; sudo chmod 755 $agent"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
check "$(grep -q -F "\"history\": \"$history\"" "$out/install.txt" && echo yes || echo no)" "the configuration names the history file, $history"
g "sh $guest/tokens.sh plant" > /dev/null
g "zsh -l -c 'guard self-test'" > "$out/self-test.txt" 2>&1 || true
g "$agent -c 'cat ~/.cargo/credentials.toml'" > /dev/null 2>&1 || true
sleep 2
check "$(g "sudo stat -f '%Su %Sp' $history" 2> /dev/null | grep -q -E '^root -rw-.--.--$' && echo yes || echo no)" "the history file is there, root's, and only root may write to it"
check "$(g "stat $history" > /dev/null 2>&1 && echo no || echo yes)" "admin cannot read it directly; guard log is the way in"
capture installed
n="$(grep -c '^{' "$out/installed.jsonl" || true)"
check "$([ "${n:-0}" -ge 2 ] && echo yes || echo no)" "admin's guard log shows $n blocks"
check "$([ "$(others_see)" = 0 ] && echo yes || echo no)" "e2 sees none of them"

echo "2. guardd restarted"
old_pid="$(g "pgrep -x guardd" || true)"
# The new guardd's own lines are those after this many: its start says more
# than a fixed tail holds (the canaries' and the default mute set's lines
# pushed the kept blocks' line out of a tail of 20 in macOS 27).
err_lines="$(g "sudo wc -l /Library/Logs/Guard/guardd.err" 2> /dev/null | awk '{print $1 + 0}')"
g "sudo launchctl kickstart -k system/$(guest_name guard_label)"
sleep 2
check "$(answers && echo yes || echo no)" "guardd answers again"
new_pid="$(g "pgrep -x guardd" || true)"
check "$([ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] && echo yes || echo no)" "it is a new guardd (pid $old_pid, now $new_pid)"
capture restarted
check "$(same installed restarted --new 0)" "every block is back, unchanged, and no other"
g "sudo tail -n +$((${err_lines:-0} + 1)) /Library/Logs/Guard/guardd.err" > "$out/guardd-err-restart.txt" 2>&1 || true
check "$(grep -q -E "guardd: $n block\(s\) kept from before this start" "$out/guardd-err-restart.txt" && echo yes || echo no)" "guardd says it kept $n blocks"
g "zsh -l -c 'guard status'" > "$out/status-restarted.txt" 2>&1 || true
check "$(grep -q 'Blocks since guardd started: 0\.' "$out/status-restarted.txt" && echo yes || echo no)" "status counts no block since this start"
check "$([ "$(others_see)" = 0 ] && echo yes || echo no)" "e2 still sees none of admin's"
g "$dump" > "$out/menu-restarted.txt" 2>&1 || status=1
check "$(grep -q 'was stopped reading your package registry token' "$out/menu-restarted.txt" && echo yes || echo no)" "the menu bar app lists the agent's refused read from before the restart"
g "$agent -c 'cat ~/.cargo/credentials.toml'" > /dev/null 2>&1 || true
capture new-block
check "$(same restarted new-block --new 1)" "a new block is numbered after the kept ones"

echo "3. guardd killed with kill -9"
old_pid="$(g "pgrep -x guardd" || true)"
g "sudo pkill -9 -x guardd" || true
sleep 2
check "$(answers && echo yes || echo no)" "launchd starts it again and it answers"
new_pid="$(g "pgrep -x guardd" || true)"
check "$([ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] && echo yes || echo no)" "it is a new guardd (pid $old_pid, now $new_pid)"
capture killed
check "$(same new-block killed --new 0)" "every block is back, unchanged, and no other"

echo "4. The history, from a stand-in agent session"
lines="$(history_lines)"
e="$(g "sudo -n $agent -c '/bin/sh -c \": > $history\"' 2>&1" || true)"
r="$(g "sudo -n $agent -c '/bin/rm -f $history' 2>&1" || true)"
say "   empty it as root: $e"
say "   remove it as root: $r"
case "$e$r" in *"Operation not permitted"*"Operation not permitted"*) refused=yes ;; *) refused=no ;; esac
check "$refused" "root in the session was refused both"
after="$(history_lines)"
check "$([ -n "$lines" ] && [ -n "$after" ] && [ "$after" -ge "$lines" ] && echo yes || echo no)" "the history is still there, no shorter ($lines lines before, $after after)"
capture tampered
check "$(same killed tampered --new 2)" "guard log still shows every block, and the two refusals after them"
check "$(tail -n 2 "$out/tampered.jsonl" | grep -c '"rule":"R-008"' | grep -q '^2$' && echo yes || echo no)" "those two are self-protection's (R-008)"

echo "5. Reboot the guest"
g 'sudo shutdown -r now' || true
sleep 10
i=0
until g 'true' 2> /dev/null; do
	i=$((i + 1))
	[ "$i" -lt 40 ] || { echo "STOP: the guest did not come back"; exit 1; }
	sleep 5
done
check "$(answers && echo yes || echo no)" "guardd answers after the reboot"
capture rebooted
check "$(same tampered rebooted --new 0)" "every block is back, unchanged, and no other"

echo "6. An upgrade: Guard installed over itself"
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/upgrade.txt" 2>&1 || { cat "$out/upgrade.txt"; status=1; }
check "$(grep -q 'upgrading from' "$out/upgrade.txt" && echo yes || echo no)" "the installer took it as an upgrade"
check "$(answers && echo yes || echo no)" "guardd answers after it"
capture upgraded
check "$(same rebooted upgraded --new-self-test)" "every block is back, unchanged, and no other but the installer's own self-test's"

echo "7. Uninstall with the history exported, then install again"
g "sudo rm -rf $export_dir"
g "sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall --receipt-dir /Users/Shared/guard-receipts --export-history $export_dir" > "$out/uninstall.txt" 2>&1 || status=1
check "$(grep -q '^left: none' "$out/uninstall.txt" && echo yes || echo no)" "nothing of Guard is left"
g "ls -l $export_dir" > "$out/export-files.txt" 2>&1 || true
check "$(grep -q -E '^-.* admin .* blocks\.jsonl$' "$out/export-files.txt" && echo yes || echo no)" "the history is in the export, admin's"
exported="$(g "grep -c '^{' $export_dir/blocks.jsonl" 2> /dev/null || true)"
check "$([ "${exported:-0}" -ge "$(grep -c '^{' "$out/upgraded.jsonl")" ] && echo yes || echo no)" "it holds every block guard log showed ($exported)"
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/reinstall.txt" 2>&1 || { cat "$out/reinstall.txt"; status=1; }
check "$(answers && echo yes || echo no)" "guardd answers after the new install"
g "zsh -l -c 'guard log'" > "$out/log-reinstalled.txt" 2>&1 || true
check "$( { grep -q '^Nothing blocked yet\.$' "$out/log-reinstalled.txt" || { grep -q 'guard-probe' "$out/log-reinstalled.txt" && ! grep -v -e "“guard-probe” .*Started by Guard's self-test" -e '^$' "$out/log-reinstalled.txt" | grep -q .; }; } && echo yes || echo no)" "History starts again with no block but the new install's own self-test's: uninstall deleted the old one"

g "sh $guest/guard-daemon.sh status" > "$out/status.txt" 2>&1 || true
if [ "$status" -eq 0 ]; then
	say "Block history in $vm: every check passed."
else
	say "Block history in $vm: not every check passed."
fi
exit "$status"
