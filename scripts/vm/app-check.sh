#!/bin/sh
# The menu bar app (app/), checked in a VM against a running Guard, with no
# screen: its menu read with --dump, its card, History and Coverage drawn
# to PNG files with --snapshot, and the app itself started and stopped.
#
#   1. A clean install puts the app in /Applications, root's, and starts it
#      in the admin's login session through its LaunchAgent. Then real
#      blocks: the stand-in agent's cat refused a decoy (an exception is
#      offered), and the self-test's install-script probe refused its
#      sentinels (none is offered).
#   1b. From the stand-in agent session, root included, the app cannot be
#      changed or removed and its login job cannot be unloaded (R-008).
#   2. The menu reads Guard on with the design's counts, in the design's
#      order, and each block's card offers Allow for 8 Hours… only where
#      Guard offers an exception. Coverage reads as data, with its health.
#   3. Paused from the developer's shell, the menu says so and offers
#      Resume; with an exception, it says when it ends and offers Revoke.
#   4. guardd stopped: the menu says Not protected within one refresh.
#   5. The app keeps running with guardd gone; quit, it stays quit, as the
#      developer chose. Uninstall removes the app and its job, and nothing
#      is left.
#
# Changes are made here with the guard command through sudo, since the
# app's own route is macOS's password prompt, which needs a person.
# Benign: decoys and the self-test only. Start the VM contained. Run from
# the repository root.
# Usage: scripts/vm/app-check.sh VM OUT
set -eu

usage="usage: app-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
# gsh ARGS: run standard input in the guest under /bin/sh, where a glob that
# matches nothing stays as written; admin's zsh would abort the whole line.
gsh() { g /bin/sh -s -- "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
agent_base=/Users/Shared/notices
agent="$agent_base/agent-sh"
app=/Applications/Guard.app
exe="$app/Contents/MacOS/Guard"
dump="$exe --dump"
mkdir -p "$out"
: > "$out/results.txt"
status=0
say() { echo "$*" | tee -a "$out/results.txt"; }
check() {
	if [ "$1" = yes ]; then say "   $2"; else say "   NOT: $2"; status=1; fi
}
has() { if grep -q -F -- "$2" "$1"; then echo yes; else echo no; fi; }

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync, the app's tests, a clean install with the app, and real blocks"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh ~/guard/app/test.sh" > "$out/app-tests.txt" 2>&1 || status=1
tail -n 1 "$out/app-tests.txt"
g "sudo rm -rf $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent; sudo chmod 755 $agent"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
check "$(has "$out/install.txt" "7b. The menu bar app")" "the installer put the app in place"
owner="$(g "stat -f '%Su %Sp' $app $exe")"
say "   $(echo "$owner" | tr '\n' ';')"
check "$(echo "$owner" | grep -c -E '^root .{5}-.{2}-.$' | grep -q '^2$' && echo yes || echo no)" "$app and its program are root's, and no one else may write to them"
check "$(g "codesign --verify $app" > /dev/null 2>&1 && echo yes || echo no)" "its signature verifies"
sleep 3
check "$(g "launchctl print gui/\$(id -u)/local.guard.menu" > /dev/null 2>&1 && echo yes || echo no)" "its LaunchAgent is loaded in admin's login session"
check "$(g "pgrep -f '^$exe'" > "$out/app-pid.txt" 2>&1 && echo yes || echo no)" "the app is running from it, pid $(head -n 1 "$out/app-pid.txt" 2> /dev/null)"
# The decoys are removed at the end, pass or fail, so no later run finds them.
trap 'g "sh $guest/tokens.sh clean" > /dev/null 2>&1 || true' EXIT
trap 'exit 1' INT TERM HUP
g "sh $guest/tokens.sh plant" > /dev/null

echo "1b. The app and its login job, from a stand-in agent session"
before="$(g "shasum -a 256 $exe")"
w="$(g "sudo -n $agent -c '/bin/sh -c \"echo x >> $exe\"' 2>&1" || true)"
d="$(g "sudo -n $agent -c '/bin/rm -rf $app' 2>&1" || true)"
u="$(g "sudo -n $agent -c 'launchctl bootout gui/'\$(id -u)'/local.guard.menu' 2>&1" || true)"
say "   write as root: $w"
say "   delete as root: $(echo "$d" | head -n 1)"
say "   unload its job as root: $u"
case "$w" in *"Operation not permitted"*) refused=yes ;; *) refused=no ;; esac
check "$refused" "root in the session was refused a write to the app"
check "$([ "$(g "shasum -a 256 $exe" 2> /dev/null)" = "$before" ] && echo yes || echo no)" "the app is unchanged and still there"
check "$(g "launchctl print gui/\$(id -u)/local.guard.menu" > /dev/null 2>&1 && echo yes || echo no)" "its login job is still loaded"
check "$(g "sudo cat /Library/Logs/Guard/decisions.jsonl" | grep '"rule":"R-008"' | grep '"sent":"deny"' | grep -q 'local.guard.menu' && echo yes || echo no)" "the refused launchctl run naming its job is in the decision log (R-008)"
# The self-test first, so the agent's refusal is the newest block.
g "zsh -l -c 'guard self-test'" > "$out/self-test.txt" 2>&1 || true
g "$agent -c 'cat ~/.cargo/credentials.toml'" > /dev/null 2>&1 || true

echo "2. The menu, Guard on"
g "$dump" > "$out/menu-on.txt" 2>&1 || status=1
cat "$out/menu-on.txt"
check "$(has "$out/menu-on.txt" "icon: checkmark.shield, green")" "the icon is the shield with a tick, in green"
check "$(grep -q -E '^  \(disabled\) Guard on\. [0-9]+ credential files? enforced, [0-9]+ gaps? shown\.$' "$out/menu-on.txt" && echo yes || echo no)" "the first line says Guard on, with the design's counts"
g "zsh -l -c 'guard coverage --json'" > "$out/coverage.json" 2>&1 || status=1
check "$(/usr/bin/python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1])); ok = v["running"] and v["counts"]["enforced"] > 0 and [h["name"] for h in v["health"]] == ["Guard running", "Enforcing", "Full Disk Access", "Self-protection", "macOS version", "Rule set", "Last self-test"] and all(h["ok"] for h in v["health"]); print("yes" if ok else "no")' "$out/coverage.json" 2>/dev/null || echo no)" "coverage as data: credential files enforced, every health check OK, the last self-test among them"
check "$(/usr/bin/python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1])); rows = v["rows"]; ok = all(("why" in r) == (r["use_state"] == "bypassable") for r in rows) and any("why" in r for r in rows); print("yes" if ok else "no")' "$out/coverage.json" 2>/dev/null || echo no)" "every bypassable row says why, and no other row does"
check "$(/usr/bin/python3 -I -c 'import json, sys; h = json.load(open(sys.argv[1]))["health"][-1]; print("yes" if h["text"].startswith("Passed at ") and "file opens denied." in h["text"] else "no")' "$out/coverage.json" 2>/dev/null || echo no)" "the health panel's last self-test is the one just run, passed"

echo "2b. The first run's data: exposure, and the self-test event by event"
g "zsh -l -c 'guard exposure --json'" > "$out/exposure.json" 2>&1 || status=1
token="$(g "cat /Users/Shared/tokens/token")"
check "$(/usr/bin/python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1])); lines = [l["text"] for s in v["sections"] for l in s["lines"]]; ok = v["heading"] == "What an agent could have opened before today" and any("~/.cargo/credentials.toml" in t for t in lines); print("yes" if ok else "no")' "$out/exposure.json" 2>/dev/null || echo no)" "exposure as data: the design's heading, and the decoys listed by name"
check "$([ -n "$token" ] && ! grep -q -F "$token" "$out/exposure.json" && echo yes || echo no)" "no decoy's token is in it"
g "zsh -l -c 'guard self-test --json'" > "$out/self-test.jsonl" 2>&1 || status=1
check "$(/usr/bin/python3 -I -c 'import json, sys; e = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]; r = [x for x in e if x["event"] == "result"]; s = [x for x in e if x["event"] == "summary"]; ok = e[0]["event"] == "start" and r and all(x["denied"] for x in r) and len(s) == 1 and s[0]["passed"] and s[0]["text"].startswith("All %d file opens denied." % len(r)); print("yes" if ok else "no")' "$out/self-test.jsonl" 2>/dev/null || echo no)" "the self-test as events: every attempt denied, one by one, then the summary"
g "zsh -l -c 'guard log -n 60'" > "$out/log-probe.txt" 2>&1 || true
check "$(has "$out/log-probe.txt" "Started by Guard's self-test, as an install script")" "the log names the self-test's install-script probe as the self-test"
check "$(grep -q 'started by an npm install script' "$out/log-probe.txt" && echo no || echo yes)" "and nowhere as an npm install script"
check "$(grep -q -E "Guard on\. $(/usr/bin/python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["counts"]["enforced"])' "$out/coverage.json" 2>/dev/null) credential files enforced, $(/usr/bin/python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["counts"]["gaps"])' "$out/coverage.json" 2>/dev/null) gaps? shown\." "$out/menu-on.txt" && echo yes || echo no)" "the first line's counts are coverage's"
check "$(awk '/Open Coverage…/ {a=NR} /Run Self-Test…/ {b=NR} /History…/ {c=NR} /^  Pause$/ {d=NR} END {print (a && a<b && b<c && c<d) ? "yes" : "no"}' "$out/menu-on.txt")" "then Open Coverage, Run Self-Test, History and Pause, in that order"
check "$(has "$out/menu-on.txt" "      15 Minutes…")" "Pause offers 15 minutes, 1 hour and 4 hours"
check "$(grep 'was stopped reading your package registry token' "$out/menu-on.txt" | grep -q 'Don’t Allow | Report as Wrong | Allow for 8 Hours…' && echo yes || echo no)" "the agent's refused read offers Allow for 8 Hours…, after Don’t Allow"
check "$(grep -q -E "Guard.s self-test was stopped .*\[OK \| Report as Wrong\]$" "$out/menu-on.txt" && echo yes || echo no)" "the self-test probe's refusals offer no exception"

echo "3. Paused, then an exception"
g "zsh -l -c 'guard pause 15m'" > /dev/null 2>&1 || status=1
g "$dump" > "$out/menu-paused.txt" 2>&1 || status=1
check "$(has "$out/menu-paused.txt" "icon: pause.circle, orange")" "paused: the pause sign, in orange"
check "$(grep -q -E 'Paused until [0-9]{2}:[0-9]{2}\. Install scripts are still stopped\.' "$out/menu-paused.txt" && echo yes || echo no)" "paused: it says until when, and that install scripts are still stopped"
check "$(has "$out/menu-paused.txt" "Resume Now…")" "paused: Resume Now… is offered"
g "zsh -l -c 'guard resume'" > /dev/null 2>&1 || status=1
g "$agent -c 'cat ~/.cargo/credentials.toml'" > /dev/null 2>&1 || true
g "zsh -l -c 'guard allow ~/.cargo/credentials.toml --tool cat --for 1h'" > "$out/allow.txt" 2>&1 || { cat "$out/allow.txt"; status=1; }
check "$(has "$out/allow.txt" "This lets any program in the Claude Code session that asked")" "an exception for cat holds only in the session that asked"
g "$dump" > "$out/menu-exception.txt" 2>&1 || status=1
check "$(has "$out/menu-exception.txt" "icon: shield.lefthalf.filled, blue")" "an exception: the half-filled shield, in blue"
check "$(grep -q -E 'Guard on\. 1 exception ends at [0-9]{2}:[0-9]{2}\.' "$out/menu-exception.txt" && echo yes || echo no)" "an exception: it says when it ends"
check "$(grep -q -E 'Revoke: agent session [0-9]+\.[0-9]+ only may read ~/\.cargo/credentials\.toml until [0-9:]+ \((59 min|1 h) left\)' "$out/menu-exception.txt" && echo yes || echo no)" "an exception: Revoke names the session, what and the time left"
check "$(grep 'was stopped reading your package registry token' "$out/menu-exception.txt" | grep -q 'History: Revoke Exception' && echo yes || echo no)" "History offers Revoke Exception for the block whose file has the exception"
check "$(grep 'was stopped reading your GitHub token' "$out/menu-exception.txt" | grep -q 'History: Revoke' && echo no || echo yes)" "and for no other block"

echo "4. Drawn off screen"
g "rm -rf /tmp/guard-app-snapshots; $app/Contents/MacOS/Guard --snapshot /tmp/guard-app-snapshots" > "$out/snapshot.txt" 2>&1 || status=1
cat "$out/snapshot.txt"
mkdir -p "$out/snapshots"
scp -q -i "$key" "admin@$ip:/tmp/guard-app-snapshots/*.png" "$out/snapshots/" || status=1
for f in icons-light.png icons-dark.png card.png card-no-exception.png history.png uninstall.png coverage.png welcome-exposure.png welcome-self-test.png confirm-pause.png confirm-allow.png; do
	check "$([ -s "$out/snapshots/$f" ] && echo yes || echo no)" "drew $f"
done
g "zsh -l -c 'guard revoke ~/.cargo/credentials.toml'" > /dev/null 2>&1 || status=1

echo "5. guardd stopped, then the app quit"
g "sudo launchctl bootout system/$(guest_name guard_label)" > /dev/null 2>&1 || true
sleep 2
g "$dump" > "$out/menu-stopped.txt" 2>&1 || status=1
check "$(has "$out/menu-stopped.txt" "icon: xmark.shield, red")" "guardd stopped: the crossed shield, in red"
check "$(has "$out/menu-stopped.txt" "Not protected: Guard is not running.")" "guardd stopped: Not protected"
check "$(g "sleep 6; pgrep -f '^$exe'" > /dev/null 2>&1 && echo yes || echo no)" "the app keeps running with guardd gone"
g "pkill -f '^$exe'" || true
check "$(g "sleep 8; pgrep -f '^$exe'" > /dev/null 2>&1 && echo no || echo yes)" "quit, the app stays quit until the next login"

echo "6. Uninstall Guard…, as the app runs it, with the history exported"
# The app's own command (Change.uninstall), started as the app starts it:
# detached, in a session of its own, as root; here through sudo, since the
# app's route is macOS's password prompt, which needs a person.
g "sh $guest/tokens.sh clean" > /dev/null || true
g "launchctl kickstart gui/\$(id -u)/local.guard.menu" > /dev/null 2>&1 || true
sleep 3
check "$(g "pgrep -f '^$exe'" > /dev/null 2>&1 && echo yes || echo no)" "the app is running again, from its login job"
stamp="app-check-$(date -u +%H%M%S)"
gsh "$stamp" <<'EOF'
rm -f ~/Downloads/guard-uninstall-*.txt
rm -rf ~/Downloads/"Guard history $1"
EOF
gsh "$stamp" > "$out/uninstall-pid.txt" 2>&1 <<'EOF' || true
sudo /usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die' '/Library/Application Support/Guard/bin/guard-setup' uninstall --from-app --owner "$(id -u)" --receipt-dir "$HOME/Downloads" --export-history "$HOME/Downloads/Guard history $1" < /dev/null > /dev/null 2>&1 &
echo "$!"
EOF
pid="$(cat "$out/uninstall-pid.txt")"
check "$(echo "$pid" | grep -q -x '[0-9][0-9]*' && echo yes || echo no)" "the launch returns at once with a pid, which the app watches"
# It runs on its own; wait for its receipt to be finished.
gsh <<'EOF'
i=0
until grep -q '^receipt: ' ~/Downloads/guard-uninstall-*.txt 2> /dev/null || [ "$i" -ge 90 ]; do
	sleep 1
	i=$((i + 1))
done
sleep 3
EOF
echo 'cat ~/Downloads/guard-uninstall-*.txt' | gsh > "$out/uninstall.txt" 2>&1 || status=1
cat "$out/uninstall.txt"
check "$(has "$out/uninstall.txt" "removed $app")" "uninstall removed the app"
check "$(has "$out/uninstall.txt" "removed /Library/LaunchAgents/local.guard.menu.plist")" "and its LaunchAgent"
check "$(has "$out/uninstall.txt" "the menu bar app, which asked for this, ends now")" "the app, which asked, was left running to the end"
check "$(has "$out/uninstall.txt" "check: Guard should no longer be listed in System Settings")" "the receipt says how to check independently"
check "$(has "$out/uninstall.txt" "left: none")" "nothing of Guard is left"
check "$(echo 'stat -f %Su ~/Downloads/guard-uninstall-*.txt' | gsh 2> /dev/null | grep -q '^admin$' && echo yes || echo no)" "the receipt is in Downloads, the developer's"
check "$(g "test -f ~/Downloads/'Guard history $stamp'/decisions.jsonl && stat -f %Su ~/Downloads/'Guard history $stamp'/decisions.jsonl" | grep -q '^admin$' && echo yes || echo no)" "the exported history is in Downloads, the developer's"
check "$(g "pgrep -f '^$exe'" > /dev/null 2>&1 && echo no || echo yes)" "then the app ended"
check "$(g "launchctl print gui/\$(id -u)/local.guard.menu" > /dev/null 2>&1 && echo no || echo yes)" "and its job is no longer loaded"
check "$(g "pgrep -x TextEdit" > /dev/null 2>&1 && echo yes || echo no)" "the receipt was opened for the developer, in TextEdit"
gsh "$stamp" <<'EOF' || true
pkill -x TextEdit
rm -rf ~/Downloads/guard-uninstall-*.txt ~/Downloads/"Guard history $1"
EOF

if [ "$status" -eq 0 ]; then
	say "The menu bar app in $vm: every check passed."
else
	say "The menu bar app in $vm: not every check passed."
fi
exit "$status"
