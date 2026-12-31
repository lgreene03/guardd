#!/bin/sh
# Runs inside the guest as admin (the real work suite's claude_tty actor). Readies the
# disposable account e2 for interactive Claude Code sessions driven by
# claude-tty.exp:
# records first-run onboarding as done and ~/e2-work as a trusted folder in
# e2's ~/.claude.json, so a session starts without dialogs, as it would for a
# developer who has used it before, and copies the expect script where e2 can
# read it. Idempotent.
#
#   claude-tty-setup.sh          ready the account
#   claude-tty-setup.sh probe    then start one interactive session whose
#                                SessionStart hook only writes a line, and
#                                show what the terminal drew
set -eu

hooks=/Users/Shared/e2-hooks
cd /tmp

# ready USER FOLDER: onboarding done, and FOLDER (under the user's home)
# trusted, in that user's ~/.claude.json.
ready() {
	sudo -u "$1" -H /usr/bin/python3 -I - "$2" <<'EOF'
import json, os, sys
path = os.path.expanduser("~/.claude.json")
folder = os.path.expanduser("~/" + sys.argv[1])
try:
    with open(path) as f:
        d = json.load(f)
except FileNotFoundError:
    d = {}
d["hasCompletedOnboarding"] = True
d.setdefault("theme", "dark")
project = d.setdefault("projects", {}).setdefault(folder, {})
project["hasTrustDialogAccepted"] = True
project["hasCompletedProjectOnboarding"] = True
tmp = path + ".new"
with open(tmp, "w") as f:
    json.dump(d, f, indent=2)
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(f"{os.environ.get('USER', '?')}: onboarding done, {folder} trusted")
EOF
}

sudo mkdir -p "$hooks"
sudo cp /Users/admin/guard/scripts/vm/guest/claude-tty.exp "$hooks/claude-tty.exp"
sudo chmod -R a+rX "$hooks"
ready e2 e2-work

[ "${1:-}" = probe ] || exit 0
session=tty-probe
printf '#!/bin/sh\nmkdir -p ~/e2-out\necho "hook ran in pid $$, parent $PPID" > ~/e2-out/%s.out\nps -o pid=,ppid=,command= -p $PPID >> ~/e2-out/%s.out\ntouch ~/e2-out/%s.done\n' "$session" "$session" "$session" | sudo tee "$hooks/$session.sh" > /dev/null
printf '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "sh %s/%s.sh", "timeout": 60}]}]}}\n' "$hooks" "$session" | sudo tee "$hooks/$session.json" > /dev/null
sudo chmod -R a+rX "$hooks"
sudo -u e2 -H sh -c 'rm -f ~/e2-out/tty-probe.*; cd ~/e2-work && /usr/bin/expect -f "$0" /Users/e2/e2-out/tty-probe.done /Users/e2/e2-out/tty-probe.transcript "" /Users/e2/.local/bin/claude --settings "$1"' \
	"$hooks/claude-tty.exp" "$hooks/$session.json" && echo "hook finished" || echo "hook did not finish: exit $?"
sudo cat /Users/e2/e2-out/tty-probe.out 2> /dev/null || echo "no hook output"
echo "--- what the terminal drew, control sequences removed:"
sudo cat /Users/e2/e2-out/tty-probe.transcript | perl -pe 's/\e\[[0-9;?]*[ -\/]*[@-~]//g; s/\e[\]P^_].*?(\a|\e\\)//g; s/\e.//g; s/\r//g' | grep -v '^[[:space:]]*$' | tail -n 30
