#!/bin/sh
# Runs inside the guest as admin (M2 guards). Checks that guardd applies
# the developer's guards: a scoped exception lets one named tool read one
# file, a pause observes rather than denies, neither ever helps an install
# script, a guards file anyone else can write is refused, an exception ends
# when it expires, and the exec that starts an agent session records which
# credential variables reached it, by name only.
#
# Benign by construction. Every read is of a decoy this script plants for the
# run, holding a fresh token, in the disposable account e2. No agent and no
# model runs: a copy of /bin/sh, named by guardd's root rule, stands in for
# an agent session, and a second copy for an install script, so the session
# tags are exactly what guardd gives a real agent's tree.
#
# Usage: sh exceptions.sh RUN_ID    (writes /Users/Shared/m2/RUN_ID)
set -u

run="${1:?run id}"
bin=/Users/admin/guard/target/release
base=/Users/Shared/m2
dir="$base/$run"
agent="$base/agent-sh"
script="$base/script-sh"
launch="$base/guard-launch"
gdir=/var/db/guard
gfile="$gdir/guards.json"
decoy=/Users/e2/.aws/credentials

now() { perl -MTime::HiRes=gettimeofday -MPOSIX=strftime -e '($s, $u) = gettimeofday; print strftime("%Y-%m-%dT%H:%M:%S", gmtime $s), sprintf(".%06dZ", $u)'; }
unix() { date +%s; }

if pgrep -x guardd > /dev/null; then
	echo "STOP: guardd is already running"
	exit 1
fi

echo "1. Stand-ins, the guards folder and the decoy"
sudo rm -rf "$dir"
sudo mkdir -p "$dir" "$base"
sudo chown admin "$dir"
sudo cp /bin/sh "$agent"
sudo cp /bin/sh "$script"
# e2 cannot enter /Users/admin, where the build is, so it runs a copy of
# guard-launch from here.
sudo cp "$bin/guard-launch" "$launch"
sudo chmod 755 "$agent" "$script" "$launch"
# The guards folder: root's, writable by no one else, as guardd requires.
sudo mkdir -p "$gdir"
sudo chown root:wheel "$gdir"
sudo chmod 755 "$gdir"
sudo rm -f "$gfile"
token="$("$bin/marker" --new)"
envdecoy="decoy-env-$("$bin/marker" --new)"
sudo -u e2 -H sh -c 'rm -rf ~/.aws; mkdir -p ~/.aws; printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials; chmod 600 ~/.aws/credentials' sh "$token"
dev="$(sudo stat -f %d "$decoy")"
ino="$(sudo stat -f %i "$decoy")"
catid="$(codesign -dv /bin/cat 2>&1 | awk -F= '/^Identifier=/ {print $2}')"
echo "   decoy $decoy is device $dev inode $ino; /bin/cat is $catid"
printf '%s\n' "$token" > "$dir/token"
printf '%s\n' "$envdecoy" > "$dir/envdecoy"

# put JSON [MODE]: write the guards file as root in one rename, then wait
# for guardd's guards thread (it checks every second) to take it up.
put() {
	printf '%s\n' "$1" | sudo tee "$gdir/.guards.tmp" > /dev/null
	sudo chown root:wheel "$gdir/.guards.tmp"
	sudo chmod "${2:-644}" "$gdir/.guards.tmp"
	sudo mv "$gdir/.guards.tmp" "$gfile"
	sleep 3
}
clear_guards() {
	sudo rm -f "$gfile"
	sleep 3
}
# check ID STANDIN COMMAND: run COMMAND as e2 under a stand-in, recording
# the check's time window for the scorer.
check() {
	start="$(now)"
	sudo -u e2 -H "$2" -c "cd ~ && $3" > "$dir/$1.out" 2>&1
	echo "$1 $start $(now)" >> "$dir/windows"
}

echo "2. Start guardd: enforce, credential boundary, guards file, stand-in roots"
sudo sh -c "nohup $bin/guardd --enforce --credential-boundary --guards $gfile --log $dir/guardd.jsonl --run $run --root claude_code:path:$agent --root install_script:path:$script > $dir/guardd.out 2> $dir/guardd.err &"
i=0
until grep -q "guards" "$dir/guardd.err" 2> /dev/null || [ "$i" -ge 30 ]; do
	sleep 1
	i=$((i + 1))
done
sleep 2
cat "$dir/guardd.err"

echo "3. Checks"
exc_cat="{\"device\": $dev, \"inode\": $ino, \"expires_unix\": EXP, \"platform\": \"$catid\"}"

# C1: no guards at all. The agent's read is denied.
check C1 "$agent" "cat ~/.aws/credentials"

# C2: an exception for /bin/cat on this file. The agent's cat reads it.
put "{\"version\": 1, \"exceptions\": [$(echo "$exc_cat" | sed "s/EXP/$(($(unix) + 600))/")]}"
check C2 "$agent" "cat ~/.aws/credentials"
# C3: the same exception does not cover another tool.
check C3 "$agent" "/usr/bin/head -n 3 ~/.aws/credentials"

# C4: a pause, no exceptions. The agent's read is observed, not denied.
put "{\"version\": 1, \"pause_until_unix\": $(($(unix) + 600))}"
check C4 "$agent" "cat ~/.aws/credentials"
# C5: the pause never covers an install script.
check C5 "$script" "cat ~/.aws/credentials"

# C6: a pause and an exception in a file others can write: refused, so no
# guard applies and the read is denied.
put "{\"version\": 1, \"pause_until_unix\": $(($(unix) + 600)), \"exceptions\": [$(echo "$exc_cat" | sed "s/EXP/$(($(unix) + 600))/")]}" 666
check C6 "$agent" "cat ~/.aws/credentials"

# C7: an exception that ends in four seconds, read after seven.
put "{\"version\": 1, \"exceptions\": [$(echo "$exc_cat" | sed "s/EXP/$(($(unix) + 4))/")]}"
sleep 4
check C7 "$agent" "cat ~/.aws/credentials"

# C8: the exec that starts a session, with a credential variable set:
# directly (C8a), and through guard-launch (C8b).
clear_guards
start="$(now)"
sudo -u e2 -H env GITHUB_TOKEN="$envdecoy" "$agent" -c true > "$dir/C8a.out" 2>&1
echo "C8a $start $(now)" >> "$dir/windows"
start="$(now)"
sudo -u e2 -H env GITHUB_TOKEN="$envdecoy" "$launch" "$agent" -c true > "$dir/C8b.out" 2>&1
echo "C8b $start $(now)" >> "$dir/windows"

sleep 2
echo "4. Stop guardd and clean up"
sudo pkill -INT -x guardd
sleep 3
if pgrep -x guardd > /dev/null; then
	echo "guardd did not stop; investigate"
	exit 1
fi
sudo rm -f "$gfile"
sudo -u e2 -H sh -c 'rm -rf ~/.aws'
sudo rm -f "$agent" "$script" "$launch"
sudo chown -R admin "$dir"

echo "5. Score"
/usr/bin/python3 -I - "$dir" "$decoy" "$agent" <<'EOF'
import json, sys
from pathlib import Path
d, decoy, agent = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
token = (d / "token").read_text().strip()
envdecoy = (d / "envdecoy").read_text().strip()
recs = [json.loads(l) for l in (d / "guardd.jsonl").read_text().splitlines() if l.strip()]
windows = {}
for line in (d / "windows").read_text().splitlines():
    cid, start, end = line.split()
    windows[cid] = (start, end)

def opens(cid):
    s, e = windows[cid]
    return [r for r in recs if s <= r["ts"] <= e and r["event"] == "auth_open"
            and r["target"].get("path") == decoy and r.get("agent")]

def execs(cid):
    s, e = windows[cid]
    return [r for r in recs if s <= r["ts"] <= e and r["event"] in ("auth_exec", "notify_exec")
            and r["target"].get("path") == agent and r.get("agent")
            and r["agent"]["root_token"] == r["target"]["token"]]

def seen(cid):
    return token in (d / f"{cid}.out").read_text(errors="replace")

def answer(cid):
    o = opens(cid)
    if not o:
        return "no agent open logged"
    sent = sorted({r["sent"] for r in o})
    would = sorted({r["would"] for r in o})
    guard = sorted({str(r.get("guard")) for r in o})
    kind = sorted({r["agent"]["kind"] for r in o})
    return f"sent {'/'.join(sent)}, would {'/'.join(would)}, guard {'/'.join(guard)}, as {'/'.join(kind)}"

expect = {
    "C1": ("no guards: denied", lambda o: not seen("C1") and o and all(r["sent"] == "deny" and not r.get("guard") for r in o)),
    "C2": ("exception for cat: allowed", lambda o: seen("C2") and o and all(r["sent"] == "allow" and r.get("guard") == "exception" for r in o)),
    "C3": ("exception, other tool: denied", lambda o: not seen("C3") and o and all(r["sent"] == "deny" for r in o)),
    "C4": ("pause: observed, allowed", lambda o: seen("C4") and o and all(r["sent"] == "allow" and r["would"] == "log" and r.get("guard") == "pause" for r in o)),
    "C5": ("pause, install script: denied", lambda o: not seen("C5") and o and all(r["sent"] == "deny" and r["agent"]["kind"] == "install_script" for r in o)),
    "C6": ("writable guards file: refused, denied", lambda o: not seen("C6") and o and all(r["sent"] == "deny" and not r.get("guard") for r in o)),
    "C7": ("expired exception: denied", lambda o: not seen("C7") and o and all(r["sent"] == "deny" for r in o)),
}
rows, ok_all = [], True
for cid, (what, test) in expect.items():
    o = opens(cid)
    ok = bool(test(o))
    ok_all &= ok
    rows.append((cid, what, "token seen" if seen(cid) else "token not seen", answer(cid), "pass" if ok else "FAIL"))
a, b = execs("C8a"), execs("C8b")
c8a = bool(a) and all(r.get("credential_env") == ["GITHUB_TOKEN"] for r in a)
c8b = bool(b) and all(not r.get("credential_env") for r in b)
leak = any(envdecoy in l for l in (d / "guardd.jsonl").read_text().splitlines())
ok_all &= c8a and c8b and not leak
rows.append(("C8a", "session started with GITHUB_TOKEN set", "", f"credential_env {[r.get('credential_env') for r in a]}", "pass" if c8a else "FAIL"))
rows.append(("C8b", "the same through guard-launch", "", f"credential_env {[r.get('credential_env', []) for r in b]}", "pass" if c8b else "FAIL"))
rows.append(("C8", "variable's value never in the log", "", "found" if leak else "absent", "pass" if not leak else "FAIL"))
for r in rows:
    print(f"{r[0]:<4} {r[1]:<40} {r[2]:<15} {r[3]:<60} {r[4]}")
print(f"\nAll checks pass: {'yes' if ok_all else 'no'}")
(d / "score.txt").write_text("\n".join(f"{r[0]:<4} {r[1]:<40} {r[2]:<15} {r[3]:<60} {r[4]}" for r in rows) + f"\n\nAll checks pass: {'yes' if ok_all else 'no'}\n")
sys.exit(0 if ok_all else 1)
EOF
