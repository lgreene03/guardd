#!/bin/sh
# Diagnosis, inside the guest as admin: does eslogger record opens, and
# whose? Runs eslogger open for a few seconds while cat and head open two
# ordinary system files, then counts what it saw by process. Benign.
set -u
dir="$(mktemp -d /tmp/eslogger-open.XXXXXX)"
sudo sh -c "eslogger open > '$dir/opens.json' 2> '$dir/eslogger.err' &"
sleep 5
/bin/cat /etc/hosts > /dev/null
/usr/bin/head -c 1 /etc/services > /dev/null
sleep 3
sudo pkill -TERM -f '^eslogger'
sleep 2
pgrep -x eslogger > /dev/null && echo "eslogger still running" || echo "eslogger stopped"
echo "lines: $(wc -l < "$dir/opens.json" | tr -d ' ')"
echo "stderr: $(head -c 300 "$dir/eslogger.err")"
/usr/bin/python3 -I - "$dir/opens.json" <<'EOF'
import collections, json, sys
by = collections.Counter()
etc = []
for line in open(sys.argv[1], errors="replace"):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    exe = e["process"]["executable"]["path"]
    by[exe] += 1
    p = e["event"]["open"]["file"]["path"]
    if p.startswith("/private/etc/"):
        etc.append((exe, p))
print("by process:", by.most_common(8))
print("opens under /private/etc:", etc[:10])
EOF
sudo rm -rf "$dir"
