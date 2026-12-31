#!/bin/sh
# Runs inside the guest as admin. Runs E13's capture session alone, with the
# stand-in playing the model (E13_STANDIN=1), then ends it and tallies what
# credential each request to the stand-in carried, by path: dummy, none, or
# which header carried what shape, never a value. It checks that E13's
# capture sends nothing but the dummy token.
set -eu
dir="$(mktemp -d /tmp/e13-capture-check.XXXXXX)"
# e2 must reach the session's own config folder inside it.
chmod 755 "$dir"
E13_DIR="$dir" E13_CONFIG=a E13_STANDIN=1 sh /Users/admin/guard/scripts/vm/guest/e13-capture.sh start
E13_DIR="$dir" sh /Users/admin/guard/scripts/vm/guest/e13-capture.sh stop
/usr/bin/python3 -I - "$dir/capture/stand-in.jsonl" <<'EOF'
import collections, json, sys
tally = collections.Counter()
for line in open(sys.argv[1]):
    e = json.loads(line)
    tally[(e.get("path"), e.get("main"), e["credential"])] += 1
for (path, main, cred), n in sorted(tally.items(), key=str):
    print(f"{n} x {path}, main loop {main}: {cred}")
EOF
echo "records kept in $dir"
