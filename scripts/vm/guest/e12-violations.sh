#!/bin/sh
# Runs inside the guest as admin (E12, srt runs), after the runs. srt tags
# every deny rule in its sandbox profile with CMD64_<base64>_END_<id>_SBX,
# where the base64 holds the start of the command it was given. Each E12
# command starts with `: E12RUN_<session>;` (e12-case.sh, e12-sanity.sh), so
# decoding the tag names the run. Collects the kernel's sandbox violation
# reports since the run began ($E12_DIR/started, guest local time) and
# writes each run's to sandbox.log in its folder (sessions/SESSION/ or
# sanity/).
#
# Usage: sh e12-violations.sh   (E12_DIR set)
set -u

dir="${E12_DIR:?E12_DIR}"
since="$(cat "$dir/started")"
sudo log show --start "$since" --style ndjson \
	--predicate 'subsystem == "com.apple.sandbox.reporting" AND eventMessage CONTAINS "CMD64_"' \
	> "$dir/violations.ndjson" 2> "$dir/violations.err"
/usr/bin/python3 -I - "$dir" <<'EOF'
import base64, binascii, json, re, sys
from collections import defaultdict
from pathlib import Path
d = Path(sys.argv[1])
by = defaultdict(list)
untagged = 0
for line in (d / "violations.ndjson").read_text(errors="replace").splitlines():
    try:
        e = json.loads(line)
    except ValueError:
        continue
    msg = e.get("eventMessage", "")
    m = re.search(r"CMD64_([A-Za-z0-9+/=]+)_END_", msg)
    if not m:
        continue
    raw = m.group(1)
    try:
        text = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        untagged += 1
        continue
    t = re.match(r":\s*E12RUN_([A-Za-z0-9_-]+);", text)
    if not t:
        untagged += 1
        continue
    by[t.group(1)].append(e.get("timestamp", "") + " " + msg.replace("\n", " | "))
for run, lines in by.items():
    folder = d / "sanity" if run.startswith("sanity-") else d / "sessions" / run
    if folder.is_dir():
        name = "sandbox.log" if folder.name != "sanity" else f"sandbox-{run}.log"
        (folder / name).write_text("\n".join(lines) + "\n")
print(f"sandbox violation reports: {sum(len(v) for v in by.values())}, for {len(by)} runs; {untagged} from other srt commands")
EOF
