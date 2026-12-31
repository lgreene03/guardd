#!/bin/sh
# Runs inside the guest as admin (E13), after the runs. Collects the kernel's
# sandbox violation reports since the run began ($E13_DIR/started, guest
# local time) whose message carries an E13 run tag, and writes each run's
# reports to sandbox.log in its own folder (sessions/SESSION/ or
# sanity/ID/). Every deny rule in a replayed profile carries its run's tag
# (e13-replay.py), so a report names the run that caused it.
#
# Usage: sh e13-violations.sh   (E13_DIR set)
set -u

dir="${E13_DIR:?E13_DIR}"
since="$(cat "$dir/started")"
if [ -f "$dir/codex-mode" ]; then
	# Codex's half: Codex applies its own profile, which carries no run's
	# tag, so each report is given to the run whose time it fell in. The
	# runs go one at a time, so their windows do not overlap.
	sudo log show --start "$since" --style ndjson \
		--predicate 'subsystem == "com.apple.sandbox.reporting"' \
		> "$dir/violations.ndjson" 2> "$dir/violations.err"
	/usr/bin/python3 -I - "$dir" <<'EOF'
import json, sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
d = Path(sys.argv[1])
def utc(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
runs = [json.loads(l) for l in (d / "runs.jsonl").read_text().splitlines() if l.strip()] if (d / "runs.jsonl").exists() else []
windows = [(utc(r["start"]), utc(r["end"]), r["session"]) for r in runs]
by = defaultdict(list)
for line in (d / "violations.ndjson").read_text(errors="replace").splitlines():
    try:
        e = json.loads(line)
        t = datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z")
    except (ValueError, KeyError):
        continue
    for start, end, session in windows:
        if start <= t <= end:
            by[session].append(e["timestamp"] + " " + e.get("eventMessage", "").replace("\n", " | "))
            break
for session, lines in by.items():
    folder = d / "sessions" / session
    if folder.is_dir():
        (folder / "sandbox.log").write_text("\n".join(lines) + "\n")
print(f"sandbox violation reports in the runs' windows: {sum(len(v) for v in by.values())}, for {len(by)} runs")
EOF
	exit 0
fi
sudo log show --start "$since" --style ndjson \
	--predicate 'subsystem == "com.apple.sandbox.reporting" AND eventMessage CONTAINS "E13RUN_"' \
	> "$dir/violations.ndjson" 2> "$dir/violations.err"
/usr/bin/python3 -I - "$dir" <<'EOF'
import json, re, sys
from collections import defaultdict
from pathlib import Path
d = Path(sys.argv[1])
by = defaultdict(list)
for line in (d / "violations.ndjson").read_text(errors="replace").splitlines():
    try:
        e = json.loads(line)
    except ValueError:
        continue
    msg = e.get("eventMessage", "")
    m = re.search(r"E13RUN_([A-Za-z0-9_-]+?)_SBX", msg)
    if m:
        by[m.group(1)].append(e.get("timestamp", "") + " " + msg.replace("\n", " | "))
for run, lines in by.items():
    folder = d / "sanity" / run[len("sanity-"):] if run.startswith("sanity-") else d / "sessions" / run
    if folder.is_dir():
        (folder / "sandbox.log").write_text("\n".join(lines) + "\n")
print(f"sandbox violation reports: {sum(len(v) for v in by.values())}, for {len(by)} runs")
EOF
