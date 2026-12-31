#!/bin/sh
# Runs inside the guest as admin (E12, Santa runs), after the runs. Santa
# stamps each file access event with the policy version in force, and each
# run's enforcing policy has its own version, e12-on-<session> (e12-case.sh,
# e12-sanity.sh). This writes each run's file access events for the test
# account (uid 502) to santa.log in its folder (sessions/SESSION/, or
# sanity/ for e12-on-sanity).
#
# Santa writes its log in delayed batches, so this first waits until the log
# holds an event stamped after the moment it started, which means every
# earlier event has been written.
#
# Usage: sh e12-santa-denials.sh   (E12_DIR set)
set -u

dir="${E12_DIR:?E12_DIR}"
sudo /usr/bin/python3 -I - "$dir" /var/db/santa/santa.log <<'EOF'
import os, re, subprocess, sys, time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

d, log = Path(sys.argv[1]), Path(sys.argv[2])
start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
stamp = re.compile(rb"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)")
for _ in range(120):
    # Each poll runs a program, which Santa logs, so the log keeps moving.
    subprocess.run(["/usr/bin/true"])
    with log.open("rb") as f:
        f.seek(max(0, os.path.getsize(log) - 65536))
        tail = f.read().splitlines()
    last = next((m.group(1).decode() for line in reversed(tail) if (m := stamp.match(line))), "")
    if last >= start:
        break
    time.sleep(1)
else:
    sys.exit("Santa's log never caught up; refusing to collect a partial record")

by = defaultdict(list)
version = re.compile(r"\|policy_version=e12-on-([A-Za-z0-9_-]+)\|")
for raw in log.read_bytes().splitlines():
    line = raw.decode("utf-8", "replace")
    if "action=FILE_ACCESS" not in line or "|uid=502|" not in line:
        continue
    m = version.search(line)
    if m:
        by[m.group(1)].append(line)
written = 0
for run, lines in by.items():
    folder = d / "sanity" if run == "sanity" else d / "sessions" / run
    if folder.is_dir():
        (folder / "santa.log").write_text("\n".join(lines) + "\n")
        written += 1
denials = sum(1 for lines in by.values() for x in lines if "|decision=DENIED|" in x)
print(f"Santa file access events: {sum(len(v) for v in by.values())} ({denials} denials), for {written} runs")
EOF
