"""How often the sessions of scripts/vm/realwork-suite.sh were refused, for the probing tripwire's
threshold.

Usage: python3 -I scripts/tripwire-measure.py RESULTS

Reads each RESULTS/release-*/realwork and RESULTS/realwork-* folder's, or in an older
record goal2's, decision
log, guardd.jsonl.gz, and its runs.jsonl. Each refusal of a session, a
record whose `would` is `deny`, is charged to its outermost session known
from its tag, and the session is matched to the corpus run whose times hold
its first refusal or told line. For each class and actor it prints how many
sessions were refused how many times, raw, and how many different things,
by rule, program and target, as the tripwire counts them, over the whole
session, which is the day's count for a session shorter than a day; the
most refusals under one rule within one second, against
the BPF programs' record budget of 32 a second; and the longest
session, from its first refusal or told line to its last.
"""

import glob
import gzip
import json
import os
import sys
from collections import defaultdict
from datetime import datetime

# How far past a run's recorded end its session's lines may come.
SLACK_S = 0.5


def stamp(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def runs_of(path):
    runs = []
    with open(path) as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "start" in r and "end" in r:
                runs.append((stamp(r["start"]), stamp(r["end"]) + SLACK_S, r))
    return runs


def sessions_of(path):
    """Each outermost session's refusals and told lines, from a log."""
    refused = defaultdict(list)
    told = defaultdict(list)
    with gzip.open(path, "rt", errors="replace") as fh:
        for line in fh:
            if '"agent":{' not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            agent = rec.get("agent") or {}
            outer = agent.get("outer") or {}
            key = outer.get("session") or agent.get("session")
            if not key:
                continue
            at = stamp(rec["ts"])
            if rec.get("would") == "deny":
                target = json.dumps(rec.get("target"), sort_keys=True)
                program = (rec.get("actor") or {}).get("path")
                refused[key].append((at, rec.get("rule"), program, target))
            elif rec.get("would") == "log" and rec.get("rule"):
                told[key].append(at)
    return refused, told


def main(root):
    folders = sorted(f for name in ("realwork", "goal2") for p in (("release-*", name), (name + "-*",)) for f in glob.glob(os.path.join(root, *p)))
    raw = defaultdict(lambda: defaultdict(int))
    different = defaultdict(lambda: defaultdict(int))
    peak = defaultdict(int)
    longest = defaultdict(float)
    total = 0
    used = 0
    for folder in folders:
        log = os.path.join(folder, "guardd.jsonl.gz")
        runs_path = os.path.join(folder, "runs.jsonl")
        if not (os.path.exists(log) and os.path.exists(runs_path)):
            continue
        used += 1
        runs = runs_of(runs_path)
        refused, told = sessions_of(log)
        for key in set(refused) | set(told):
            lines = refused.get(key, [])
            first = min([r[0] for r in lines] + told.get(key, []))
            cls = "unmatched"
            for start, end, run in runs:
                if start - 0.2 <= first <= end:
                    cls = "%s/%s" % (run.get("class", "?"), run.get("actor", "?"))
                    break
            raw[cls][len(lines)] += 1
            different[cls][len(set(r[1:] for r in lines))] += 1
            per_second = defaultdict(int)
            for at, rule, _, _ in lines:
                per_second[(rule, int(at))] += 1
            peak[cls] = max([peak[cls]] + list(per_second.values()))
            times = [r[0] for r in lines] + told.get(key, [])
            longest[cls] = max(longest[cls], max(times) - min(times))
            total += 1
    print("folders read: %d of %d; sessions with a refusal or a told line: %d" % (used, len(folders), total))
    for cls in sorted(raw):
        n = sum(raw[cls].values())
        print("%s: %d sessions; refusals each, raw %s; different %s; most under one rule in a second %d; longest %.0f s" % (cls, n, dict(sorted(raw[cls].items())), dict(sorted(different[cls].items())), peak[cls], longest[cls]))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: tripwire-measure.py RESULTS")
    main(sys.argv[1])
