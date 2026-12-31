"""The questions reach.sh puts to guardd's decision log, and the host test's
(scripts/vm/test-reach-check.sh) to synthetic ones. Run as root, since the log
is root's. Each step reads the records after line MARK and prints one line,
"pass: NAME: ...", "FAIL: NAME: ..." or "note: NAME: ...", and exits 1 on a
FAIL.

  expect LOG MARK NAME COUNT [KEY=VALUE ...]
      the records after MARK that match every KEY=VALUE number COUNT: N,
      >=N, <=N or A..B
  tally LOG MARK NAME [KEY=VALUE ...]
      how many records match, and how they divide by event, route, verdict
      and program; never a FAIL
  number LOG MARK NAME [KEY=VALUE ...]
      only how many records match, as a number alone
  actors LOG MARK NAME [KEY=VALUE ...]
      only the paths of the programs that made the matching records, one a
      line, each once
  maxasked LOG MARK NAME [KEY=VALUE ...]
      only the most processes any matching record says it asked about, as a
      number alone, 0 where none says

The keys, which all must hold of a record: rule (R-033 unless any), event,
route (the first of args), asked (the second of args, as A..B, N, or none),
nargs (how many arguments the record has: 4 for a burst that names two
examples),
sent, would, mode, kind (the session's), agent (none or some), session,
actor and target (the program's path ends so), actorpid, targetpid, tripped
(yes or no: the record says it tripped the probing tripwire), action (what
the trip did).

Usage: python3 -I reach-query.py STEP LOG MARK NAME ...
"""

import collections
import json
import sys

RULE = "R-033"


def read(log, mark):
    out = []
    with open(log, "rb") as f:
        for n, line in enumerate(f, 1):
            if n <= mark or not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def parse_range(text, what):
    if text.startswith(">="):
        return (int(text[2:]), None)
    if text.startswith("<="):
        return (0, int(text[2:]))
    if ".." in text:
        lo, hi = text.split("..", 1)
        return (int(lo), int(hi))
    if text.lstrip("-").isdigit():
        return (int(text), int(text))
    raise SystemExit(f"reach-query: {what} must be N, >=N, <=N or A..B, not {text!r}")


def in_range(value, rng):
    lo, hi = rng
    return value >= lo and (hi is None or value <= hi)


def target_path(r):
    t = r.get("target") or {}
    proc = t.get("process") or {}
    return proc.get("path") or t.get("path") or ""


def target_pid(r):
    return ((r.get("target") or {}).get("process") or {}).get("pid")


def trips(r):
    return r.get("tripwire") or []


def matches(r, want):
    rule = want.get("rule", RULE)
    if rule != "any" and r.get("rule") != rule:
        return False
    agent = r.get("agent")
    args = r.get("args") or []
    checks = {
        "event": lambda v: r.get("event") == v,
        "route": lambda v: bool(args) and args[0] == v,
        "nargs": lambda v: len(args) == int(v),
        "sent": lambda v: r.get("sent") == v,
        "would": lambda v: r.get("would") == v,
        "mode": lambda v: r.get("mode") == v,
        "kind": lambda v: bool(agent) and agent.get("kind") == v,
        "session": lambda v: bool(agent) and agent.get("session") == v,
        "agent": lambda v: (agent is None) == (v == "none"),
        "actor": lambda v: (r.get("actor") or {}).get("path", "").endswith(v),
        "target": lambda v: target_path(r).endswith(v),
        "actorpid": lambda v: (r.get("actor") or {}).get("pid") == int(v),
        "targetpid": lambda v: target_pid(r) == int(v),
        "tripped": lambda v: bool(trips(r)) == (v == "yes"),
        "action": lambda v: any(t.get("action") == v for t in trips(r)),
    }
    for key, value in want.items():
        if key == "rule":
            continue
        if key == "asked":
            if value == "none":
                if len(args) >= 2:
                    return False
            else:
                if len(args) < 2 or not args[1].isdigit() or not in_range(int(args[1]), parse_range(value, "asked")):
                    return False
            continue
        if key not in checks:
            raise SystemExit(f"reach-query: no key {key!r}")
        if not checks[key](value):
            return False
    return True


def filters(items):
    want = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"reach-query: {item!r} is not KEY=VALUE")
        k, v = item.split("=", 1)
        want[k] = v
    return want


def basename(path):
    return path.rsplit("/", 1)[-1] or path


def shape(r):
    agent = r.get("agent") or {}
    args = r.get("args") or []
    route = args[0] if args else "-"
    asked = f" x{args[1]}" if len(args) > 1 else ""
    return f"{r.get('event')} {route}{asked} {r.get('would')}/{r.get('sent')} {agent.get('kind', 'no session')} {basename((r.get('actor') or {}).get('path', ''))}"


def divide(recs, limit=6):
    counts = collections.Counter(shape(r) for r in recs)
    shown = ", ".join(f"{n} {s}" for s, n in counts.most_common(limit))
    more = len(counts) - limit
    return shown + (f", and {more} more kinds" if more > 0 else "") if counts else "none"


def main():
    if len(sys.argv) < 5:
        raise SystemExit(__doc__)
    step, log, mark, name = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    rest = sys.argv[5:]
    recs = read(log, mark)
    if step == "expect":
        count, items = rest[0], rest[1:]
        want = filters(items)
        rng = parse_range(count, "COUNT")
        hits = [r for r in recs if matches(r, want)]
        if in_range(len(hits), rng):
            trip = ""
            tripped = [t for r in hits for t in trips(r)]
            if tripped:
                t = tripped[-1]
                trip = f"; the last tripped the tripwire: {t.get('action')}, {t.get('count')} of {t.get('threshold')}"
            print(f"pass: {name}: {len(hits)} record(s) ({count} wanted): {divide(hits)}{trip}")
            return 0
        every = [r for r in recs if r.get("rule") == RULE]
        print(f"FAIL: {name}: {len(hits)} record(s) matching {' '.join(items) or 'any'}, {count} wanted; the {len(every)} R-033 record(s) since the mark: {divide(every)}")
        return 1
    if step == "number":
        print(len([r for r in recs if matches(r, filters(rest))]))
        return 0
    if step == "actors":
        seen = []
        for r in recs:
            path = (r.get("actor") or {}).get("path", "")
            if matches(r, filters(rest)) and path and path not in seen:
                seen.append(path)
        print("\n".join(seen))
        return 0
    if step == "maxasked":
        hits = [r for r in recs if matches(r, filters(rest))]
        asked = [int(r["args"][1]) for r in hits if len(r.get("args") or []) >= 2 and str(r["args"][1]).isdigit()]
        print(max(asked) if asked else 0)
        return 0
    if step == "tally":
        want = filters(rest)
        hits = [r for r in recs if matches(r, want)]
        print(f"note: {name}: {len(hits)} record(s): {divide(hits)}")
        return 0
    raise SystemExit(f"reach-query: no step {step!r}")


if __name__ == "__main__":
    sys.exit(main())
