"""Count a guardd decision log by kind of record, by bytes. Usage: python3 -I count-log.py LOG

Its last line counts the records with no decision in them (no rule, no
refusal, no guard, no pause or exception given or ended) that are not a session's start either, which a log
kept at guardd's default level, decisions (record::LogLevel), never holds."""
import collections
import json
import sys

by_kind = collections.Counter()
bytes_kind = collections.Counter()
by_actor = collections.Counter()
bytes_actor = collections.Counter()
by_target = collections.Counter()
fields = collections.Counter()
total = 0
n = 0
no_decision = 0
first = last = None
with open(sys.argv[1], "rb") as f:
    for raw in f:
        if not raw.strip():
            continue
        r = json.loads(raw)
        size = len(raw)
        total += size
        n += 1
        first = first or r.get("ts")
        last = r.get("ts")
        kind = (
            r.get("event"),
            r.get("sent"),
            "rule" if r.get("rule") else "no-rule",
            "agent" if r.get("agent") else "no-agent",
        )
        by_kind[kind] += 1
        bytes_kind[kind] += size
        root = (r.get("agent") or {}).get("root_token")
        starts = root is not None and r.get("event") in ("auth_exec", "notify_exec") and (r.get("target") or {}).get("token") == root
        if not (starts or r.get("rule") or r.get("sent") == "deny" or r.get("would") == "deny" or r.get("guard") or r.get("event") == "notify_guard_change"):
            no_decision += 1
        actor = (r.get("actor") or {}).get("path", "?")
        by_actor[actor] += 1
        bytes_actor[actor] += size
        t = r.get("target") or {}
        tp = t.get("path") or t.get("source") or (t.get("process") or {}).get("path") or "?"
        if r.get("event") == "auth_open":
            by_target[tp.rsplit("/", 1)[0]] += 1
        for k, v in r.items():
            fields[k] += len(json.dumps(v))

print(f"{n} records, {total / 1e6:.1f} MB, {total / max(n, 1):.0f} bytes each on average, {first} to {last}")
print("\nby kind (event, sent, rule?, agent?): records, MB, share of bytes")
for k, c in by_kind.most_common(20):
    print(f"  {c:8d} {bytes_kind[k] / 1e6:7.1f} MB {100 * bytes_kind[k] / total:5.1f}%  {k}")
print("\nby actor: records, MB")
for a, c in by_actor.most_common(15):
    print(f"  {c:8d} {bytes_actor[a] / 1e6:7.1f} MB  {a}")
print("\nopens by target folder")
for a, c in by_target.most_common(15):
    print(f"  {c:8d}  {a}")
print("\nbytes by field, across all records")
ft = sum(fields.values())
for k, c in fields.most_common(12):
    print(f"  {100 * c / ft:5.1f}%  {k}")
print(f"\nrecords with no decision in them (a decisions-only log holds none): {no_decision}")
