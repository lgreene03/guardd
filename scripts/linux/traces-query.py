#!/usr/bin/env python3
"""Counts the records of a decision log that say what a check looks for.

usage: traces-query.py LOG FROM [KEY=VALUE ...]

LOG is guardd-linux's decision log, one JSON record a line; FROM is the number
of lines the check had read before the step it asks about, so that only later
records count. Each KEY=VALUE must hold of a record for it to count:

  rule    the rule that decided it, as the log writes it
  event   the event, as the log writes it: auth_open, auth_unlink or auth_rename
  would   what the rule would do: deny or log
  sent    what was answered: deny or allow
  path    the file the record names, whole
  inside  the file the record names lies below this folder

Prints the count and exits 0 when it is not zero, 1 when it is zero, 2 for a
wrong use. A line that is not a record is skipped, never counted.
"""
import json
import sys


def holds(rec, key, want):
    target = rec.get("target") or {}
    if key == "rule":
        return rec.get("rule") == want
    if key == "event":
        return rec.get("event") == want
    if key == "would":
        return rec.get("would") == want
    if key == "sent":
        return rec.get("sent") == want
    if key == "path":
        return target.get("type") == "file" and target.get("path") == want
    if key == "inside":
        path = target.get("path") if target.get("type") == "file" else None
        return isinstance(path, str) and path.startswith(want.rstrip("/") + "/")
    raise ValueError(key)


def count(lines, skip, filters):
    n = 0
    for line in lines[skip:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if all(holds(rec, k, v) for k, v in filters):
            n += 1
    return n


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        skip = int(argv[2])
        filters = [tuple(a.split("=", 1)) for a in argv[3:]]
        if any(len(f) != 2 for f in filters):
            raise ValueError("a filter is KEY=VALUE")
        with open(argv[1], encoding="utf-8", errors="replace") as log:
            lines = log.read().splitlines()
        n = count(lines, skip, filters)
    except (OSError, ValueError) as e:
        print("traces-query: %s" % e, file=sys.stderr)
        return 2
    print(n)
    return 0 if n else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
