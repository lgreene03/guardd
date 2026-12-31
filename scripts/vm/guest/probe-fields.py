"""What the probes of input-probe.sh, volume-probe.sh and system-settings-probe.sh
read from an eslogger capture beside what deputy-probe-query.py reads: the
fields of events whose shape is not known beforehand. Every line it prints is
"fact: KEY = VALUE", a record of what the capture held, never a judgement; a
field the capture does not have is said as "absent", not guessed. The capture
is the JSON lines `eslogger` writes, one message each: `event` has the event's
name as its one key, `process` the actor.

  flat CAPTURE KEY EVENT [N]
      the first N messages of EVENT (3 unless given), each with every field
      of its body as PATH=VALUE, a dotted path, long values cut
  fields CAPTURE KEY EVENT PATH...
      for each dotted PATH in the body of EVENT's messages, its distinct
      values and how many messages had each
  by CAPTURE KEY EVENT PATH
      the same, by the program that made the message
  writes CAPTURE KEY PREFIX
      the opens of a path starting PREFIX, by program, and whether each was
      for writing (the open's flag holds FWRITE), and every other file event
      on such a path

Usage: python3 -I probe-fields.py STEP CAPTURE KEY ...
"""

import collections
import json
import sys

FWRITE = 0x2
CUT = 160


def read(path):
    out = []
    with open(path, "rb") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def name_of(m):
    ev = m.get("event")
    return next(iter(ev)) if isinstance(ev, dict) and ev else ""


def body(m):
    ev = m.get("event")
    return ev.get(name_of(m)) if isinstance(ev, dict) and name_of(m) else None


def program(m):
    path = ((m.get("process") or {}).get("executable") or {}).get("path") or ""
    return path.rsplit("/", 1)[-1] or "unknown"


def fact(key, text):
    print(f"fact: {key} = {text}")


def dig(value, path):
    """The value at a dotted path, or None."""
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def leaves(value, prefix=""):
    """Every leaf of a body as (dotted path, text), in order."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(value, list):
        for i, v in enumerate(value[:8]):
            yield from leaves(v, f"{prefix}[{i}]")
    else:
        text = str(value)
        yield prefix, text if len(text) <= CUT else text[:CUT] + "..."


def step_flat(args):
    path, key, name = args[0], args[1], args[2]
    n = int(args[3]) if len(args) > 3 else 3
    group = [m for m in read(path) if name_of(m) == name]
    fact(f"{key}.{name}.messages", str(len(group)))
    for i, m in enumerate(group[:n], 1):
        b = body(m)
        what = "; ".join(f"{p}={v}" for p, v in leaves(b)) if b is not None else "no body"
        fact(f"{key}.{name}.{i}", f"by {program(m)}: {what}")


def show(counter):
    return "; ".join(f"{v} x {n}" for v, n in counter.most_common(12))


def step_fields(args):
    path, key, name, paths = args[0], args[1], args[2], args[3:]
    group = [m for m in read(path) if name_of(m) == name]
    for p in paths:
        seen = collections.Counter()
        for m in group:
            v = dig(body(m), p)
            seen["absent" if v is None else str(v)] += 1
        fact(f"{key}.{name}.{p}", show(seen) if seen else "no messages")


def step_by(args):
    path, key, name, p = args
    group = [m for m in read(path) if name_of(m) == name]
    seen = collections.Counter()
    for m in group:
        v = dig(body(m), p)
        seen[(program(m), "absent" if v is None else str(v))] += 1
    fact(f"{key}.{name}.{p} by program", "; ".join(f"{n} x {a}: {v}" for (a, v), n in seen.most_common(12)) if seen else "no messages")


def dest_path(d):
    """The path a destination names: an existing file's, or a new one's
    folder and name."""
    if not isinstance(d, dict):
        return ""
    ef = d.get("existing_file")
    if isinstance(ef, dict):
        return ef.get("path", "")
    new = d.get("new_path")
    if isinstance(new, dict):
        folder = (new.get("dir") or {}).get("path", "")
        return f"{folder}/{new.get('filename', '')}".replace("//", "/")
    return d.get("path", "")


def file_of(m):
    b = body(m)
    if not isinstance(b, dict):
        return ""
    for k in ("file", "target", "source"):
        v = b.get(k)
        if isinstance(v, dict) and v.get("path"):
            return v["path"]
    return dest_path(b.get("destination"))


def step_writes(args):
    path, key, prefix = args
    opens = collections.Counter()
    others = collections.Counter()
    for m in read(path):
        p = file_of(m)
        if not p.startswith(prefix):
            continue
        if name_of(m) == "open":
            flag = (body(m) or {}).get("fflag")
            for_writing = isinstance(flag, int) and flag & FWRITE != 0
            opens[(program(m), p, "for writing" if for_writing else "not for writing")] += 1
        else:
            others[(name_of(m), program(m), p)] += 1
    fact(f"{key}.opens of {prefix}*", "none" if not opens else "; ".join(f"{n} x {a} opened {p} {w}" for (a, p, w), n in sorted(opens.items())))
    fact(f"{key}.other events on {prefix}*", "none" if not others else "; ".join(f"{n} x {e} by {a} on {p}" for (e, a, p), n in sorted(others.items())))


def main():
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    step, args = sys.argv[1], sys.argv[2:]
    steps = {"flat": step_flat, "fields": step_fields, "by": step_by, "writes": step_writes}
    if step not in steps:
        raise SystemExit(f"probe-fields: no step {step!r}")
    steps[step](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
