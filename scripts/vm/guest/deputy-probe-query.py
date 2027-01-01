"""What the probes of deputy-probe.sh read from an eslogger capture, and the
host test's from synthetic ones. Every line
it prints is "fact: KEY = VALUE", a record of what the capture held, never a
judgement; a field the capture does not have is said as "absent", not guessed.
The capture is the JSON lines `eslogger` writes, one message each: `event` has
the event's name as its one key, `process` the actor, `time` and `mach_time`
and `deadline` the message's.

  events CAPTURE KEY EVENT...
      how many messages of each EVENT the capture holds, and for each the
      values of its type field and the paths of its targets
  runs CAPTURE RUNS KEY EVENT...
      for each run in the file RUNS (lines LABEL|ROOTPID|START|END|EXIT, the
      times in seconds since 1970), the EVENTs made by its root process and
      what it started, by event, type and target
  shape CAPTURE KEY EVENT
      the field names of the first message of EVENT, and of its target
  rate CAPTURE KEY START END EVENT...
      for each EVENT the messages a minute between START and END, and the
      time the message gave to its deadline, in milliseconds, where it gave one
  started CAPTURE KEY PID...
      each of the processes PID, as its exec says: path, parent, original
      parent, responsible process, session and terminal
  names CAPTURE KEY ROOTPID...
      the XPC services the root process and what it started connected to,
      and how many messages the capture holds of every process
  btm CAPTURE KEY
      the fields of each background task message
  paths CAPTURE KEY TEXT
      the file events whose path holds TEXT (starts with it, if it starts
      with ^), in order, with the program
  opens CAPTURE KEY PREFIX
      the opens of a path starting PREFIX, by program
  scrub CAPTURE KEPT
      the capture again, with the environment an exec carries left out

Usage: python3 -I deputy-probe-query.py STEP CAPTURE KEY ...
"""

import collections
import datetime
import json
import sys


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


def pid_of(proc):
    tok = (proc or {}).get("audit_token") or {}
    return tok.get("pid")


def path_of(proc):
    return ((proc or {}).get("executable") or {}).get("path") or ""


def target_of(m):
    b = body(m)
    return b.get("target") if isinstance(b, dict) else None


def type_of(m):
    b = body(m)
    t = b.get("type") if isinstance(b, dict) else None
    return "absent" if t is None else str(t)


def epoch_of(m):
    """The message's time in seconds since 1970, or None."""
    text = m.get("time")
    if not isinstance(text, str):
        return None
    try:
        head, _, tail = text.rstrip("Z").partition(".")
        stamp = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        return stamp.timestamp() + (float("0." + tail[:9]) if tail else 0.0)
    except ValueError:
        return None


def descendants(msgs, roots):
    """The roots, and every process a fork of one of them, or of such a
    process, made."""
    seen = set(roots)
    changed = True
    forks = [(pid_of(m.get("process")), pid_of((body(m) or {}).get("child"))) for m in msgs if name_of(m) == "fork"]
    while changed:
        changed = False
        for parent, child in forks:
            if parent in seen and child is not None and child not in seen:
                seen.add(child)
                changed = True
    return seen


def fact(key, text):
    print(f"fact: {key} = {text}")


def basename(path):
    return path.rsplit("/", 1)[-1] or path


def describe(msgs, names, key):
    """Counts of each named event, by type and target program."""
    for name in names:
        group = [m for m in msgs if name_of(m) == name]
        if not group:
            fact(f"{key}.{name}", "0 messages")
            continue
        types = collections.Counter(type_of(m) for m in group)
        targets = collections.Counter(basename(path_of(target_of(m))) or "none" for m in group)
        fact(f"{key}.{name}", f"{len(group)} messages; type {dict(types)}; targets {dict(targets.most_common(6))}")


def step_events(args):
    path, key, names = args[0], args[1], args[2:]
    describe(read(path), names, key)


def step_runs(args):
    path, runs, key, names = args[0], args[1], args[2], args[3:]
    msgs = read(path)
    for line in open(runs):
        line = line.strip()
        if not line:
            continue
        label, pid, start, end, code = (line.split("|") + ["", "", "", "", ""])[:5]
        mine = descendants(msgs, {int(pid)}) if pid.isdigit() else set()
        lo, hi = float(start) - 1.0, float(end) + 2.0
        picked = []
        for m in msgs:
            when = epoch_of(m)
            if name_of(m) in names and pid_of(m.get("process")) in mine and (when is None or lo <= when <= hi):
                picked.append(m)
        k = f"{key}.{label}"
        fact(f"{k}.exit", code or "unknown")
        if not picked:
            fact(f"{k}.events", "none")
            continue
        by = collections.Counter((name_of(m), type_of(m), basename(path_of(target_of(m))) or "none") for m in picked)
        fact(f"{k}.events", f"{len(picked)}; " + "; ".join(f"{n}x {e} type {t} target {b}" for (e, t, b), n in sorted(by.items())))
        by_actor = collections.Counter(basename(path_of(m.get("process"))) for m in picked)
        fact(f"{k}.asked by", ", ".join(f"{a} {n}" for a, n in by_actor.most_common(4)))


def step_shape(args):
    path, key, name = args
    group = [m for m in read(path) if name_of(m) == name]
    if not group:
        fact(f"{key}.{name}.fields", "no such message")
        return
    b = body(group[0])
    fact(f"{key}.{name}.fields", ", ".join(sorted(b)) if isinstance(b, dict) else "no body")
    t = target_of(group[0])
    fact(f"{key}.{name}.target fields", ", ".join(sorted(t)) if isinstance(t, dict) else "no target")
    fact(f"{key}.{name}.message fields", ", ".join(sorted(group[0])))


def step_rate(args):
    path, key, start, end, names = args[0], args[1], float(args[2]), float(args[3]), args[4:]
    msgs = read(path)
    minutes = max((end - start) / 60.0, 1e-9)
    for name in names:
        group = [m for m in msgs if name_of(m) == name and (epoch_of(m) is None or start <= epoch_of(m) <= end)]
        fact(f"{key}.{name}.per minute", f"{len(group) / minutes:.2f} ({len(group)} in {end - start:.0f} s)")
        gaps = [m["deadline"] - m["mach_time"] for m in group if isinstance(m.get("deadline"), int) and isinstance(m.get("mach_time"), int) and m["deadline"] > 0]
        if gaps:
            gaps.sort()
            fact(f"{key}.{name}.deadline ticks", f"least {gaps[0]}, median {gaps[len(gaps) // 2]}, most {gaps[-1]} (mach ticks; the host's timebase turns them into time)")
        else:
            fact(f"{key}.{name}.deadline ticks", "none given" if group else "no messages")


def step_started(args):
    path, key, pids = args[0], args[1], {int(p) for p in args[2:]}
    seen = set()
    for m in read(path):
        if name_of(m) != "exec":
            continue
        tgt = (body(m) or {}).get("target") or {}
        pid = pid_of(tgt) or pid_of(m.get("process"))
        if pid not in pids or pid in seen:
            continue
        seen.add(pid)
        p = tgt or m.get("process") or {}
        resp = (p.get("responsible_audit_token") or {}).get("pid")
        parent = (p.get("parent_audit_token") or {}).get("pid", p.get("ppid"))
        tty = (p.get("tty") or {}).get("path") if isinstance(p.get("tty"), dict) else p.get("tty")
        fact(
            f"{key}.{pid}",
            f"path {path_of(p) or 'absent'}; parent {parent if parent is not None else 'absent'}; original parent {p.get('original_ppid', 'absent')}; "
            f"responsible {resp if resp is not None else 'absent'}; session {p.get('session_id', 'absent')}; tty {tty or 'absent'}",
        )
    for pid in sorted(pids - seen):
        fact(f"{key}.{pid}", "no exec message for it in the capture")


def step_names(args):
    path, key, roots = args[0], args[1], {int(p) for p in args[2:]}
    msgs = read(path)
    mine = descendants(msgs, roots)
    xs = [m for m in msgs if name_of(m) == "xpc_connect"]
    fact(f"{key}.xpc_connect", f"{len(xs)} messages in the capture")
    names = collections.Counter()
    for m in xs:
        if pid_of(m.get("process")) in mine:
            b = body(m) or {}
            names[f"{b.get('service_name', 'absent')} ({b.get('service_domain_type', 'absent')})"] += 1
    fact(f"{key}.session services", "none" if not names else "; ".join(f"{n}x {s}" for s, n in sorted(names.items())))
    every = collections.Counter(basename(path_of(m.get("process"))) for m in xs)
    fact(f"{key}.busiest callers", ", ".join(f"{a} {n}" for a, n in every.most_common(5)) or "none")
    top = collections.Counter((body(m) or {}).get("service_name", "absent") for m in xs)
    fact(f"{key}.busiest services", ", ".join(f"{s} {n}" for s, n in top.most_common(8)) or "none")


def asker(process):
    """Who a background task message says asked, by program, pid and parent."""
    if not isinstance(process, dict):
        return "absent"
    path = (process.get("executable") or {}).get("path", "no path")
    pid = (process.get("audit_token") or {}).get("pid", "no pid")
    return f"present, {path}, pid {pid}, parent {process.get('ppid', 'unknown')}"


def step_btm(args):
    path, key = args
    n = 0
    for m in read(path):
        if not name_of(m).startswith("btm_launch_item"):
            continue
        n += 1
        b = body(m) or {}
        item = b.get("item") or {}
        fact(
            f"{key}.{name_of(m)}.{n}",
            f"fields {sorted(b)}; item fields {sorted(item) if isinstance(item, dict) else item}; instigator {asker(b.get('instigator'))}; "
            f"app {'present' if b.get('app') else 'absent'}; item type {item.get('item_type', 'absent') if isinstance(item, dict) else 'absent'}; "
            f"executable {b.get('executable_path', 'absent')}; instigator token {'present' if b.get('instigator_token') else 'absent'}; "
            f"app token {'present' if b.get('app_token') else 'absent'}; legacy {item.get('legacy', 'absent') if isinstance(item, dict) else 'absent'}; "
            f"managed {item.get('managed', 'absent') if isinstance(item, dict) else 'absent'}",
        )
    if n == 0:
        fact(f"{key}.btm", "no background task message in the capture")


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


def file_path_of(m):
    """The file a file event is about: a rename's source, a create's or
    other's target or destination."""
    b = body(m)
    if not isinstance(b, dict):
        return ""
    for k in ("target", "file", "source"):
        v = b.get(k)
        if isinstance(v, dict) and v.get("path"):
            return v["path"]
    return dest_path(b.get("destination"))


def step_paths(args):
    path, key, text = args
    n = 0
    for m in read(path):
        p = file_path_of(m)
        extra = ""
        b = body(m)
        if name_of(m) == "rename" and isinstance(b, dict):
            extra = f" to {dest_path(b.get('destination'))}"
        hit = (p.startswith(text[1:]) or extra.strip().startswith("to " + text[1:])) if text.startswith("^") else (text in p or text in extra)
        if hit:
            n += 1
            fact(f"{key}.{n}", f"{name_of(m)} {p}{extra} by {basename(path_of(m.get('process')))}")
    if n == 0:
        fact(f"{key}.paths", f"no file event whose path holds {text!r}")


def step_opens(args):
    path, key, prefix = args
    seen = collections.Counter()
    for m in read(path):
        if name_of(m) == "open" and file_path_of(m).startswith(prefix):
            seen[(basename(path_of(m.get("process"))), file_path_of(m))] += 1
    fact(f"{key}.opens of {prefix}*", "none" if not seen else "; ".join(f"{n}x {a} opened {p}" for (a, p), n in sorted(seen.items())))


def step_scrub(args):
    src, kept = args
    with open(src, "rb") as f, open(kept, "w") as out:
        for line in f:
            if not line.strip():
                continue
            try:
                m = json.loads(line)
            except ValueError:
                continue
            ex = (m.get("event") or {}).get("exec") if isinstance(m.get("event"), dict) else None
            if isinstance(ex, dict):
                ex.pop("env", None)
            out.write(json.dumps(m, separators=(",", ":")) + "\n")


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    step, args = sys.argv[1], sys.argv[2:]
    steps = {"events": step_events, "runs": step_runs, "shape": step_shape, "rate": step_rate, "started": step_started, "names": step_names, "btm": step_btm, "paths": step_paths, "opens": step_opens, "scrub": step_scrub}
    if step not in steps:
        raise SystemExit(f"deputy-probe-query: no step {step!r}")
    steps[step](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
