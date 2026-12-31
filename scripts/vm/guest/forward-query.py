#!/usr/bin/python3 -I
"""Reads back what guardd forwarded to the unified log, for
scripts/vm/guest/forward.sh. Runs inside the guest.

Each mode prints one line per check, holding NOT or FAILED when a check
fails, and exits 1 then. The inputs:

  COLLECTOR  log show --style ndjson, with the predicate a collector is
             given: subsystem, category and both image paths
  ALL        the same, with the subsystem and category alone
  HISTORY    a copy of guardd's block history, /Library/Logs/Guard/blocks.jsonl
  MARK       the history's last seq before the step, so the step's blocks
             are those above it

Modes:
  open NAMES             in the session: open each path in the JSON list
                         NAMES, and say whether it was refused
  names NAMES            write the two odd names, one with a quotation mark,
                         a backslash, a line break and a right-to-left
                         override, one longer than a line keeps, to NAMES
  off COLLECTOR ALL HISTORY MARK STARTS
                         the step made blocks, and no line from guardd's
                         path holds one of them; STARTS start lines so far
  start COLLECTOR STARTS RUN VERSION
                         STARTS start lines from guardd, the last naming RUN
                         and VERSION
  blocks COLLECTOR HISTORY MARK [NAMES]
                         each block above MARK has its line, whole, with the
                         history's values, cut as documented; with NAMES,
                         each of those paths is among them
  rate COLLECTOR HISTORY MARK
                         every block above MARK is either forwarded or
                         counted in a suppressed line, never both, and some
                         were held back
  impostor COLLECTOR ALL PATH TOKEN
                         a line PATH logged under Guard's subsystem shows
                         PATH as its sender, and the collector's predicate
                         leaves it out
"""

import json
import sys

# The paths the installer puts guardd at: bin before slots, and in each slot's
# bundle.
GUARDD = {"/Library/Application Support/Guard/" + p for p in ("bin/guardd", *("slots/%s/guardd.app/Contents/MacOS/guardd" % s for s in "ab"))}
KEYS = ["schema", "seq", "ts", "rule", "outcome", "event", "kind", "session", "program", "file", "alias_of"]
PATH_BYTES = 160
LINE_BYTES = 900
# Written as escapes, never as themselves:
# a sample of the characters the check's names use.
NEVER_RAW = ["‮", "⁦", "​"]

failed = False


def say(ok, text):
    global failed
    if not ok:
        failed = True
    print(text)


def events(path):
    """The events of a log show --style ndjson file that carry a message."""
    out = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if isinstance(e, dict) and "eventMessage" in e:
                out.append(e)
    return out


def from_guardd(e):
    return e.get("processImagePath") in GUARDD and e.get("senderImagePath") in GUARDD


def history(path, mark):
    out = {}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            try:
                b = json.loads(raw)
            except ValueError:
                continue
            if b.get("seq", 0) > mark:
                out[b["seq"]] = b
    return out


def parsed(e):
    """The line as JSON, the pairs in their order, or None."""
    try:
        pairs = json.loads(e["eventMessage"], object_pairs_hook=lambda p: p)
    except ValueError:
        return None
    return pairs if isinstance(pairs, list) else None


def block_lines(evs, mark):
    out = {}
    for e in evs:
        pairs = parsed(e)
        if pairs is None:
            continue
        d = dict(pairs)
        if "seq" in d and "note" not in d and d["seq"] > mark:
            out.setdefault(d["seq"], []).append((e, pairs))
    return out


def notes(evs, note):
    out = []
    for e in evs:
        pairs = parsed(e)
        if pairs is not None and dict(pairs).get("note") == note:
            out.append(dict(pairs))
    return out


def written(value):
    """A value as the line writes it, escaped, without its quotation marks."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


def cut_ok(full, got):
    """got is full cut to PATH_BYTES as written, its start and end kept."""
    if len(written(full).encode()) <= PATH_BYTES:
        return got == full
    if len(written(got).encode()) > PATH_BYTES or got.count("…") != 1:
        return False
    head, tail = got.split("…")
    return bool(head) and bool(tail) and full.startswith(head) and full.endswith(tail)


def mode_open(names_path):
    with open(names_path, encoding="utf-8") as f:
        names = json.load(f)
    for n in names:
        try:
            with open(n, "rb") as f:
                f.read(1)
            print("open: READ " + json.dumps(n))
        except PermissionError:
            print("open: refused " + json.dumps(n))
        except OSError as err:
            print("open: other error %s for %s" % (err.errno, json.dumps(n)))


def mode_names(names_path, home):
    odd = home + "/.ssh/id_fwd\"quote\\back\nnext‮end⁦x​y"
    long = home + "/.ssh/id_" + "k" * 200 + "_end"
    with open(names_path, "w", encoding="utf-8") as f:
        json.dump([odd, long], f)
    print(names_path)


def mode_off(collector, all_path, hist_path, mark, starts):
    hist = history(hist_path, mark)
    say(len(hist) > 0, "off: the step made %d blocks%s" % (len(hist), "" if hist else ", NOT any"))
    ours = block_lines([e for e in events(all_path) if from_guardd(e)], mark)
    say(not ours, "off: lines from guardd for them: %d%s" % (len(ours), "" if not ours else ", NOT none"))
    got = len([e for e in events(collector) if from_guardd(e) and (dict(parsed(e) or []).get("note") == "forwarding_started")])
    say(got == starts, "off: start lines from guardd so far: %d, %s %d" % (got, "as expected," if got == starts else "NOT the expected", starts))


def mode_start(collector, starts, run, version):
    evs = events(collector)
    lines = notes(evs, "forwarding_started")
    say(len(lines) == starts, "start: %d forwarding_started lines from guardd, %s %d" % (len(lines), "as expected," if len(lines) == starts else "NOT the expected", starts))
    if lines:
        last = lines[-1]
        ok = last.get("run") == run and last.get("version") == version and last.get("schema") == 1 and "seq" not in last
        say(ok, "start: the last names run %s and version %s%s" % (last.get("run"), last.get("version"), "" if ok else ", NOT run %s and version %s" % (run, version)))
        runs = [x.get("run") for x in lines]
        say(len(set(runs)) == len(runs), "start: each start line names a run of its own%s" % ("" if len(set(runs)) == len(runs) else ", NOT: %s" % runs))


def mode_blocks(collector, hist_path, mark, names_path=None):
    evs = events(collector)
    strangers = [e for e in evs if not from_guardd(e)]
    say(not strangers, "blocks: every line the collector's predicate selects has guardd's path as process and sender%s" % ("" if not strangers else ", NOT %d" % len(strangers)))
    hist = history(hist_path, mark)
    lines = block_lines(evs, mark)
    say(bool(hist), "blocks: the step made %d blocks" % len(hist))
    seqs = sorted(hist)
    contiguous = seqs == list(range(mark + 1, mark + 1 + len(seqs)))
    say(contiguous, "blocks: the history's numbers carry on from %d%s" % (mark, "" if contiguous else ", NOT: %s" % seqs[:5]))
    bad = []
    for seq in seqs:
        b = hist[seq]
        got = lines.get(seq, [])
        if len(got) != 1:
            bad.append("seq %d: %d lines" % (seq, len(got)))
            continue
        e, pairs = got[0]
        msg = e["eventMessage"]
        keys = [k for k, _ in pairs]
        want = [k for k in KEYS if k != "alias_of" or b.get("alias_of") is not None]
        d = dict(pairs)
        problems = []
        if keys != want:
            problems.append("keys %s" % keys)
        if d.get("schema") != 1:
            problems.append("schema")
        for key, hkey in [("ts", "ts"), ("rule", "rule"), ("outcome", "outcome"), ("event", "event"), ("kind", "kind"), ("session", "session")]:
            if d.get(key) != b.get(hkey):
                problems.append("%s %r, history %r" % (key, d.get(key), b.get(hkey)))
        for key, hkey in [("program", "process"), ("file", "file"), ("alias_of", "alias_of")]:
            if b.get(hkey) is None and key not in d:
                continue
            if not cut_ok(b.get(hkey) or "", d.get(key) or ""):
                problems.append("%s not the history's, cut as documented" % key)
        if "\n" in msg or any(c in msg for c in NEVER_RAW) or any(ord(c) < 0x20 for c in msg):
            problems.append("a raw control or invisible character")
        if len(msg.encode()) > LINE_BYTES:
            problems.append("%d bytes" % len(msg.encode()))
        if problems:
            bad.append("seq %d: %s" % (seq, "; ".join(problems)))
    say(not bad, "blocks: each of the %d has one line from guardd, whole, its values the history's%s" % (len(seqs), "" if not bad else ", NOT: " + " | ".join(bad[:5])))
    if names_path:
        with open(names_path, encoding="utf-8") as f:
            names = json.load(f)
        files = {hist[s]["file"]: s for s in seqs}
        for n in names:
            seq = files.get(n)
            label = json.dumps(n)[:60]
            if seq is None:
                say(False, "names: NOT in the history: %s" % label)
                continue
            d = dict(lines[seq][0][1]) if lines.get(seq) else {}
            msg = lines[seq][0][0]["eventMessage"] if lines.get(seq) else ""
            if len(written(n).encode()) > PATH_BYTES:
                ok = cut_ok(n, d.get("file", ""))
                say(ok, "names: the long path (%d bytes) is cut to %d, keeping its start and end: %s%s" % (len(n.encode()), len(written(d.get("file", "")).encode()), d.get("file", "")[:40] + "...", "" if ok else " NOT"))
            else:
                ok = d.get("file") == n and "\\n" in msg and "\\u202e" in msg.lower() and '\\"' in msg and "\\\\" in msg
                say(ok, "names: the odd name reads back whole, its quotation mark, backslash, line break and invisible characters escaped%s" % ("" if ok else ", NOT: %s" % msg[:200]))


def mode_rate(collector, hist_path, mark):
    evs = events(collector)
    hist = history(hist_path, mark)
    sent = set(block_lines(evs, mark))
    held = set()
    counted = 0
    sound = True
    for s in notes(evs, "suppressed"):
        first, last, count = s.get("first_seq", 0), s.get("last_seq", 0), s.get("count", 0)
        if last <= mark:
            continue
        span = set(range(first, last + 1))
        if count != len(span) or span & held:
            sound = False
        held |= span
        counted += count
    say(sound, "rate: each suppressed line's count is its run of numbers, no run counted twice")
    say(counted > 0, "rate: %d blocks held back by the rate limit%s" % (counted, "" if counted else ", NOT any"))
    both = sent & held
    say(not both, "rate: no block both forwarded and held back%s" % ("" if not both else ", NOT %d" % len(both)))
    want = set(hist)
    missing = want - sent - held
    extra = (sent | held) - want
    say(not missing and not extra, "rate: of %d blocks, %d forwarded and %d held back, each accounted for%s" % (len(want), len(sent & want), len(held & want), "" if not missing and not extra else ", NOT: %d unaccounted, %d not in the history" % (len(missing), len(extra))))
    say(len(sent & want) >= 90, "rate: at least the burst went through (%d)" % len(sent & want))


def mode_impostor(collector, all_path, path, token):
    mine = [e for e in events(all_path) if token in e["eventMessage"]]
    ok = bool(mine) and all(e.get("processImagePath") == path and e.get("senderImagePath") == path for e in mine)
    say(ok, "impostor: its line is in the log under local.guard and blocks, with its own path as process and sender%s" % ("" if ok else ", NOT: %s" % [(e.get("processImagePath"), e.get("senderImagePath")) for e in mine]))
    leaked = [e for e in events(collector) if token in e["eventMessage"]]
    say(not leaked, "impostor: the collector's predicate leaves it out%s" % ("" if not leaked else ", NOT"))


def main(argv):
    mode = argv[1]
    if mode == "open":
        mode_open(argv[2])
    elif mode == "names":
        mode_names(argv[2], argv[3])
    elif mode == "off":
        mode_off(argv[2], argv[3], argv[4], int(argv[5]), int(argv[6]))
    elif mode == "start":
        mode_start(argv[2], int(argv[3]), argv[4], argv[5])
    elif mode == "blocks":
        mode_blocks(argv[2], argv[3], int(argv[4]), argv[5] if len(argv) > 5 else None)
    elif mode == "rate":
        mode_rate(argv[2], argv[3], int(argv[4]))
    elif mode == "impostor":
        mode_impostor(argv[2], argv[3], argv[4], argv[5])
    else:
        print("unknown mode %s" % mode, file=sys.stderr)
        return 2
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
