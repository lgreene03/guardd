#!/usr/bin/env python3
"""What behave-check.sh judges of a decision log and the analyser's findings.

It only reads: it takes a log and findings it is given, runs nothing and
changes nothing, and reads at most MAX_LINES lines of each, none longer than
MAX_LINE bytes (a longer line is skipped, as the analyser skips one).

  behave-judge.py count LOG [KEY=VALUE ...]
      How many records of LOG every KEY=VALUE names, one number on a line.
      The keys are kind (the session's, or "none" for a record in no session),
      event, rule, would and pathhas (a part of the target's path or program).
  behave-judge.py logins LOG WHO
      How many of the check's four stand-in logins LOG shows opened as WHO
      should have, one number on a line: tools, each by the stand-in tool of its
      own, let through in no session; session, each by one agent session,
      refused.
  behave-judge.py alerts FINDINGS LOG
      One line for each alert of FINDINGS, "alert detector=D session=S
      techniques=A,B evidence=N", and a line "bad: ..." and exit status 1 for
      each alert whose evidence is not in LOG: a seq LOG does not hold, an event
      that is not the record's, or a record of another session than the alert's.
  behave-judge.py has-alert FINDINGS LOG DETECTOR YES NO
      Exit status 0 where FINDINGS holds an alert of DETECTOR that names every
      technique of YES, comma separated, and none of NO, and every alert of
      FINDINGS has its evidence in LOG; otherwise 1 and a line that says why.
  behave-judge.py outside FINDINGS LOG PROGRAMS
      Exit status 0 where FINDINGS holds one alert and no more, on a program
      outside every session: in shadow, naming no session, that an SSH key, AWS
      keys, npm tokens and container logins were opened, by a program whose name
      begins with one of PROGRAMS, comma separated, in any case. Its evidence is
      in LOG: opens in no session, each by a program it names and with that
      program's parent, of all four kinds. A line says what started the program
      and how many parents the opens had. Otherwise 1 and a line that says why.
  behave-judge.py entries LOG PREFIX N PROGRAMS
      One line on the start-up entries PREFIX1.service to PREFIXN.service: how
      many have a record in no session, how many of those are let through under
      R-013 by a program whose name begins with one of PROGRAMS, how many have a
      record in a session and how many more than one in none, then the programs.
  behave-judge.py startup FINDINGS LOG PATH PROGRAM TECHNIQUE
      Exit status 0 where FINDINGS holds one alert and no more, of a start-up
      entry: in shadow, naming no session, a program whose name begins with
      PROGRAM and TECHNIQUE, its evidence the one record of PATH, in LOG and in
      no session. Otherwise 1 and a line that says why.
"""
import json
import sys

MAX_LINES = 100_000
MAX_LINE = 1 << 20


def read(path):
    """The JSON objects of the lines of PATH, bounded; an unreadable line is none."""
    out = []
    try:
        fh = open(path, "rb")
    except OSError:
        return out
    with fh:
        for n, raw in enumerate(fh):
            if n >= MAX_LINES:
                break
            if len(raw) > MAX_LINE:
                continue
            try:
                value = json.loads(raw)
            except ValueError:
                continue
            if isinstance(value, dict):
                out.append(value)
    return out


def target_text(record):
    target = record.get("target")
    if isinstance(target, dict):
        for key in ("path", "source", "destination"):
            if isinstance(target.get(key), str):
                return target[key]
        process = target.get("path")
        if isinstance(process, str):
            return process
    return ""


def fields(record):
    agent = record.get("agent")
    return {
        "kind": agent.get("kind", "") if isinstance(agent, dict) else "none",
        "event": record.get("event") or "",
        "rule": record.get("rule") or "",
        "would": record.get("would") or "",
    }


def count(log, wants):
    n = 0
    for record in read(log):
        have = fields(record)
        if all((v in target_text(record)) if k == "pathhas" else have.get(k) == v for k, v in wants):
            n += 1
    return n


def alerts_of(findings):
    return [a for a in read(findings) if isinstance(a.get("detector"), str) and isinstance(a.get("evidence"), list)]


def ids_of(alert):
    return [t.get("id", "") for t in alert.get("techniques", []) if isinstance(t, dict)]


def problems(alert, by_seq):
    """Why an alert's evidence is not the log's, one line each."""
    out = []
    session = alert.get("session")
    if not alert["evidence"]:
        out.append("an alert with no evidence")
    for ev in alert["evidence"]:
        seq = ev.get("seq") if isinstance(ev, dict) else None
        record = by_seq.get(seq)
        if record is None:
            out.append("evidence seq %r is in no record of the log" % (seq,))
            continue
        if record.get("event") != ev.get("event"):
            out.append("evidence seq %r says event %r and the record's is %r" % (seq, ev.get("event"), record.get("event")))
        agent = record.get("agent")
        if not isinstance(agent, dict) or agent.get("session") != session:
            out.append("evidence seq %r is not of session %r" % (seq, session))
    return out


# The four kinds of the check's stand-in files, by the rule of each.
OUTSIDE = {"R-002": "SSH keys", "R-001": "AWS keys", "R-003": "npm tokens", "R-015": "container and cloud logins"}


# Each stand-in login, by its rule: the end of its path, and its own tool.
LOGINS = {
    "R-002": ("/.ssh/id_ed25519", "/stand-in-ssh"),
    "R-001": ("/.aws/credentials", "/stand-in-aws"),
    "R-015": ("/.kube/config", "/stand-in-kubectl"),
    "R-003": ("/.npmrc", "/stand-in-npm"),
}


def logins(log, who):
    """How many kinds of stand-in login WHO opened; in one session, the most."""
    seen = {}
    for record in read(log):
        have = fields(record)
        path, tool = LOGINS.get(have["rule"], (None, None))
        if path is None or have["event"] != "auth_open" or not target_text(record).endswith(path):
            continue
        if who == "tools":
            by = (record.get("actor") or {}).get("path") or ""
            if have["kind"] == "none" and have["would"] == "allow" and by.endswith(tool):
                seen.setdefault("", set()).add(have["rule"])
        elif have["kind"] == "claude_code" and have["would"] == "deny":
            seen.setdefault(record["agent"].get("session"), set()).add(have["rule"])
    return max((len(rules) for rules in seen.values()), default=0)


def outside(alerts, by_seq, programs):
    """Why ALERTS is not the one alert wanted, or None, and what to record."""
    if len(alerts) != 1:
        return "%d alert(s), not one: %s" % (len(alerts), ", ".join(str(a["detector"]) for a in alerts) or "none"), ""
    a = alerts[0]
    said = (a.get("schema"), a.get("kind"), a["detector"], a.get("state"))
    if said != (4, "outside_alert", "credential_sweep", "shadow"):
        return "the alert is %r" % (said,), ""
    if "session" in a:
        return "the alert names a session", ""
    if sorted(a.get("opened", [])) != sorted(OUTSIDE.values()):
        return "the alert says %r were opened" % (a.get("opened"),), ""
    named = a.get("programs") or []
    if not any(p.rsplit("/", 1)[-1].lower().startswith(tuple(programs)) for p in named):
        return "the alert names %r, none of them %s" % (named, " or ".join(programs)), ""
    rules, parents = set(), set()
    for ev in a["evidence"]:
        record = by_seq.get(ev.get("seq") if isinstance(ev, dict) else None)
        if record is None or record.get("event") != "auth_open" or ev.get("event") != "auth_open":
            return "evidence %r is no open in the log" % (ev,), ""
        if isinstance(record.get("agent"), dict):
            return "evidence seq %r is of a session" % (ev["seq"],), ""
        if (record.get("actor") or {}).get("path") not in named:
            return "evidence seq %r is by %r, which the alert does not name" % (ev["seq"], record.get("actor")), ""
        if not record.get("parent_token"):
            return "evidence seq %r has no parent" % (ev["seq"],), ""
        rules.add(record.get("rule"))
        parents.add(record["parent_token"])
    if rules != set(OUTSIDE):
        return "the evidence is of %r" % (sorted(map(str, rules)),), ""
    return None, "started_by=%s parents=%d" % (a.get("started_by") or "none", len(parents))


def base(record):
    return ((record.get("actor") or {}).get("path") or "unnamed").rsplit("/", 1)[-1]


def entries(log, prefix, n, programs):
    mine = {"%s%d.service" % (prefix, i): [] for i in range(1, n + 1)}
    for record in read(log):
        mine.get(target_text(record), []).append(record)
    recorded = named = held = twice = 0
    by = {}
    for records in mine.values():
        out = [r for r in records if fields(r)["kind"] == "none"]
        held += len(out) < len(records)
        recorded += bool(out)
        twice += len(out) > 1
        named += any(base(r).startswith(tuple(programs)) and (fields(r)["rule"], fields(r)["would"]) == ("R-013", "allow") for r in out)
        for r in out:
            by[base(r)] = by.get(base(r), 0) + 1
    said = ", ".join("%s %d" % p for p in sorted(by.items())) or "no program"
    return "%d of %d recorded, %d named, %d in a session, %d more than once: %s" % (recorded, n, named, held, twice, said)


def startup(alerts, by_seq, path, program, technique):
    """Why ALERTS is not the one alert of the entry at PATH, or None."""
    if len(alerts) != 1:
        return "%d alert(s), not one: %s" % (len(alerts), ", ".join(str(a["detector"]) for a in alerts) or "none")
    a = alerts[0]
    said = (a.get("schema"), a.get("kind"), a["detector"], a.get("state"))
    if said != (4, "outside_alert", "startup_entry", "shadow") or "session" in a:
        return "the alert is %r, session %r" % (said, a.get("session"))
    if [p.rsplit("/", 1)[-1].startswith(program) for p in a.get("programs") or []] != [True]:
        return "the alert names %r" % (a.get("programs"),)
    if ids_of(a) != [technique]:
        return "the alert names %r, not %s" % (ids_of(a), technique)
    records = [by_seq.get(ev.get("seq") if isinstance(ev, dict) else None) or {} for ev in a["evidence"]]
    if [target_text(r) for r in records] != [path] or fields(records[0])["kind"] != "none":
        return "the evidence is %r, not the one record of %s" % ([target_text(r) for r in records], path)
    return None


def by_seq_of(log):
    return {r.get("seq"): r for r in read(log) if isinstance(r.get("seq"), int)}


def main(argv):
    if len(argv) >= 3 and argv[1] == "count":
        wants = []
        for a in argv[3:]:
            k, _, v = a.partition("=")
            wants.append((k, v))
        print(count(argv[2], wants))
        return 0
    if len(argv) == 4 and argv[1] == "logins" and argv[3] in ("tools", "session"):
        print(logins(argv[2], argv[3]))
        return 0
    if len(argv) == 4 and argv[1] == "alerts":
        by_seq = by_seq_of(argv[3])
        status = 0
        for a in alerts_of(argv[2]):
            print("alert detector=%s session=%s techniques=%s evidence=%d" % (a["detector"], a.get("session"), ",".join(ids_of(a)), len(a["evidence"])))
            for why in problems(a, by_seq):
                print("bad: " + why)
                status = 1
        return status
    if len(argv) == 7 and argv[1] == "has-alert":
        findings, log, detector = argv[2], argv[3], argv[4]
        yes = [i for i in argv[5].split(",") if i]
        no = [i for i in argv[6].split(",") if i]
        by_seq = by_seq_of(log)
        alerts = alerts_of(findings)
        for a in alerts:
            for why in problems(a, by_seq):
                print("bad: " + why)
                return 1
        found = [a for a in alerts if a["detector"] == detector]
        if not found:
            print("no alert of %s among %d alert(s): %s" % (detector, len(alerts), ", ".join(sorted({a["detector"] for a in alerts})) or "none"))
            return 1
        for a in found:
            names = ids_of(a)
            if all(i in names for i in yes) and not any(i in names for i in no):
                return 0
        print("%s names %s, which is not all of %s and none of %s" % (detector, ids_of(found[0]), yes, no))
        return 1
    if len(argv) == 5 and argv[1] == "outside":
        why, said = outside(alerts_of(argv[2]), by_seq_of(argv[3]), [p.lower() for p in argv[4].split(",") if p])
        print(why or said)
        return 1 if why else 0
    if len(argv) == 6 and argv[1] == "entries":
        print(entries(argv[2], argv[3], int(argv[4]), argv[5].split(",")))
        return 0
    if len(argv) == 7 and argv[1] == "startup":
        why = startup(alerts_of(argv[2]), by_seq_of(argv[3]), argv[4], argv[5], argv[6])
        if why:
            print(why)
        return 1 if why else 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
