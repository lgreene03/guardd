#!/usr/bin/env python3
"""Questions the sign-in checks ask of a decision log, answered from its text.

A record of R-039 is a connect by a session's process, let through and told,
whose target is the host key it signed in to, SHA256:FINGERPRINT, and whose
first argument says what it is of: new, known, unrecorded or summary. Each question
prints one number and nothing else, so that a check can compare it; a line
that is not a record is passed over, since a log may hold a partial line.

  told LOG FINGERPRINT   R-039 records of a host key told as new, in a session
  known LOG FINGERPRINT  R-039 records of a host key told as one its account knows, in a session new to it
  summaries LOG          the one line for a flood of new hosts
  all LOG                every record of R-039
  refused LOG            any of R-039 that was refused, or would have been
  charged LOG            any of R-039 that charged the tripwire
  outside LOG            any of R-039 in no session
  hosts LOG              how many different host keys R-039 told
  hint LOG FINGERPRINT   what ssh was given to reach, of the first record of a host key, or nothing
  actor LOG FINGERPRINT  the pid and file of the process of the first record of a host key, or nothing

Usage: signin-query.py QUESTION LOG [FINGERPRINT]; told, known, hint and actor take a fingerprint
"""
import json
import sys

RULE = "R-039"
# What a told record of a host is of: a new one, one that could not be
# recorded, one whose key could not be checked against the record.
HOSTS = ("new", "unrecorded", "unchecked")


def records(path):
    with open(path, "rb") as f:
        for raw in f:
            try:
                r = json.loads(raw)
            except ValueError:
                continue
            if isinstance(r, dict) and r.get("rule") == RULE:
                yield r


def target(r):
    t = r.get("target")
    return t.get("path") if isinstance(t, dict) else None


def first(r):
    a = r.get("args")
    return a[0] if isinstance(a, list) and a else None


def is_told(r):
    return r.get("would") == "log" and r.get("sent") == "allow" and r.get("agent") is not None


def answer(question, path, fingerprint=None):
    rs = list(records(path))
    if question == "told":
        want = "SHA256:" + fingerprint
        return sum(1 for r in rs if is_told(r) and target(r) == want and first(r) in HOSTS)
    if question == "known":
        want = "SHA256:" + fingerprint
        return sum(1 for r in rs if is_told(r) and target(r) == want and first(r) == "known")
    if question == "hint":
        want = "SHA256:" + fingerprint
        for r in rs:
            a = r.get("args")
            if is_told(r) and target(r) == want and isinstance(a, list):
                at = 2 if a[0] == "unchecked" else 1
                return a[at] if len(a) > at else ""
        return ""
    if question == "actor":
        want = "SHA256:" + fingerprint
        for r in rs:
            a = r.get("actor")
            if is_told(r) and target(r) == want and isinstance(a, dict):
                return "%s %s" % (a.get("pid"), a.get("path"))
        return ""
    if question == "summaries":
        return sum(1 for r in rs if is_told(r) and first(r) == "summary")
    if question == "all":
        return len(rs)
    if question == "refused":
        return sum(1 for r in rs if r.get("sent") == "deny" or r.get("would") == "deny")
    if question == "charged":
        return sum(1 for r in rs if r.get("tripwire"))
    if question == "outside":
        return sum(1 for r in rs if r.get("agent") is None)
    if question == "hosts":
        return len({target(r) for r in rs if is_told(r) and first(r) in HOSTS})
    raise SystemExit("signin-query: no question " + repr(question))


def main(argv):
    with_fingerprint = argv[1:2] in (["told"], ["known"], ["hint"], ["actor"])
    if len(argv) < 3 or (with_fingerprint and len(argv) != 4) or (not with_fingerprint and len(argv) != 3):
        raise SystemExit(__doc__)
    print(answer(argv[1], argv[2], argv[3] if len(argv) > 3 else None))


if __name__ == "__main__":
    main(sys.argv)
