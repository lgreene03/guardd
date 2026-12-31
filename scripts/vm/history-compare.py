"""Compare two `guard log --json` captures for the block history check.

Usage: python3 -I history-compare.py BEFORE AFTER [--new N | --new-self-test]

Passes when every block in BEFORE is in AFTER, unchanged (seq, time, file,
rule, session and outcome), the blocks in AFTER are numbered in rising
order, and, with --new, exactly N blocks in AFTER are numbered above the
highest in BEFORE, the first of them one above it. With --new-self-test,
the blocks above it may be any number, each the installer's own self-test
probe's, numbered on from it. Prints one line saying what it found. Run
from the host, on files the check fetched.
"""

import json
import sys


def blocks(path):
    out = []
    with open(path) as f:
        for line in f:
            if line.startswith("{"):
                b = json.loads(line)
                out.append((b["seq"], b["ts"], b["file"], b["rule"], b["session"], b["outcome"]))
    return out


def probes(path):
    seqs = set()
    with open(path) as f:
        for line in f:
            if line.startswith("{"):
                b = json.loads(line)
                if b.get("process", "").endswith("/guard-probe"):
                    seqs.add(b["seq"])
    return seqs


def main():
    args = sys.argv[1:]
    new = None
    self_test = "--new-self-test" in args
    if self_test:
        args.remove("--new-self-test")
    if "--new" in args:
        i = args.index("--new")
        new = int(args[i + 1])
        del args[i : i + 2]
    before, after = blocks(args[0]), blocks(args[1])
    seqs = [b[0] for b in after]
    rising = all(a < b for a, b in zip(seqs, seqs[1:]))
    kept = [b for b in before if b in after]
    top = max((b[0] for b in before), default=0)
    above = [s for s in seqs if s > top]
    ok = bool(before) and len(kept) == len(before) and rising
    if new is not None:
        ok = ok and len(above) == new and (new == 0 or above[0] == top + 1)
    if self_test:
        ok = ok and set(above) <= probes(args[1]) and (not above or above[0] == top + 1)
    print(
        "%s: %d of %d earlier blocks kept unchanged, %d now, numbered %s, new ones numbered %s"
        % ("yes" if ok else "no", len(kept), len(before), len(after), "in rising order" if rising else "OUT OF ORDER", above or "none")
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
