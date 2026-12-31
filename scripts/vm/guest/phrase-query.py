"""The phrase check's helper, for the macOS guest and the Linux VM.

Python 3, standard library only, run as `python3 -I phrase-query.py STEP ...`.
It asks guardd's control socket for the phrase as the process that runs it, and
reads what comes back, the phrase file and the product's word list, so that no
case of the checks judges by a pattern of its own.

  ask SOCKET [after=SECONDS] [KEY=VALUE ...]
      sends {"v":1,"op":"phrase", KEY: VALUE ...} to SOCKET after SECONDS, and
      prints "asking at=MS", the reply line as "reply=LINE" and "answered
      at=MS" (milliseconds since the epoch). A VALUE that is JSON is sent as
      JSON. Exit 3 when the socket cannot be reached.
  big SOCKET BYTES
      sends BYTES of "x" with no line end, which is more than a request may
      be, and prints "reply=LINE" as ask does; exit 3 if SOCKET cannot be
      reached.
  verdict FILE
      the last "reply=" line of FILE as "served W W W W" for a phrase,
      "refused ERROR" for an error, "unreadable" for anything else, "none" for
      no reply line.
  words RS
      the product's word list, one word a line, from its source file.
  isphrase RS PHRASE
      exit 0 if PHRASE is four words of the list with one space between each.
  lead FILE
      the phrase in the first line of FILE, which must be "Your Guard phrase:"
      and four words; exit 1 and print nothing if it is not.
  leads FILE
      the phrase in each line of FILE that begins "Your Guard phrase:", one a
      line.
  account FILE UID
      the phrase the phrase file FILE holds for UID; exit 1 if none.
  others FILE UID
      each line of FILE but UID's, sorted.
  count FILE
      how many lines FILE holds.
  leaks FILE WORD...
  leaks-prose FILE WORD...
      exit 1, naming them, if any WORD is in FILE as a word of its own.
"""

import json
import re
import socket
import sys
import time

LEAD = "Your Guard phrase: "


def ms():
    return int(time.time() * 1000)


def listed(rs):
    text = open(rs, encoding="utf-8").read()
    return re.findall(r'"([a-z]+)"', text.split("pub static WORDS")[1])


def is_phrase(rs, phrase):
    words = phrase.split(" ")
    return len(words) == 4 and all(w in set(listed(rs)) for w in words)


def ask(args):
    path = args[0]
    after = 0.0
    extra = {}
    for a in args[1:]:
        k, _, v = a.partition("=")
        if k == "after":
            after = float(v)
            continue
        try:
            extra[k] = json.loads(v)
        except ValueError:
            extra[k] = v
    time.sleep(after)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    try:
        s.connect(path)
    except OSError as e:
        print("connect failed:", e.errno, e.strerror)
        return 3
    print("asking at=%d" % ms(), flush=True)
    request = {"v": 1, "op": "phrase"}
    request.update(extra)
    s.sendall((json.dumps(request) + "\n").encode())
    data = b""
    try:
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError as e:
        print("no reply:", e.errno, e.strerror)
    if data:
        print("reply=" + data.decode("utf-8", "replace").strip())
    print("answered at=%d" % ms())
    return 0


def big(args):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    try:
        s.connect(args[0])
    except OSError as e:
        print("connect failed:", e.errno, e.strerror)
        return 3
    try:
        s.sendall(b"x" * int(args[1]))
    except OSError:
        # The daemon may answer and close before all of it is sent.
        pass
    data = b""
    try:
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError as e:
        print("no reply:", e.errno, e.strerror)
    if data:
        print("reply=" + data.decode("utf-8", "replace").strip())
    return 0


def verdict(path):
    last = None
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("reply="):
            last = line[len("reply="):].strip()
    if last is None:
        return "none"
    try:
        reply = json.loads(last)["reply"]
    except (ValueError, KeyError, TypeError):
        return "unreadable"
    if isinstance(reply, dict) and "phrase" in reply:
        return "served " + str(reply["phrase"]["phrase"])
    if isinstance(reply, dict) and "error" in reply:
        return "refused " + str(reply["error"]["error"])
    return "unreadable"


def lead_of(line):
    if not line.startswith(LEAD):
        return None
    return line[len(LEAD):].rstrip("\n")


def lowered(path):
    """A file's text in lower case, for a word to be found in any case."""
    return open(path, encoding="utf-8", errors="replace").read().lower()


def whole_word(w):
    """A pattern for W as a word of its own, never inside another."""
    return r"(?<![a-z])" + re.escape(w.lower()) + r"(?![a-z])"


def main(argv):
    step, args = argv[1], argv[2:]
    if step == "ask":
        return ask(args)
    if step == "big":
        return big(args)
    if step == "verdict":
        print(verdict(args[0]))
        return 0
    if step == "words":
        print("\n".join(listed(args[0])))
        return 0
    if step == "isphrase":
        return 0 if is_phrase(args[0], args[1]) else 1
    if step == "lead":
        first = open(args[0], encoding="utf-8", errors="replace").readline()
        p = lead_of(first)
        if p is None or len(p.split(" ")) != 4:
            return 1
        print(p)
        return 0
    if step == "leads":
        for line in open(args[0], encoding="utf-8", errors="replace"):
            p = lead_of(line)
            if p is not None:
                print(p)
        return 0
    if step in ("account", "others", "count"):
        lines = [l.rstrip("\n") for l in open(args[0], encoding="utf-8", errors="replace") if l.strip()]
        if step == "count":
            print(len(lines))
            return 0
        uid = args[1]
        mine = [l for l in lines if l.split(" ", 1)[0] == uid]
        if step == "account":
            if not mine:
                return 1
            print(mine[0].split(" ", 1)[1])
            return 0
        for l in sorted(l for l in lines if l.split(" ", 1)[0] != uid):
            print(l)
        return 0
    if step == "leaks":
        text = lowered(args[0])
        found = [w for w in args[1:] if re.search(whole_word(w), text)]
        if found:
            print(" ".join(found))
            return 1
        return 0
    if step == "leaks-prose":
        # Of Guard's own prose, whose ordinary words are some of the four more
        # often than not by chance: a leak is the four words as the phrase, in
        # order, whitespace and case set aside, or three or more of the four
        # anywhere, which would help a faker. One or two show nothing. A phrase
        # of fewer than three different words is a leak only as the phrase.
        raw = lowered(args[0])
        words = [w.lower() for w in args[1:]]
        distinct = list(dict.fromkeys(words))
        lines = raw.split("\n")
        where = {w: [i for i, line in enumerate(lines, 1) if re.search(whole_word(w), line)] for w in distinct}
        matched = [w for w in distinct if where[w]]
        flat = " ".join(raw.split())
        in_order = bool(words) and re.search(whole_word(" ".join(words)), flat) is not None
        many = len(distinct) >= 3 and len(matched) >= 3
        if in_order or many:
            if in_order:
                first = next((where[w][0] for w in distinct if where[w]), 0)
                print("the phrase in order, from about line %d" % first)
            else:
                print("%d of %d words: %s" % (len(matched), len(distinct), ", ".join("%s (line%s %s)" % (w, "" if len(where[w]) == 1 else "s", ", ".join(str(n) for n in where[w][:5])) for w in matched)))
            return 1
        return 0
    print("unknown step", step, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
