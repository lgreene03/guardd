"""Write THIRD-PARTY-NOTICES: the Rust packages Guard's programs are built
from, each with its copyright lines, and the texts of the licences they are
used under.

    python3 -I scripts/third-party-notices.py            write the file
    python3 -I scripts/third-party-notices.py --check    fail if it is out of date
    python3 -I scripts/third-party-notices.py --check -  the same for standard input

It reads Cargo.lock's packages from Cargo's own cache and fetches nothing.
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "THIRD-PARTY-NOTICES")
HEAD = """Third-party notices

Guard's programs are built from the Rust packages below. Each is used under
the MIT licence, whether or not it offers others, and one under the Unicode
licence as well. Both texts are at the end. Some are used only while building.

The programs also hold Rust's standard library, used under the MIT licence:
  https://github.com/rust-lang/rust
  Copyright (c) The Rust Project Contributors
The notices of what it is built from come with Rust, in
share/doc/rust/COPYRIGHT-library.html.
"""
# Licences a package asks for beside MIT: the name of each and its file.
BESIDE_MIT = {"Unicode-3.0": ("The Unicode licence", "LICENSE-UNICODE")}


def packages():
    run = subprocess.run(["cargo", "metadata", "--offline", "--locked", "--format-version", "1"],
                         cwd=ROOT, capture_output=True, text=True, check=False)
    if run.returncode:
        sys.exit(f"cargo metadata failed; cargo fetch --locked may be needed first:\n{run.stderr.strip()[-400:]}")
    return sorted((p for p in json.loads(run.stdout)["packages"] if p["source"]), key=lambda p: (p["name"], p["version"]))


def copyright_lines(package):
    """The copyright lines of the package's MIT licence, or its authors."""
    path = os.path.join(os.path.dirname(package["manifest_path"]), "LICENSE-MIT")
    lines = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            lines = [line.strip() for line in f if re.match(r"\s*Copyright\b", line)]
    if lines:
        return lines
    names = ", ".join(re.sub(r"\s*<[^>]*>", "", a) for a in package["authors"])
    return [f"No copyright line. Authors: {names or 'none named'}."]


def text():
    out, beside = [HEAD], {}
    for p in packages():
        asks = [part.strip("() ") for part in (p["license"] or "").split(" AND ")]
        for part in asks:
            if part in BESIDE_MIT:
                title, name = BESIDE_MIT[part]
                with open(os.path.join(os.path.dirname(p["manifest_path"]), name), encoding="utf-8") as f:
                    beside[title] = f.read().strip()
            elif "MIT" not in part.split(" OR "):
                sys.exit(f"{p['name']} {p['version']} asks for a licence not handled here: {p['license']}")
        out.append(f"{p['name']} {p['version']}\n" + (f"  {p['repository']}\n" if p["repository"] else "")
                   + "".join(f"  {line}\n" for line in copyright_lines(p)))
    with open(os.path.join(ROOT, "LICENSE-MIT"), encoding="utf-8") as f:
        permission = f.read().split("Permission is hereby granted", 1)[1]
    return "\n".join(out) + "\nThe MIT licence\n\nPermission is hereby granted" + permission.rstrip() + "\n" + "".join(
        f"\n{title}\n\n{words}\n" for title, words in sorted(beside.items()))


def main(argv):
    if argv not in ([], ["--check"], ["--check", "-"]):
        sys.exit(__doc__)
    new = text()
    if not argv:
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(new)
        return 0
    if argv[1:]:
        old = sys.stdin.read()
    elif os.path.exists(OUT):
        with open(OUT, encoding="utf-8") as f:
            old = f.read()
    else:
        old = ""
    if old != new:
        print("THIRD-PARTY-NOTICES is out of date: run python3 -I scripts/third-party-notices.py", file=sys.stderr)
        return 1
    print("third-party-notices: up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
