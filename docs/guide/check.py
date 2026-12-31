#!/usr/bin/env python3
"""Checks the guides: every relative link leads to a file, and every `guard`
and `guard-setup` command and option they name is in the source of the system
the page, section, table or line is about.

Run from anywhere: python3 docs/guide/check.py
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def usage(path):
    """The usage lines of a source file, as {command: text}."""
    found = {}
    for line in re.findall(r"^(?:usage:| {6}) guard (.*)$", read(path), re.M):
        found.setdefault(line.split()[0], []).append(line)
    return {name: " ".join(lines) for name, lines in found.items()}


def setup_words(path):
    """The subcommands and the options a setup script takes."""
    arms = re.findall(r"^\s*([-a-z| ]+)\)", read(path), re.M)
    return {word.strip() for arm in arms for word in arm.split("|")}


def named(text):
    """The one system the text names, or None for neither or both."""
    found = [s for s in ("macOS", "Linux") if s in text]
    return found[0] if len(found) == 1 else None


def lines_by_system(text):
    """Each line of a page, with the system it is about, or None for both:
    said by the line itself, by the table or the point it is in, or by its
    section or its page."""
    page = section = part = None
    code = blank = False
    for line in text.splitlines():
        if line.startswith("```") or line.startswith("  ```"):
            code = not code
        elif not code and line.startswith("#"):
            page = named(line) if line.startswith("# ") else page
            section = part = named(line) or page
        elif not code and line.startswith(("| On ", "- **On ")):
            part = named(line)
        elif not code and blank and line and not line.startswith(" "):
            part = section
        only = re.search(r"(macOS|Linux) only", line)
        yield code, line, only[1] if only else part
        blank = not line


def main():
    shared = usage("crates/guard/src/canaries.rs")
    guard, setup = {}, {}
    for system, source, script in (
        ("macOS", "crates/guard/src/main.rs", "packaging/guard-setup.sh"),
        ("Linux", "crates/guard/src/linux.rs", "packaging/linux/guard-setup.sh"),
    ):
        guard[system] = {**usage(source), "help": ""}
        guard[system]["canaries"] += " " + shared["canaries"]
        setup[system] = setup_words(script)

    def missing(line, system):
        """What the line names that is not in that system's source."""
        words = re.sub(r"'[^']*/guard-setup'", "guard-setup", line).split()
        while words[:1] in (["sudo"], ["sh"]):
            words = words[1:]
        if not words:
            return []
        program, rest = words[0].rsplit("/", 1)[-1], words[1:]
        options = [w for w in rest if w.startswith("-")]
        if program == "guard" and rest:
            if rest[0] not in guard[system]:
                return [rest[0]]
            known = re.findall(r"--?[a-z][-a-z]*", guard[system][rest[0]])
            return [o for o in options if o not in known]
        if program in ("guard-setup", "guard-setup.sh"):
            return [w for w in rest[:1] + options if w not in setup[system]]
        if program.startswith("--"):
            known = setup[system] | set(re.findall(r"--[a-z][-a-z]*", " ".join(guard[system].values())))
            return [w for w in [program] + options if w not in known]
        return []

    faults = []
    for page in sorted(HERE.glob("*.md")):
        text = page.read_text(encoding="utf-8")
        for link in re.findall(r"\]\(([^)#\s]+)[^)]*\)", text):
            if "://" not in link and not (HERE / link).exists():
                faults.append(f"{page.name}: no file at {link}")
        for code, line, system in lines_by_system(text):
            for said in [line] if code else re.findall(r"`([^`\n]+)`", line):
                # Where the page says no system, one that has it is enough.
                wrong = [missing(said, s) for s in ([system] if system else guard)]
                if all(wrong):
                    faults.append(f"{page.name}: no {', '.join(wrong[0])} on {system or 'either system'}: `{said.strip()}`")

    print("\n".join(faults) or "docs/guide: every link and command is there")
    return bool(faults)


if __name__ == "__main__":
    sys.exit(main())
