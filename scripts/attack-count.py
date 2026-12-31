#!/usr/bin/env python3
"""Count the ATT&CK coverage map.

    python3 -I scripts/attack-count.py [--section NAME] [MAP [RULES]]

MAP defaults to docs/attack-coverage.tsv and RULES to attack-coverage-rules.tsv
beside it. Standard library only. The tables printed are the ones
docs/attack-coverage.md carries, unedited. Any inconsistency in the map or in
the rules file is an error: nothing is printed but the errors, and the exit
status is 1.

A mechanism a row's `how` column names for an operating system is a rule
written R-NNN, `analyser DETECTOR`, or a name the rules file lists. A clause
(clauses are separated by `; `) is for one system when it holds `(Linux` or
`(macOS`, and for both otherwise. The tier of a row for a system is the best
tier among the mechanisms the rules file gives for that system: A, enforces or
tells by a default-on setting; B, built but off by default or in shadow; C,
nothing a person can turn on. A row whose status says something is covered and
that no mechanism can be found for is listed and refused, never defaulted.
"""
import collections
import os
import re
import sys

TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment",
           "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration",
           "Impact"]
STATUSES = ["refused", "told", "partial", "none", "not built", "n/a"]
SYSTEMS = [("macOS", "macos"), ("Linux", "linux"), ("Windows", "windows")]
COLUMNS = ["id", "name", "tactics", "platforms", "macos", "linux", "windows", "how", "reach", "gap", "approach",
           "priority", "source", "notes"]
RULE_COLUMNS = ["rule", "os", "default", "tier", "set_in", "host_test", "vm_shown"]
DEFAULTS = {"on", "told", "refused", "off", "shadow"}
OUT_OF_REACH = ("pre-compromise", "out of reach")
BOUNDARY = {"T1036.009", "T1055", "T1055.008", "T1055.009", "T1055.014", "T1559", "T1559.003", "T1674", "T1685",
            "T1685.003"}
P1_TACTICS = {"Credential Access", "Persistence", "Lateral Movement", "Exfiltration"}
GROUPS = [("credential", "Credential theft"), ("persistence", "Persistence"),
          ("boundary", "Guard’s boundary and self-protection"), ("lateral", "Lateral movement"),
          ("exfiltration", "Exfiltration")]
TABLES_ONLY = "decision table built and host-tested"
FORBIDDEN = re.compile("['\"\u2013\u2014]")


def read_table(path, columns):
    with open(path, encoding="utf-8", newline="") as f:
        lines = f.read().split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0].split("\t") != columns:
        raise ValueError(f"{path}: the header is not {columns}")
    rows = []
    for n, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) != len(columns):
            raise ValueError(f"{path}:{n}: {len(cells)} fields, not {len(columns)}")
        for name, cell in zip(columns, cells):
            if FORBIDDEN.search(cell):
                raise ValueError(f"{path}:{n}: the {name} field holds a straight quote or a dash")
        rows.append(dict(zip(columns, cells)))
    return rows


def priority_of(r):
    """The priority the map's own rule gives a row."""
    platforms = [p.strip() for p in r["platforms"].split(",")]
    if platforms == ["Windows"] or r["reach"] in OUT_OF_REACH:
        return "P3"
    covered = [r[c] for c in ("macos", "linux") if r[c] != "n/a"]
    if covered and all(s in ("refused", "told") for s in covered):
        return "P3"
    if r["reach"] == "needs behaviour":
        return "P2"
    tactics = {t.strip() for t in r["tactics"].split(",")}
    if tactics & P1_TACTICS or r["id"] in BOUNDARY or r["id"] == "T1657":
        return "P1"
    return "P2"


def group_of(r):
    tactics = {t.strip() for t in r["tactics"].split(",")}
    if r["id"] in BOUNDARY:
        return "boundary"
    if "Credential Access" in tactics or r["id"] == "T1657":
        return "credential"
    if "Persistence" in tactics:
        return "persistence"
    if "Lateral Movement" in tactics:
        return "lateral"
    return "exfiltration"


def load_rules(path):
    rules = {}
    for n, r in enumerate(read_table(path, RULE_COLUMNS), 2):
        key = (r["rule"], r["os"])
        if r["os"] not in ("macOS", "Linux", "Windows"):
            raise ValueError(f"{path}:{n}: the os of {r['rule']} is {r['os']}")
        if r["default"] not in DEFAULTS:
            raise ValueError(f"{path}:{n}: the default of {r['rule']} is {r['default']}")
        if r["tier"] not in ("A", "B", "C"):
            raise ValueError(f"{path}:{n}: the tier of {r['rule']} is {r['tier']}")
        if r["tier"] == "A" and r["default"] not in ("on", "told", "refused"):
            raise ValueError(f"{path}:{n}: {r['rule']} is tier A with the default {r['default']}")
        if r["tier"] == "B" and r["default"] not in ("off", "shadow"):
            raise ValueError(f"{path}:{n}: {r['rule']} is tier B with the default {r['default']}")
        if key in rules:
            raise ValueError(f"{path}:{n}: {r['rule']} is given twice for {r['os']}")
        rules[key] = r
    return rules


def mechanisms(clause, names):
    """The rules a clause names, and the rule numbers or detectors it names that the rules file lacks."""
    found, rest = [], clause
    for name in sorted(names, key=len, reverse=True):
        pattern = r"(?<![\w-])" + re.escape(name) + r"(?![\w-])"
        if re.search(pattern, rest):
            found.append(name)
            rest = re.sub(pattern, " ", rest)
    unknown = re.findall(r"(?<![\w-])R-\d{3}(?!\d)", rest) + re.findall(r"analyser [a-z_]+", rest)
    return found, unknown


def scope_of(clause):
    mac, lin = "(macOS" in clause, "(Linux" in clause
    if mac and lin:
        return None
    return {"macOS"} if mac else {"Linux"} if lin else {"macOS", "Linux"}


def tier_rows(rows, rules):
    """Tier of every row for macOS and Linux, and the errors found while finding them."""
    names = sorted({rule for rule, _ in rules})
    tiers, errors = {}, []
    for r in rows:
        mine = {"macOS": [], "Linux": []}
        how = r["how"].strip()
        clauses = [] if how.startswith("none") and "; " not in how else how.split("; ")
        for clause in clauses:
            found, unknown = mechanisms(clause, names)
            scope = scope_of(clause)
            if scope is None:
                errors.append(f"{r['id']}: a clause of `how` qualifies both systems: {clause}")
                continue
            for u in unknown:
                errors.append(f"{r['id']}: `how` names {u}, which the rules file does not list")
            for name in found:
                for system in sorted(scope):
                    row = rules.get((name, system))
                    if row is not None:
                        mine[system].append(row["tier"])
                    elif "(Linux" in clause or "(macOS" in clause:
                        errors.append(f"{r['id']}: `how` names {name} for {system}, which the rules file does not list for it")
        for system, col in (("macOS", "macos"), ("Linux", "linux")):
            status = r[col]
            if status == "n/a":
                continue
            best = min(mine[system]) if mine[system] else None
            if status in ("none", "not built"):
                if best in ("A", "B"):
                    errors.append(f"{r['id']}: {system} is {status} but `how` names a mechanism of tier {best}")
                tiers[(r["id"], system)] = "C"
            elif best is None:
                errors.append(f"{r['id']}: {system} is {status} and `how` names no mechanism for it: could not tier")
            elif best == "C":
                errors.append(f"{r['id']}: {system} is {status} and only tier C mechanisms are named: could not tier")
            elif status in ("refused", "told") and best != "A":
                errors.append(f"{r['id']}: {system} is {status} and only tier {best} mechanisms are named")
            else:
                tiers[(r["id"], system)] = best
    return tiers, errors


def check_rows(rows):
    errors, seen = [], set()
    for r in rows:
        if r["id"] in seen:
            errors.append(f"{r['id']}: the id is in the map twice")
        seen.add(r["id"])
        platforms = [p.strip() for p in r["platforms"].split(",")]
        for system, col in SYSTEMS:
            if r[col] not in STATUSES:
                errors.append(f"{r['id']}: {system} is {r[col]}")
            elif (r[col] == "n/a") != (system not in platforms):
                errors.append(f"{r['id']}: {system} is {r[col]} but the platforms are {r['platforms']}")
        if r["reach"] not in ("in model", "needs behaviour", "pre-compromise", "out of reach"):
            errors.append(f"{r['id']}: the reach is {r['reach']}")
        if r["priority"] != priority_of(r):
            errors.append(f"{r['id']}: the priority is {r['priority']} and the map's rule gives {priority_of(r)}")
        for t in r["tactics"].split(", "):
            if t not in TACTICS:
                errors.append(f"{r['id']}: the tactic is {t}")
    return errors


def percent(n, d):
    return f"{100 * n / d:.1f}%" if d else "0.0%"


def status_tables(rows, tiers):
    out = []
    for name, col in SYSTEMS:
        out.append(f"**{name}**\n\n| Tactic | " + " | ".join(STATUSES) + " |\n|---|" + "---|" * len(STATUSES))
        for t in TACTICS + ["Every row, once"]:
            c = collections.Counter(r[col] for r in rows if t not in TACTICS or t in r["tactics"].split(", "))
            out.append(f"| {t} | " + " | ".join(str(c[s]) for s in STATUSES) + " |")
        out.append("")
    for key, keys in [("priority", ["P1", "P2", "P3"]), ("reach", ["in model", "needs behaviour", "pre-compromise", "out of reach"])]:
        c = collections.Counter(r[key] for r in rows)
        out.append(f"| {key.capitalize()} | Rows |\n|---|---|\n" + "\n".join(f"| {k} | {c[k]} |" for k in keys) + "\n")
    return "\n".join(out)


def tier_table(rows, tiers):
    def counts(system, col, only_reachable):
        sel = [r for r in rows if r[col] != "n/a" and not (only_reachable and r["reach"] in OUT_OF_REACH)]
        c = collections.Counter(tiers.get((r["id"], system), "C") if system != "Windows" else "C" for r in sel)
        return len(sel), c["A"], c["B"], c["C"]

    data = {s: (counts(s, col, False), counts(s, col, True)) for s, col in SYSTEMS}
    lines = ["| Count | macOS | Linux | Windows |", "|---|---|---|---|"]
    lines.append("| Applicable techniques | " + " | ".join(str(data[s][0][0]) for s, _ in SYSTEMS) + " |")
    lines.append("| Host-reachable (applicable, not pre-compromise or out of reach) | " + " | ".join(str(data[s][1][0]) for s, _ in SYSTEMS) + " |")
    for label, i in (("A: a default-on setting enforces or tells", 1), ("B: built and host-tested, off by default or in shadow", 2), ("C: nothing built that a person can turn on", 3)):
        lines.append(f"| Tier {label}, of the applicable | " + " | ".join(str(data[s][0][i]) for s, _ in SYSTEMS) + " |")
    for label, i in (("A", 1), ("B", 2), ("C", 3)):
        lines.append(f"| Tier {label}, of the host-reachable | " + " | ".join(str(data[s][1][i]) for s, _ in SYSTEMS) + " |")
    lines.append("| Tier A as a share of the host-reachable | " + " | ".join(percent(data[s][1][1], data[s][1][0]) for s, _ in SYSTEMS) + " |")
    lines.append("| Tiers A and B as a share of the host-reachable | " + " | ".join(percent(data[s][1][1] + data[s][1][2], data[s][1][0]) for s, _ in SYSTEMS) + " |")
    lines.append("| Tiers A and B as a share of the applicable | " + " | ".join(percent(data[s][0][1] + data[s][0][2], data[s][0][0]) for s, _ in SYSTEMS) + " |")
    tables = sum(1 for r in rows if r["windows"] != "n/a" and TABLES_ONLY in r["gap"])
    lines.append(f"| Windows, tables only: rows with a decision table that is built and host-tested, wired to nothing and never run on Windows, in no tier | | | {tables} |")
    return "\n".join(lines) + "\n"


def p1_tables(rows, tiers):
    out = []
    p1 = [r for r in rows if r["priority"] == "P1"]
    for key, title in GROUPS:
        sel = [r for r in p1 if group_of(r) == key]
        out.append(f"### P1: {title}, {len(sel)} rows\n\n| ID | Name | macOS | Linux | Gap |\n|---|---|---|---|---|")
        out.extend(f"| {r['id']} | {r['name']} | {r['macos']} | {r['linux']} | {r['gap']} |" for r in sel)
        out.append("")
    return "\n".join(out)


def main(argv):
    args, section = argv[1:], "all"
    if args[:1] == ["--section"]:
        section, args = args[1], args[2:]
    here = os.path.dirname(os.path.abspath(__file__))
    map_path = args[0] if args else os.path.join(here, "..", "docs", "attack-coverage.tsv")
    rules_path = args[1] if len(args) > 1 else os.path.join(os.path.dirname(map_path), "attack-coverage-rules.tsv")
    try:
        rows = read_table(map_path, COLUMNS)
        rules = load_rules(rules_path)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    errors = check_rows(rows)
    tiers, more = tier_rows(rows, rules)
    errors += more
    if errors:
        print(f"{len(errors)} errors; nothing counted:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    tables = {"status": status_tables, "tiers": tier_table, "p1": p1_tables}
    if section != "all" and section not in tables:
        print(f"error: no section {section}", file=sys.stderr)
        return 1
    print("\n".join(fn(rows, tiers) for name, fn in tables.items() if section in ("all", name)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
