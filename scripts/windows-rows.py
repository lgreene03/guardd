"""Group the attack map's rows whose Windows column says `not built` by the
mechanism that would judge them there, and keep the row ids of the groups the Windows
policy tables answer for in a fixture that a test reads.

    python3 -I scripts/windows-rows.py                 print the groups
    python3 -I scripts/windows-rows.py --rows GROUP    the ids of one group
    python3 -I scripts/windows-rows.py --write         write the fixture
    python3 -I scripts/windows-rows.py --check         fail if the map and the
                                                       fixture differ

`--map PATH` and `--fixture PATH`, before the rest, name other files. The map is
read and never written. The fixture holds one row a line: its id, a
tab and its group, in the map's own order.
"""
import csv
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
MAP = os.path.join(ROOT, "docs", "attack-coverage.tsv")
FIXTURE = os.path.join(ROOT, "crates", "policy", "tests", "windows-row-ids.txt")

# The rows of each group, by id.
GROUPS = [
    (
        "PROC",
        "process creation and lineage",
        """
        T1027.007 T1027.012 T1036.007 T1047 T1059.003 T1059.010 T1087.003 T1091 T1127 T1127.001 T1127.002 T1127.003
        T1197 T1202 T1216 T1216.001 T1216.002 T1218.001 T1218.002 T1218.003 T1218.004 T1218.005 T1218.007 T1218.008
        T1218.009 T1218.010 T1218.011 T1218.012 T1218.013 T1218.014 T1220 T1221 T1482 T1548.002 T1559.001 T1559.002
        T1563.002 T1564.010 T1615 T1679 T1698 T1699
        """,
    ),
    (
        "REG",
        "registry",
        """
        T1003.002 T1003.004 T1012 T1037.001 T1037.003 T1053.005 T1070.005 T1112 T1505.005 T1543.003 T1546.001
        T1546.002 T1546.003 T1546.007 T1546.008 T1546.009 T1546.010 T1546.011 T1546.012 T1546.013 T1546.015
        T1547.001 T1547.002 T1547.003 T1547.004 T1547.005 T1547.008 T1547.009 T1547.010 T1547.012 T1547.014
        T1552.002 T1553.003 T1556.001 T1556.002 T1556.005 T1556.007 T1556.008 T1569.002 T1685.001
        """,
    ),
    (
        "FILE",
        "file places and credential files",
        """
        T1003.003 T1006 T1114.001 T1137 T1137.001 T1137.002 T1137.003 T1137.004 T1137.005 T1137.006 T1222.001
        T1505.004 T1552.006 T1553.005 T1555.004 T1564.004 T1574.001 T1574.005 T1574.008 T1574.009 T1574.010
        T1574.011 T1574.012 T1574.013 T1574.014
        """,
    ),
    (
        "HANDLE",
        "other processes, handles and tokens",
        """
        T1003.001 T1055.001 T1055.002 T1055.003 T1055.004 T1055.005 T1055.011 T1055.012 T1055.013 T1055.015 T1134
        T1134.001 T1134.002 T1134.003 T1134.004 T1134.005 T1185 T1685.005 T1685.007
        """,
    ),
    (
        "WFP",
        "network, Windows-only (connections, domain)",
        """
        T1003.006 T1021.001 T1021.002 T1021.003 T1021.006 T1098.002 T1098.005 T1114.002 T1187 T1207 T1213.002 T1484
        T1484.001 T1484.002 T1550.002 T1550.003 T1557.001 T1558.001 T1558.002 T1558.003 T1558.004 T1606.002
        T1686.003 T1700
        """,
    ),
    (
        "NET",
        "network, all platforms",
        """
        T1008 T1011 T1011.001 T1016.001 T1018 T1020 T1021 T1021.004 T1021.005 T1029 T1030 T1036.012 T1041 T1046
        T1048 T1048.001 T1048.002 T1048.003 T1071 T1071.001 T1071.002 T1071.003 T1071.004 T1071.005 T1090 T1090.001
        T1090.002 T1090.003 T1090.004 T1095 T1102 T1102.001 T1102.002 T1102.003 T1104 T1105 T1110 T1110.001
        T1110.003 T1110.004 T1135 T1136 T1136.002 T1205 T1205.001 T1205.002 T1210 T1219 T1219.001 T1219.002
        T1496.002 T1557 T1557.002 T1557.003 T1567 T1567.001 T1567.002 T1567.003 T1567.004 T1568 T1568.001 T1568.002
        T1568.003 T1570 T1571 T1572 T1621
        """,
    ),
    (
        "ANALYSER",
        "behaviour, the analyser's",
        """
        T1007 T1010 T1016 T1016.002 T1027 T1027.001 T1027.002 T1027.003 T1027.004 T1027.005 T1027.008 T1027.009
        T1027.010 T1027.011 T1027.013 T1027.014 T1027.015 T1027.016 T1027.018 T1033 T1036 T1036.001 T1036.003
        T1036.005 T1049 T1056.003 T1057 T1059 T1059.001 T1059.005 T1059.006 T1059.007 T1059.011 T1069 T1069.001
        T1069.002 T1070 T1070.003 T1070.004 T1070.006 T1070.007 T1070.008 T1070.010 T1074 T1074.001 T1074.002 T1082
        T1083 T1087 T1087.001 T1087.002 T1119 T1120 T1124 T1140 T1201 T1213 T1213.006 T1217 T1480 T1480.001
        T1480.002 T1485 T1486 T1491 T1491.001 T1496 T1496.001 T1497 T1497.001 T1497.002 T1497.003 T1499 T1499.001
        T1499.002 T1499.003 T1505 T1505.001 T1505.002 T1505.003 T1518 T1518.001 T1518.002 T1560 T1560.001 T1560.002
        T1560.003 T1564 T1564.001 T1564.005 T1564.011 T1565 T1565.001 T1614 T1614.001 T1620 T1622 T1652 T1654 T1673
        T1678 T1680 T1689
        """,
    ),
    (
        "RULES",
        "the other rules, in their Windows form",
        """
        T1003 T1003.005 T1005 T1025 T1036.010 T1037 T1039 T1040 T1052 T1052.001 T1055 T1056 T1056.001 T1056.002
        T1056.004 T1072 T1080 T1092 T1098 T1098.007 T1111 T1113 T1114 T1115 T1123 T1125 T1136.001 T1176 T1176.001
        T1203 T1222 T1489 T1490 T1531 T1539 T1546 T1546.016 T1547 T1548 T1550 T1552 T1552.001 T1552.003 T1552.004
        T1553 T1553.004 T1553.006 T1554 T1555 T1555.003 T1555.005 T1556 T1556.006 T1558 T1559 T1561 T1561.001
        T1561.002 T1564.002 T1564.006 T1574 T1611 T1649 T1657 T1674 T1685 T1685.003 T1686
        """,
    ),
    (
        "PRECOMP",
        "before code runs here",
        """
        T1027.006 T1027.017 T1036.002 T1036.008 T1078 T1078.001 T1078.002 T1078.003 T1133 T1189 T1190 T1195
        T1195.001 T1195.002 T1199 T1204 T1204.001 T1204.002 T1204.004 T1564.007 T1566 T1566.001 T1566.002 T1566.003
        T1566.004 T1659 T1665 T1667 T1669 T1684 T1684.001 T1684.002
        """,
    ),
    (
        "NONE",
        "no mechanism named",
        """
        T1001 T1001.001 T1001.002 T1001.003 T1014 T1036.004 T1053 T1053.002 T1068 T1070.009 T1106 T1110.002
        T1114.003 T1129 T1132 T1132.001 T1132.002 T1176.002 T1195.003 T1200 T1204.005 T1211 T1212 T1218 T1218.015
        T1219.003 T1491.002 T1495 T1498 T1498.001 T1498.002 T1499.004 T1529 T1534 T1542 T1542.001 T1542.002
        T1542.003 T1543 T1546.018 T1553.002 T1563 T1564.003 T1564.008 T1564.012 T1565.002 T1565.003 T1569 T1573
        T1573.001 T1573.002 T1574.007 T1606 T1606.001 T1653 T1668 T1687 T1688 T1690
        """,
    ),
]
GROUP_OF = {i: name for name, _, ids in GROUPS for i in ids.split()}


def read_map(path=None):
    with open(path or MAP, encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    ix = {h: i for i, h in enumerate(rows[0])}
    return [dict(zip(ix, r)) for r in rows[1:] if r]


def grouped(path=None):
    """Every row whose Windows column says `not built`, as (id, group, row)."""
    out = []
    for r in read_map(path):
        if r["windows"] != "not built":
            continue
        g = GROUP_OF.get(r["id"])
        if g is None:
            sys.exit(f"windows-rows: row {r['id']} is in no group")
        out.append((r["id"], g, r))
    return out


def fixture_text(path=None):
    return "".join(f"{i}\t{g}\n" for i, g, _ in grouped(path))


def table(path=None):
    tab = defaultdict(Counter)
    for _, g, r in grouped(path):
        c = tab[g]
        c["rows"] += 1
        c["winonly"] += r["platforms"].strip() == "Windows"
        c[r["priority"]] += 1
        c["reach:" + r["reach"]] += 1
    total = 0
    for name, label, _ in GROUPS:
        c = tab.get(name)
        if not c:
            continue
        total += c["rows"]
        print(
            f"{name:9} {c['rows']:4}  winonly={c['winonly']:3}  P1={c['P1']:3} P2={c['P2']:3} P3={c['P3']:3}  "
            f"inmodel={c['reach:in model']:3} needsbeh={c['reach:needs behaviour']:3} "
            f"precomp={c['reach:pre-compromise']:3} oor={c['reach:out of reach']:3}  {label}"
        )
    print("total", total)


def main(argv):
    global MAP, FIXTURE
    while len(argv) >= 2 and argv[0] in ("--map", "--fixture"):
        if argv[0] == "--map":
            MAP = argv[1]
        else:
            FIXTURE = argv[1]
        argv = argv[2:]
    if not argv:
        table()
    elif argv[0] == "--rows" and len(argv) == 2:
        print(" ".join(i for i, g, _ in grouped() if g == argv[1]))
    elif argv[0] == "--write":
        with open(FIXTURE, "w", encoding="utf-8") as f:
            f.write(fixture_text())
        print(f"windows-rows: wrote {len(grouped())} rows")
    elif argv[0] == "--check":
        want = fixture_text()
        try:
            with open(FIXTURE, encoding="utf-8") as f:
                have = f.read()
        except FileNotFoundError:
            have = ""
        if want != have:
            a, b = set(want.splitlines()), set(have.splitlines())
            for line in sorted(a - b):
                print(f"windows-rows: the map has, the fixture lacks: {line!r}")
            for line in sorted(b - a):
                print(f"windows-rows: the fixture has, the map lacks: {line!r}")
            if a == b:
                print("windows-rows: the same rows in another order")
            sys.exit(1)
        print(f"windows-rows: ok, {len(want.splitlines())} rows")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
