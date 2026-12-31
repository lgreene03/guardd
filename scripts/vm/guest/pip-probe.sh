#!/bin/sh
# Diagnosis, inside the guest as admin: when pip builds a
# Python package from source, which process runs the package's own build
# code, and what in its exec marks it? eslogger records every exec, with
# its environment, while pip installs a local package with no index and no
# build isolation into a scratch folder, so nothing is downloaded and
# nothing outside the scratch folder changes. Prints the execs under pip
# and the names, never values, of the build-related variables each had.
set -u
dir="$(mktemp -d /tmp/pip-probe.XXXXXX)"
mkdir -p "$dir/pkg/pipprobe"
cat > "$dir/pkg/setup.py" <<'EOF'
from setuptools import setup
setup(name="pipprobe", version="0.1.0", packages=["pipprobe"])
EOF
echo "" > "$dir/pkg/pipprobe/__init__.py"
# A second package declaring its build backend, which pip builds through the
# PEP 517 hooks rather than by running setup.py itself.
mkdir -p "$dir/pkg517/pipprobe517"
cat > "$dir/pkg517/pyproject.toml" <<'EOF'
[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"
EOF
cat > "$dir/pkg517/setup.py" <<'EOF'
from setuptools import setup
setup(name="pipprobe517", version="0.1.0", packages=["pipprobe517"])
EOF
echo "" > "$dir/pkg517/pipprobe517/__init__.py"
# In a session of its own: eslogger suppresses every process in its own
# process group (man eslogger), which a plain background job shares with
# the commands it is meant to watch.
sudo perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec @ARGV or die' \
	sh -c "exec eslogger exec > '$dir/exec.json' 2> '$dir/eslogger.err'" < /dev/null
sleep 3
/usr/bin/python3 -m pip install --no-index --no-build-isolation --no-deps --target "$dir/t" "$dir/pkg" > "$dir/pip.out" 2>&1
echo "pip exit: $?"
/usr/bin/python3 -m pip install --no-index --no-build-isolation --no-deps --target "$dir/t517" "$dir/pkg517" >> "$dir/pip.out" 2>&1
echo "pip (PEP 517) exit: $?"
/usr/bin/python3 -m pip --version
sleep 2
sudo pkill -TERM -f '^eslogger'
sleep 2
pgrep -x eslogger > /dev/null && echo "eslogger still running" || echo "eslogger stopped"
tail -n 2 "$dir/pip.out"
echo "exec lines: $(wc -l < "$dir/exec.json" | tr -d ' '); stderr: $(head -c 200 "$dir/eslogger.err")"
/usr/bin/python3 -I - "$dir/exec.json" <<'EOF'
import collections, json, sys
seen = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    try:
        seen[json.loads(line)["event"]["exec"]["target"]["executable"]["path"]] += 1
    except (ValueError, KeyError):
        pass
print("execs by program:", seen.most_common(12))
for line in open(sys.argv[1], errors="replace"):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    x = e.get("event", {}).get("exec")
    if not x:
        continue
    args = x.get("args", [])
    if not any("pip" in a or "setup.py" in a or "_in_process" in a or "build_meta" in a for a in args):
        continue
    names = [v.split("=", 1)[0] for v in x.get("env", [])]
    marks = [n for n in names if n.startswith(("PEP517", "PIP_", "_PYPROJECT", "SETUPTOOLS", "DISTUTILS", "PYTHON"))]
    short = [a if len(a) < 90 else a[:87] + "..." for a in args[:4]]
    print(x["target"]["executable"]["path"], short, "env:", marks)
EOF
sudo rm -rf "$dir"
