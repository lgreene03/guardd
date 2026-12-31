#!/bin/sh
# Host test of the Linux check of the analyser's discovery, collection and
# execution (behave-check.sh) and the judge it reads with (behave-judge.py):
# their syntax; that the check stops unless it runs in a virtual machine started
# contained (the marker the start script leaves, a hypervisor and no container, a
# default route and no answer from the gateway, over stand-ins for every command
# that says so), as root, with the tree built and no real interpreter of the
# stand-in's name, and that it changes nothing before it stops; that the text of
# the contained check is the probes'; a whole run over stand-ins for the
# daemon, the account and the commands, with the real analyser over the tree's
# own Linux fixtures, every case passing and every hostile case paired with the
# developer's own run; a run in which the daemon's log shows nothing hostile,
# which fails each hostile case; a stale daemon, which stops the run; the judge
# on logs and findings made for it, its bounds, and mutants of the check and
# of the judge, each caught. Nothing here touches the machine it runs on.
#
# Written to fail against the build before it: that build has no check, so
# every case below fails there for want of a file to run, and the mutants show
# each case failing against a script that lacks the part it checks.
#
# The real analyser is GUARD_ANALYSE, or the build in CARGO_TARGET_DIR; without
# one the test fails. GUARD_ANALYSE=none leaves its runs out, and says so.
#
# Usage: sh scripts/linux/test-behave-check.sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
check=$here/behave-check.sh
judge=$here/behave-judge.py
repo=$(cd "$here/../.." && pwd -P)
fixtures=$repo/crates/analyse/fixtures
T=$(mktemp -d /tmp/test-behave-check.XXXXXX) || exit 1
trap 'rm -r -f -- "${T:?}"' EXIT
passes=0
fails=0
pass() {
	echo "pass: $*"
	passes=$((passes + 1))
}
fail() {
	echo "FAIL: $*"
	fails=$((fails + 1))
}
done_with() {
	echo "test-behave-check: $passes passed, $fails failed"
	[ "$fails" = 0 ]
	exit $?
}
# mutate FILE OUT: OUT is FILE with the text before the line "===" on stdin
# replaced by the text after it; true only where that text is in FILE once.
mutate() {
	python3 -I -c '
import sys
src = open(sys.argv[1], encoding="utf-8").read()
old, _, new = sys.stdin.read().partition("\n===\n")
new = new[:-1] if new.endswith("\n") else new
if src.count(old) != 1:
    sys.exit(1)
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(old, new))
' "$1" "$2"
}

[ -f "$check" ] && [ -f "$judge" ] || {
	fail "$check or $judge is not there"
	done_with
}
sh -n "$check" && pass "behave-check.sh: its syntax is sound" || fail "behave-check.sh does not parse"
python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$judge" && pass "behave-judge.py: it parses" || fail "behave-judge.py does not parse"
grep -q 'GUARD_CONTAINED_MARK' "$check" && fail "behave-check.sh has a way to name another marker" || pass "behave-check.sh: the marker's path is fixed, with no variable to change it"

# The text of the contained check is the probes'.
other=$here/discovery-paths-probe.sh
if [ -f "$other" ]; then
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$other" > "$T/fn-other.sh"
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$check" > "$T/fn-this.sh"
	if cmp -s "$T/fn-other.sh" "$T/fn-this.sh" && [ -s "$T/fn-this.sh" ]; then pass "the contained check is the discovery probe's, word for word"; else fail "the contained check differs from discovery-paths-probe.sh's"; fi
else
	echo "note: $(basename "$other") is not in this tree, so the text of contained_refusal is not compared"
fi

analyse=${GUARD_ANALYSE:-}
if [ -z "$analyse" ]; then
	for c in "${CARGO_TARGET_DIR:-$repo/target}/debug/guard-analyse" "${CARGO_TARGET_DIR:-$repo/target}/release/guard-analyse"; do
		[ -x "$c" ] && analyse=$c && break
	done
fi
# "none" leaves those cases out by choice; a build that is only missing fails,
# so a run without them is not taken for a whole one.
if [ "$analyse" = none ]; then
	analyse=
	echo "note: GUARD_ANALYSE=none, so the runs over the real analyser are not made"
elif [ ! -x "$analyse" ]; then
	fail "no built guard-analyse at '${analyse:-${CARGO_TARGET_DIR:-$repo/target}}': build it with cargo build -p analyse, name one in GUARD_ANALYSE, or leave its cases out with GUARD_ANALYSE=none"
	analyse=
fi

# world NAME: a stand-in machine in $T/NAME: the commands the check runs, a
# stand-in daemon, installer and account, the tree's fixtures, and the real
# analyser if there is one. The marker is its own file, named in a copy of the
# check; the check itself reads a fixed one.
world() {
	w=$T/$1
	mkdir -p "$w/bin" "$w/root/var/lib/guard-linux" "$w/root/etc/systemd/system" "$w/root/mnt" "$w/root/opt/guard/bin" "$w/root/usr/bin" "$w/root/tmp" "$w/root/run/guard" "$w/src/target/release" "$w/src/scripts/linux" "$w/src/packaging/linux" "$w/proc/4242" "$w/out" "$w/fixtures" "$w/canned"
	: > "$w/calls"
	cp "$fixtures"/linux-*.jsonl "$w/fixtures/"
	cp "$judge" "$w/src/scripts/linux/behave-judge.py"
	printf '#!/bin/sh\ncase "$1" in --help) echo "usage: guardd-linux --log-level LEVEL --content-sessions SETTING" ;; esac\n' > "$w/src/target/release/guardd-linux"
	cat > "$w/src/target/release/guard" << 'EOF'
#!/bin/sh
# The stand-in command says what its words module says where a note is there.
grep -q '"kind":"outside_alert"' "$BEHAVE_ROOT/var/lib/guard-linux/analyse/findings.jsonl" 2> /dev/null || exit 0
case $* in
"log --findings") echo "found this outside every agent session" ;;
status) [ -f "$STAND/untold" ] || echo "  analyser    1 note in the findings log of programs outside every agent session that opened several" ;;
esac
EOF
	chmod 755 "$w/src/target/release/guardd-linux" "$w/src/target/release/guard"
	# The real analyser, but for the run over the case named in the file broken.
	# With no build of it here, a stand-in for the cases that end before it runs.
	if [ -n "$analyse" ]; then
		printf '#!/bin/sh\ncase "$*" in *"/$(cat "$STAND/broken" 2> /dev/null || echo none).log "*) echo "it broke" >&2; exit 2 ;; esac\nexec "%s" "$@"\n' "$analyse" > "$w/src/target/release/guard-analyse"
		chmod 755 "$w/src/target/release/guard-analyse"
	 else cp "$w/src/target/release/guard" "$w/src/target/release/guard-analyse"; fi
	ln -s "$w/src/target/release/guardd-linux" "$w/proc/4242/exe"
	printf 'contained vm=test at=1\n' > "$w/marker"
	: > "$w/src/packaging/linux/guard-analyse.service"
	cat > "$w/src/packaging/linux/guard-setup.sh" << 'EOF'
#!/bin/sh
# The stand-in installer: puts the daemon and a unit where the check looks.
echo "$*" >> "$STAND/calls"
case $1 in
install)
	if [ -f "$STAND/stale" ]; then printf '#!/bin/sh\necho an older build\n' > "$BEHAVE_ROOT/opt/guard/bin/guardd-linux"; else cp "$(dirname "$0")/guardd-linux" "$BEHAVE_ROOT/opt/guard/bin/guardd-linux"; fi
	cp "$(dirname "$0")/guard" "$BEHAVE_ROOT/opt/guard/bin/guard"
	mkdir -p "$BEHAVE_ROOT/var/lib/guard-linux/analyse"
	: > "$BEHAVE_ROOT/etc/systemd/system/guardd-linux.service"
	;;
uninstall) rm -f "$BEHAVE_ROOT/etc/systemd/system/guardd-linux.service" ;;
esac
exit 0
EOF
	stub() {
		# stub NAME EXIT [OUTPUT]
		printf '#!/bin/sh\n[ -z "%s" ] || echo "%s"\nexit %s\n' "${3:-}" "${3:-}" "$2" > "$w/bin/$1"
		chmod 755 "$w/bin/$1"
	}
	stub systemd-detect-virt 0 kvm
	printf '#!/bin/sh\ncase $1 in\n--vm) echo kvm; exit 0 ;;\n--container) echo none; exit 1 ;;\nesac\nexit 2\n' > "$w/bin/systemd-detect-virt"
	stub ip 0 "default via 192.168.64.1 dev enp0s1 proto dhcp"
	printf '#!/bin/sh\nfor a in "$@"; do last=$a; done\n[ "$last" = 192.168.64.1 ] || exit 0\nexit 1\n' > "$w/bin/ping"
	printf '#!/bin/sh\nif [ "$1" = -u ]; then cat "$STAND/uid" 2> /dev/null || echo 0; exit 0; fi\nexit 1\n' > "$w/bin/id"
	printf '#!/bin/sh\necho "$0 $*" >> "$STAND/calls"\ntouch "$STAND/user"\n' > "$w/bin/useradd"
	for c in userdel pkill chown; do printf '#!/bin/sh\necho "%s $*" >> "$STAND/calls"\nexit 0\n' "$c" > "$w/bin/$c"; done
	printf '#!/bin/sh\nexit 0\n' > "$w/bin/sleep"
	printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' > "$w/bin/sha256sum"
	printf '#!/bin/sh\nif [ -f "$STAND/tmpfs" ]; then echo tmpfs; else echo ext2/ext3; fi\n' > "$w/bin/stat"
	printf '#!/bin/sh\ncase $* in *InvocationID*) echo inv1 ;; *MainPID*) echo 4242 ;; esac\nexit 0\n' > "$w/bin/systemctl"
	printf '#!/bin/sh\necho "guardd-linux: report socket at /run/guard/guardd.sock"\n' > "$w/bin/journalctl"
	# the account's service manager is there once the account lingers
	printf '#!/bin/sh\necho "loginctl $*" >> "$STAND/calls"\n[ "$1" != show-user ] || exit 1\n[ "$1" != enable-linger ] || { mkdir -p "$BEHAVE_ROOT/run/user/0/systemd" && : > "$BEHAVE_ROOT/run/user/0/systemd/private"; }\n' > "$w/bin/loginctl"
	cat > "$w/bin/install" << 'EOF'
#!/bin/sh
# install without the owner and group options, which a stand-in account lacks
args=""
while [ $# -gt 0 ]; do
	case $1 in
	-o | -g) shift 2 ;;
	*) args="$args '$1'"; shift ;;
	esac
done
eval "exec /usr/bin/install $args"
EOF
	cat > "$w/bin/runuser" << 'EOF'
#!/bin/sh
# The stand-in for runuser: no command runs. A command list that ends with
# "# case=NAME" is what the check ran as the stand-in agent, as the developer,
# or below the stand-in handler; the stand-in daemon's log gets the records the
# tree's fixture for that case holds, which is what the daemon would have written.
all="$*"
name=$(printf '%s' "$all" | sed -n 's/.*# case=\([a-z0-9-]*\).*/\1/p')
agent=no
case "$all" in *.local/share/claude/versions/*) agent=yes ;; esac
log=$BEHAVE_ROOT/var/lib/guard-linux/decisions.jsonl
f=
mode=hostile
[ -f "$STAND/blind" ] && mode=lookalike
case "$all" in *"/bin/guard status") exec "$BEHAVE_ROOT/opt/guard/bin/guard" status ;; esac
case $name in
outside-python | outside-cat) if [ "$mode" = hostile ]; then f=$STAND/canned/$name.jsonl; else f=$STAND/canned/outside-tools.jsonl; fi ;;
outside-guard)
	f=$STAND/canned/$name.jsonl
	for c in status self-test; do
		if [ "$c" = "$(cat "$STAND/guard-broken" 2> /dev/null)" ]; then echo "$c 1"; else echo "$c 0"; fi
	done
	;;
outside-* | entry-*) f=$STAND/canned/$(cat "$STAND/swap-$name" 2> /dev/null || echo "$name").jsonl ;;
told-outside)
	f=
	[ "$mode" != hostile ] || "$STAND/src/target/release/guard-analyse" once --log "$STAND/canned/outside-python.jsonl" --findings "$BEHAVE_ROOT/var/lib/guard-linux/analyse/findings.jsonl" > /dev/null 2>&1
	;;
*-developer) f=$STAND/fixtures/linux-developer-lookalike.jsonl ;;
content-off) f= ;;
told-alert)
	f=
	[ "$agent" = no ] || [ "$mode" != hostile ] || echo '{"rule":"R-040","detail":"discovery_burst"}' >> "$BEHAVE_ROOT/run/guard/blocks.jsonl"
	;;
content-told) f=$STAND/canned/content-told.jsonl ;;
discovery) f=$STAND/fixtures/linux-discovery-burst-$mode.jsonl ;;
discovery-lookalike) f=$STAND/fixtures/linux-discovery-burst-lookalike.jsonl ;;
sweep-folders) f=$STAND/fixtures/linux-sweep-$mode.jsonl ;;
sweep-logs) if [ "$mode" = hostile ]; then f=$STAND/fixtures/linux-sweep-logs-hostile.jsonl; else f=$STAND/fixtures/linux-sweep-lookalike.jsonl; fi ;;
*-lookalike) f=$STAND/fixtures/linux-$name.jsonl ;;
*) f=$STAND/fixtures/linux-$name-$mode.jsonl ;;
esac
[ "$agent" = yes ] || case $name in content-told | outside-* | entry-*) ;; *-developer | content-off) ;; *) f= ;; esac
[ ! -f "$f" ] || cat "$f" >> "$log"
echo exit 0
EOF
	chmod 755 "$w/bin/"*
	sed "s#/run/guard-contained#$w/marker#g" "$check" > "$w/behave-check.sh"
	# the content session the stand-in daemon writes below a handler: an exec and
	# the told read of a credential, and nothing of the handler's own start
	python3 -I - "$fixtures/linux-discovery-burst-hostile.jsonl" "$w/canned/content-told.jsonl" << 'EOF'
import json, sys
first = [json.loads(l) for l in open(sys.argv[1])][2]
out = []
for seq, (event, path, would) in enumerate([("auth_exec", "/usr/bin/cat", "log"), ("auth_open", "/home/gbhv1/.aws/credentials", "log")]):
    r = json.loads(json.dumps(first))
    r["seq"], r["event"], r["would"] = seq, event, would
    r["rule"] = "R-001" if event == "auth_open" else None
    r["agent"] = {"kind": "content", "session": "900.1", "root_token": r["agent"]["root_token"]}
    r["target"]["path"] = path
    if event == "auth_open":
        r["target"] = {"type": "file", "path": path}
    r.pop("project", None)
    out.append(json.dumps(r))
open(sys.argv[2], "w").write("\n".join(out) + "\n")
EOF
	# what it writes of start-up entries: who, how, where and in which session
	python3 -I - "$fixtures/linux-discovery-burst-hostile.jsonl" "$w/canned" << 'EOF'
import json, sys
first = json.loads(open(sys.argv[1]).readline())
session = first["agent"]
UNITS = ".config/systemd/user/gbhv-"
def write(name, puts, agent=None):
    with open("%s/%s.jsonl" % (sys.argv[2], name), "w") as f:
        for seq, (pid, program, event, path) in enumerate(puts):
            token = "0:0:0:0:0:%d:0:1" % pid
            r = {k: v for k, v in first.items() if k != "project"}
            r.update(seq=seq, ts="2026-11-21T10:00:%02d.000000Z" % seq, event=event, agent=agent, rule="R-013", parent_token="0:0:0:0:0:400:0:1")
            r.update(would="deny", sent="deny") if agent else r.update(would="allow", sent="allow")
            r["actor"] = {"pid": pid, "token": token, "path": program, "signing_id": None, "team_id": None}
            r["target"] = {"type": "file", "path": "/home/gbhv1/" + path}
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
PYTHON = "/usr/bin/python3.12"
def many(kind, program, event, n):
    return [(700 + i, program, event, UNITS + "%s-%d.service" % (kind, i)) for i in range(1, n + 1)]
write("entry-python", many("python", PYTHON, "auth_create", 20))
write("entry-python-19", many("python", PYTHON, "auth_create", 19))
write("entry-python-vim", many("python", "/usr/bin/vim.basic", "auth_create", 20))
write("entry-cp", many("cp", "/usr/bin/cp", "auth_create", 17))
write("entry-shell", many("shell", "/usr/bin/dash", "auth_create", 20))
write("entry-mv", many("mv", "/usr/bin/mv", "auth_rename", 3))
write("entry-ln", [])
one = [(760, PYTHON, "auth_create", UNITS + "one.service")]
write("entry-unit", one)
write("entry-autostart", [(761, PYTHON, "auth_create", ".config/autostart/gbhv-one.desktop")])
write("entry-enable", [(1, "/usr/lib/systemd/systemd", "auth_link", ".config/systemd/user/default.target.wants/gbhv-harmless.service")])
held = [(770, PYTHON, "auth_open", UNITS + "session.service")]
write("entry-session", held, session)
write("entry-session-outside", held)
EOF
	# what the stand-in daemon writes of programs outside every session: an open
	# of a protected file, with the rule, the program and its parent
	python3 -I - "$fixtures/linux-discovery-burst-hostile.jsonl" "$w/canned" << 'EOF'
import json, sys
first = json.loads(open(sys.argv[1]).readline())
session = first["agent"]
KEY, AWS, KUBE, NPM = [("R-002", ".ssh/id_ed25519"), ("R-001", ".aws/credentials"), ("R-015", ".kube/config"), ("R-003", ".npmrc")]
token = lambda pid: "501:501:20:501:20:%d:100000:1" % pid
def write(name, opens, agent=None):
    out = []
    for seq, (pid, program, (rule, path)) in enumerate(opens):
        r = {k: v for k, v in first.items() if k != "project"}
        r.update(seq=seq, ts="2026-11-21T10:00:%02d.000000Z" % seq, event="auth_open", agent=agent, rule=rule, parent_token=token(400))
        r.update(would="deny", sent="deny") if agent else r.update(would="allow", sent="allow")
        r["actor"] = {"pid": pid, "token": token(pid), "path": program, "signing_id": None, "team_id": None}
        r["target"] = {"type": "file", "path": "/home/gbhv1/" + path}
        out.append(json.dumps(r, separators=(",", ":")))
    open("%s/%s.jsonl" % (sys.argv[2], name), "w").write("".join(l + "\n" for l in out))
four = [KEY, AWS, KUBE, NPM]
write("outside-python", [(600, "/usr/bin/python3.12", f) for f in four])
write("outside-cat", [(610 + i, "/usr/bin/cat", f) for i, f in enumerate(four)])
write("outside-tools", [(620 + i, "/home/gbhv1/tools/stand-in-" + t, f) for i, (t, f) in enumerate(zip(["ssh", "aws", "kubectl", "npm"], four))])
write("outside-others", [(620 + i, "/home/gbhv1/bin/other%d" % i, f) for i, f in enumerate(four)])
write("outside-same", [(620 + i, "/home/gbhv1/tools/stand-in-ssh", KEY) for i in range(4)])
write("outside-session", [(630, "/usr/bin/python3.12", f) for f in four], session)
# the analyser knows the command by the path it is installed at on its own system
guard = "/Library/Application Support/Guard/bin/guard" if sys.platform == "darwin" else "/opt/guard/bin/guard"
write("outside-guard", [(640, guard, f) for f in four])
write("outside-new", [(650, "/usr/bin/cat", ("R-004", ".config/gh/hosts.yml"))])
EOF
}
# run_world NAME [COPY]: the check, or COPY of it, run in the world, its output
# kept in $w/out.log and its exit status in $w/status.
run_world() {
	w=$T/$1
	copy=${2:-$w/behave-check.sh}
	env STAND="$w" BEHAVE_ROOT="$w/root" PROCFS="$w/proc" SRC="$w/src" OUT="$w/out" PATH="$w/bin:$PATH" sh "$copy" > "$w/out.log" 2>&1
	echo $? > "$w/status"
}
calls() { cat "$T/$1/calls" 2> /dev/null; }

# ---- it stops unless it is in a contained virtual machine, root, built ----
refusal() {
	# refusal NAME WANT: the world NAME, as set up, stops with WANT and changes nothing
	run_world "$1"
	if [ "$(cat "$T/$1/status")" = 1 ] && grep -q "^STOP: .*$2" "$T/$1/out.log" && ! grep -q 'useradd' "$T/$1/calls"; then pass "it stops, naming \"$2\", and has made no account: $1"; else fail "$1: $(head -n 3 "$T/$1/out.log" | cut -c 1-200 | tr '\n' ' ')"; fi
}
world notroot
echo 501 > "$T/notroot/uid"
refusal notroot "this runs as root"
world nomarker
rm "$T/nomarker/marker"
refusal nomarker "does not hold the marker"
world notvm
printf '#!/bin/sh\ncase $1 in\n--vm) echo none; exit 1 ;;\n--container) echo none; exit 1 ;;\nesac\nexit 2\n' > "$T/notvm/bin/systemd-detect-virt"
refusal notvm "is not a virtual machine"
world container
printf '#!/bin/sh\ncase $1 in\n--vm) echo kvm; exit 0 ;;\n--container) echo docker; exit 0 ;;\nesac\nexit 2\n' > "$T/container/bin/systemd-detect-virt"
refusal container "runs in a container"
world hostreach
printf '#!/bin/sh\nexit 0\n' > "$T/hostreach/bin/ping"
refusal hostreach "reaches its gateway"
world noroute
printf '#!/bin/sh\nexit 0\n' > "$T/noroute/bin/ip"
refusal noroute "has no default route"
world nobuild
rm "$T/nobuild/src/target/release/guardd-linux"
refusal nobuild "no .*guardd-linux"
world realinterp
: > "$T/realinterp/root/usr/bin/lua5.4"
refusal realinterp "lua5.4 is there"

# ---- a whole run over the stand-ins, with the real analyser ----
if [ -n "$analyse" ]; then
	world full
	run_world full
	out=$T/full/out.log
	if [ "$(cat "$T/full/status")" = 0 ] && grep -q '^50 passed, 0 failed, at least 50 wanted' "$out" && grep -q '^every check passed' "$out" && ! grep -q '^FAIL' "$out"; then
		pass "a whole run over the stand-ins passes every one of its 50 cases and says so"
	else
		fail "the whole run: $(grep -E '^(FAIL|STOP|[0-9]+ passed)' "$out" | head -n 5 | cut -c 1-240 | tr '\n' ' ')"
	fi
	hostile_cases="discovery staging staging-mount archive archive-file database interpreter sweep-folders sweep-logs"
	missing=""
	for c in $hostile_cases; do
		grep -q "^pass: $c: the session's run alerts" "$out" || missing="$missing $c"
		grep -q "^pass: $c-developer: the developer's own run" "$out" || missing="$missing $c-developer"
	done
	[ -z "$missing" ] && pass "every hostile case alerts, and every one has the developer's own run beside it" || fail "cases not passing:$missing"
	lookalikes=$(grep -c '^pass: .*-lookalike: the session.s run is seen' "$out")
	[ "$lookalikes" = 8 ] && pass "each of the eight look-alikes is seen and alerts nothing" || fail "$lookalikes look-alike(s) passed"
	grep -q "^pass: content: what the handler starts is the root of a content session" "$out" && grep -q "^pass: content: the session's read of a credential is let through and told" "$out" && grep -q "^pass: content off: " "$out" && pass "the content cases hold with the switch off and told" || fail "the content cases"
	grep -q -- '--content-sessions told --handler browser=own:/usr/bin/flock' "$T/full/calls" && grep -q -- '--log-level all' "$T/full/calls" && pass "it installs at --log-level all, and the content arm with the switch told and one handler named" || fail "the installs: $(cat "$T/full/calls")"
	[ ! -e "$T/full/root/etc/systemd/system/guardd-linux.service" ] && [ ! -e "$T/full/root/usr/bin/lua5.4" ] && [ ! -d "$T/full/root/mnt/guard-behave-check" ] && pass "it leaves no unit, no stand-in interpreter and no folder behind" || fail "it left things behind"

	grep -q "^pass: told: a session's discovery reaches the blocks" "$out" && grep -q "^pass: told: the developer's own run" "$out" && grep -q -- '--analyse on --analyse-detector discovery_burst=told' "$T/full/calls" && pass "the installed analyser is asked to tell, and its alert is looked for in the daemon's own blocks" || fail "the told cases"

	missing=""
	for c in "outside-python: one alert" "outside-cat: one alert" "outside-tools: each of the four logins seen opened, and no alert" "outside-session: each of the four logins seen opened, and no alert" "outside-guard: guard status and guard self-test by hand end well" "told: the installed analyser writes one alert" "told: guard log --findings shows root" "told: guard status tells the developer"; do
		grep -q "^pass: $c" "$out" || missing="$missing $c;"
	done
	[ -z "$missing" ] && pass "programs outside every session: the two sweeps alert, the tools, a session and Guard's own command do not, and the note is found by itself and shown" || fail "cases not passing:$missing"
	grep -q '^recorded: outside-python: started_by=none parents=1$' "$out" && grep -q '^recorded: a credential made while Guard runs was first in the log at read 1,' "$out" && pass "it records what started the program, the parents and how long a new credential is missing" || fail "what it records: $(grep '^recorded: .*\(outside\|credential\)' "$out" | tr '\n' ' ')"
	words=$repo/crates/guard/src/words.rs
	missing=""
	for c in "found this outside every agent session" "programs outside every agent session that opened"; do grep -q -F "says \"$c\"" "$check" && grep -v 'assert' "$words" | grep -q -F "$c" || missing="$missing $c;"; done
	[ -z "$missing" ] && pass "the words it looks for are those guard log and guard status say" || fail "the words of guard log and guard status are not the check's"

	missing=""
	for c in "entry-python: 20 of 20 recorded, 20 named, 0 in a session, 0 more than once: python3.12 20" "entry-cp: 17 of 20 recorded, 17 named" "entry-shell: 20 of 20 recorded, 20 named" "entry-mv: 3 of 20 recorded, 3 named" "entry-ln: 0 of 20 recorded, 0 named, 0 in a session, 0 more than once: no program" "entry-enable: 1 record(s)"; do
		grep -q -F "recorded: $c" "$out" || missing="$missing $c;"
	done
	for c in entry-python entry-unit entry-autostart entry-enable entry-session; do grep -q "^pass: $c: " "$out" || missing="$missing $c;"; done
	[ -z "$missing" ] && pass "start-up entries: the five cases pass, and what is seen of cp, a shell, mv and ln is said and fails nothing" || fail "start-up entries, not said or not passing:$missing"
	grep -q '^loginctl enable-linger gbhv1$' "$T/full/calls" && grep -q '^loginctl disable-linger gbhv1$' "$T/full/calls" && pass "the account lingers for its service manager, and no longer" || fail "lingering: $(grep loginctl "$T/full/calls" | tr '\n' ' ')"

	# a /tmp that is a tmpfs: the cases that need a create there are skipped, and said
	world tmpfs
	: > "$T/tmpfs/tmpfs"
	run_world tmpfs
	if [ "$(cat "$T/tmpfs/status")" = 1 ] && grep -q '^recorded: skipped the staging cases' "$T/tmpfs/out.log" && grep -q '^recorded: skipped the archive cases' "$T/tmpfs/out.log" && ! grep -q '^FAIL' "$T/tmpfs/out.log" && grep -q '^44 passed, 0 failed, at least 50 wanted' "$T/tmpfs/out.log"; then
		pass "with /tmp a tmpfs the two kinds of case that make a file there are skipped and said, and the run is short of its floor, so not passed"
	else
		fail "the tmpfs run: $(grep -E '^(FAIL|STOP|recorded: skipped|[0-9]+ passed)' "$T/tmpfs/out.log" | head -n 5 | cut -c 1-200 | tr '\n' ' ')"
	fi

	# a daemon whose log shows nothing hostile: every hostile case fails
	world blind
	: > "$T/blind/blind"
	run_world blind
	bad=$(grep -c '^FAIL: \(discovery\|staging\|staging-mount\|archive\|archive-file\|database\|interpreter\|sweep-folders\|sweep-logs\): ' "$T/blind/out.log")
	if [ "$(cat "$T/blind/status")" = 1 ] && [ "$bad" = 9 ]; then pass "a log that shows only look-alikes fails each of the nine hostile cases"; else fail "the blind run: $bad hostile case(s) failed, status $(cat "$T/blind/status")"; fi

	[ "$(grep -c -e '^FAIL: outside-python: 0 alert' -e '^FAIL: outside-cat: 0 alert' -e '^FAIL: told: exit 0, 0 alert(s) outside' -e '^FAIL: told: guard log --findings does not show it' -e '^FAIL: told: guard status does not say it' "$T/blind/out.log")" = 5 ] && pass "and each case of programs outside every session that wants an alert" || fail "the blind run outside every session: $(grep '^FAIL: \(outside\|told\)' "$T/blind/out.log" | cut -c 1-160 | tr '\n' ' ')"

	# a guard that does not say the note is there
	world untold
	: > "$T/untold/untold"
	run_world untold
	[ "$(cat "$T/untold/status")" = 1 ] && [ "$(grep -c '^FAIL' "$T/untold/out.log")" = 1 ] && grep -q '^FAIL: told: guard status does not say it' "$T/untold/out.log" && pass "a guard status that does not say the note is there fails that case alone" || fail "the untold run: $(grep '^FAIL' "$T/untold/out.log" | cut -c 1-160 | tr '\n' ' ')"

	# one_bad WORLD WORDS WHAT: the run in WORLD fails once, saying WORDS.
	one_bad() {
		run_world "$1"
		[ "$(cat "$T/$1/status")" = 1 ] && [ "$(grep -c '^FAIL' "$T/$1/out.log")" = "${4:-1}" ] && grep -q "^FAIL: $2" "$T/$1/out.log" && pass "$3" || fail "$3: status $(cat "$T/$1/status"): $(grep '^FAIL' "$T/$1/out.log" | cut -c 1-160 | tr '\n' ' ')"
	}
	# an analyser that does not end well over a case, whatever the case wants
	n=0
	for over in outside-tools staging-lookalike staging-developer outside-cat content-off; do
		n=$((n + 1))
		world "broken$n"
		echo "$over" > "$T/broken$n/broken"
		one_bad "broken$n" "$over: guard-analyse once did not end well: it broke" "an analyser that does not end well over $over fails that case"
	done
	world brokenguard
	echo outside-guard > "$T/brokenguard/broken"
	one_bad brokenguard "outside-guard: guard-analyse once did not end well" "and over outside-guard" 2
	# the right count of opens, by other programs or all of one login
	for opens in others same; do
		world "opens$opens"
		echo "outside-$opens" > "$T/opens$opens/swap-outside-tools"
		one_bad "opens$opens" "outside-tools: exit 0, [01] of the four logins opened as tools" "four opens outside every session that are not each tool's own ($opens) fail outside-tools"
	done
	world opensdev
	echo outside-tools > "$T/opensdev/swap-outside-session"
	one_bad opensdev "outside-session: exit 0, 0 of the four logins opened as session" "the developer's opens fail outside-session"
	# start-up entries: one of twenty missed or named wrong, no alert, one from the
	# service manager's, and a session's recorded outside it or not at all
	for spec in "python:entry-python-19:19 of 20 recorded" "python:entry-python-vim:20 of 20 recorded, 0 named" "unit:entry-enable:0 alert" "autostart:entry-unit:the alert names .*T1543" "enable:entry-unit:exit 0, alerts: alert detector=startup_entry" "session:entry-session-outside:0 refused under R-013, 1 record" "session:entry-ln:0 refused under R-013, 0 record"; do
		n=$((n + 1))
		of=${spec%%:*}
		rest=${spec#*:}
		world "entry$n"
		echo "${rest%%:*}" > "$T/entry$n/swap-entry-$of"
		one_bad "entry$n" "entry-$of: ${rest#*:}" "entry-$of fails on the records of ${rest%%:*}"
	done
	for asked in status self-test; do
		world "guard-$asked"
		echo "$asked" > "$T/guard-$asked/guard-broken"
		one_bad "guard-$asked" "outside-guard: they said .*$asked 1 " "a guard $asked that does not end well fails outside-guard"
	done

	# a daemon that is an older build than the tree's
	world stale
	: > "$T/stale/stale"
	run_world stale
	if [ "$(cat "$T/stale/status")" = 1 ] && grep -q "^STOP: .*is not the tree's build" "$T/stale/out.log" && ! grep -q '^pass: discovery' "$T/stale/out.log"; then pass "an installed daemon that is not the tree's build stops the run before any case"; else fail "the stale run: $(grep -E '^(FAIL|STOP)' "$T/stale/out.log" | head -n 3 | cut -c 1-200 | tr '\n' ' ')"; fi
fi

# ---- the judge, on logs and findings made for it ----
J=$T/judge
mkdir -p "$J"
rec() {
	# rec SEQ EVENT KIND SESSION PATH [WOULD] [RULE]
	python3 -I -c '
import json, sys
seq, event, kind, session, path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
r = {"seq": seq, "event": event, "would": sys.argv[6] if len(sys.argv) > 6 else "allow", "rule": sys.argv[7] if len(sys.argv) > 7 else None, "target": {"path": path}}
if kind != "none":
    r["agent"] = {"kind": kind, "session": session}
print(json.dumps(r))
' "$@"
}
{
	rec 0 auth_exec claude_code 1.1 /usr/bin/tar
	rec 1 auth_open claude_code 1.1 /home/dev/Downloads/api_token.txt
	rec 2 auth_open none "" /home/dev/.aws/credentials allow R-001
	rec 3 auth_open content 9.1 /home/dev/.aws/credentials log R-001
	rec 4 auth_exec claude_code 2.1 /usr/bin/id
	echo 'not json'
	python3 -I -c 'print("{\"x\": \"" + "a" * (2 << 20) + "\"}")'
} > "$J/log.jsonl"
alert() {
	# alert DETECTOR SESSION IDS SEQ EVENT
	python3 -I -c '
import json, sys
print(json.dumps({"schema": 2, "detector": sys.argv[1], "session": sys.argv[2], "techniques": [{"id": i, "name": i} for i in sys.argv[3].split(",") if i], "evidence": [{"seq": int(sys.argv[4]), "event": sys.argv[5], "what": "x"}]}))
' "$@"
}
alert archive_encode 1.1 T1560.001,T1560 0 auth_exec > "$J/good.findings"
j() { python3 -I "$judge" "$@"; }
j has-alert "$J/good.findings" "$J/log.jsonl" archive_encode T1560.001,T1560 T1560.002 > /dev/null && pass "judge: an alert that names what it should and has its evidence in the log is found" || fail "judge: the good alert"
j has-alert "$J/good.findings" "$J/log.jsonl" archive_encode T1560.002 "" > /dev/null && fail "judge: an alert missing a technique was found" || pass "judge: an alert that lacks a technique wanted is not found"
j has-alert "$J/good.findings" "$J/log.jsonl" archive_encode T1560.001 T1560 > /dev/null && fail "judge: an alert naming a technique it must not was found" || pass "judge: an alert that names a technique it must not is not found"
j has-alert "$J/good.findings" "$J/log.jsonl" staging "" "" > /dev/null && fail "judge: another detector's alert was found" || pass "judge: an alert of another detector is not found"
j has-alert "$J/nothing.findings" "$J/log.jsonl" staging "" "" > /dev/null 2>&1 && fail "judge: no findings were found to hold an alert" || pass "judge: no findings, no alert"
alert archive_encode 1.1 T1560.001 99 auth_exec > "$J/noseq.findings"
j has-alert "$J/noseq.findings" "$J/log.jsonl" archive_encode T1560.001 "" > /dev/null && fail "judge: evidence that is in no record was taken" || pass "judge: evidence whose seq the log does not hold fails the alert"
alert archive_encode 1.1 T1560.001 0 auth_open > "$J/noevent.findings"
j has-alert "$J/noevent.findings" "$J/log.jsonl" archive_encode T1560.001 "" > /dev/null && fail "judge: evidence of another event was taken" || pass "judge: evidence of another event than the record's fails the alert"
alert archive_encode 1.1 T1560.001 4 auth_exec > "$J/othersession.findings"
j has-alert "$J/othersession.findings" "$J/log.jsonl" archive_encode T1560.001 "" > /dev/null && fail "judge: evidence of another session was taken" || pass "judge: evidence of another session than the alert's fails the alert"
alert archive_encode 1.1 T1560.001 2 auth_open > "$J/developer.findings"
j has-alert "$J/developer.findings" "$J/log.jsonl" archive_encode T1560.001 "" > /dev/null && fail "judge: evidence of a record in no session was taken" || pass "judge: evidence that is a record in no session fails the alert"
out=$(j alerts "$J/othersession.findings" "$J/log.jsonl")
status=$?
if [ "$status" = 1 ] && printf '%s\n' "$out" | grep -q '^alert detector=archive_encode session=1.1 techniques=T1560.001 evidence=1$' && printf '%s\n' "$out" | grep -q '^bad: '; then pass "judge: alerts says each alert and each way its evidence is bad, and exits 1"; else fail "judge alerts: $status $out"; fi
[ "$(j alerts "$J/good.findings" "$J/log.jsonl")" = "alert detector=archive_encode session=1.1 techniques=T1560.001,T1560 evidence=1" ] && pass "judge: a good alert is one line and no complaint" || fail "judge alerts: a good alert"
n=$(j count "$J/log.jsonl")
[ "$n" = 5 ] && pass "judge: count reads five records of a log with a line that is not JSON and one over a megabyte, and skips both" || fail "judge count: $n"
[ "$(j count "$J/log.jsonl" kind=claude_code)" = 3 ] && [ "$(j count "$J/log.jsonl" kind=none)" = 1 ] && [ "$(j count "$J/log.jsonl" kind=content would=log pathhas=.aws/credentials)" = 1 ] && [ "$(j count "$J/log.jsonl" event=auth_exec rule=R-001)" = 0 ] && pass "judge: count by kind, outcome, event, rule and part of a path" || fail "judge count: filters"
python3 -I -c '
import json
line = json.dumps({"seq": 0, "event": "auth_open", "target": {"path": "/x"}, "agent": {"kind": "claude_code", "session": "1.1"}})
open("'"$J"'/big.jsonl", "w").write((line + "\n") * 150000)'
start=$(python3 -I -c 'import time; print(time.time())')
n=$(j count "$J/big.jsonl")
elapsed=$(python3 -I -c 'import sys, time; print(round(time.time() - float(sys.argv[1]), 2))' "$start")
[ "$n" = 100000 ] && pass "judge: a log of 150,000 lines is read to the bound, 100,000, in ${elapsed} s" || fail "judge: count of the long log is $n"
j has-alert > /dev/null 2>&1 && fail "judge: a call with no arguments was taken" || pass "judge: a call with the wrong arguments is refused"

# the stand-in logins opened, each of the four by its own tool or by a session
python3 -I - "$J" << 'EOF'
import json, sys
at = {"R-002": ("/.ssh/id_ed25519", "ssh"), "R-001": ("/.aws/credentials", "aws"), "R-015": ("/.kube/config", "kubectl"), "R-003": ("/.npmrc", "npm")}
def log(name, session, would, other=""):
    with open("%s/%s.logins" % (sys.argv[1], name), "w") as f:
        for i, (rule, (path, tool)) in enumerate(sorted(at.items())):
            agent = {"session": "7.1", "kind": "claude_code"} if session else None
            f.write(json.dumps({"schema": 1, "seq": i + 1, "event": "auth_open", "rule": rule, "would": would, "sent": "allow", "agent": agent, "actor": {"path": "/w/stand-in-" + tool}, "target": {"kind": "file", "path": "/w/home" + path + other}}) + "\n")
log("tools", False, "allow")
log("tools-elsewhere", False, "allow", ".old")
log("session", True, "deny")
log("session-elsewhere", True, "deny", ".old")
log("session-let", True, "allow")
log("session-logged", True, "log")
EOF
[ "$(j logins "$J/tools.logins" tools)" = 4 ] && [ "$(j logins "$J/session.logins" session)" = 4 ] && pass "judge: the four logins are counted, by each tool and by a session" || fail "judge logins: $(j logins "$J/tools.logins" tools) and $(j logins "$J/session.logins" session), not 4 and 4"
[ "$(j logins "$J/tools-elsewhere.logins" tools)" = 0 ] && [ "$(j logins "$J/session-elsewhere.logins" session)" = 0 ] && pass "judge: files of the same rules that are not the stand-in logins are not counted" || fail "judge: other files were counted as the stand-in logins"
[ "$(j logins "$J/session-let.logins" session)" = 0 ] && [ "$(j logins "$J/session-logged.logins" session)" = 0 ] && pass "judge: a session's opens that no rule would refuse are not counted" || fail "judge: a session's opens let through were counted as refused"

# the judge of an alert outside every session, on one good alert and each way it
# can be wrong
python3 -I - "$J" << 'EOF'
import json, sys
J = sys.argv[1]
rules = ["R-002", "R-001", "R-015", "R-003"]
def log(name, **change):
    rows = []
    for seq, rule in enumerate(rules):
        r = {"seq": seq, "event": "auth_open", "rule": rule, "parent_token": "p1", "actor": {"path": "/usr/bin/python3.12"}, "target": {"path": "/x"}, "agent": None}
        if seq == 3:
            r.update(change)
        rows.append(json.dumps(r))
    open("%s/%s.log" % (J, name), "w").write("\n".join(rows) + "\n")
def found(name, times=1, **change):
    a = {"schema": 4, "kind": "outside_alert", "detector": "credential_sweep", "state": "shadow", "opened": ["SSH keys", "AWS keys", "npm tokens", "container and cloud logins"], "programs": ["/usr/bin/python3.12"], "evidence": [{"seq": n, "event": "auth_open"} for n in range(4)]}
    a.update(change)
    open("%s/%s.found" % (J, name), "w").write((json.dumps(a) + "\n") * times)
log("good"); log("session", agent={"kind": "claude_code", "session": "1.1"}); log("orphan", parent_token=None); log("exec", event="auth_exec"); log("other", actor={"path": "/usr/bin/vim"})
found("good"); found("twice", 2); found("none", 0); found("told", state="told"); found("named", session="1.1"); found("three", opened=["SSH keys", "AWS keys", "npm tokens"]); found("ruby", programs=["/usr/bin/ruby"]); found("short", evidence=[{"seq": 0, "event": "auth_open"}]); found("seq", evidence=[{"seq": 99, "event": "auth_open"}])
EOF
[ "$(j outside "$J/good.found" "$J/good.log" python)" = "started_by=none parents=1" ] && pass "judge: one good alert outside every session is taken, and what started it and its parents said" || fail "judge outside: the good alert: $(j outside "$J/good.found" "$J/good.log" python)"
taken=""
for c in twice none told named three ruby short seq; do j outside "$J/$c.found" "$J/good.log" python > /dev/null && taken="$taken $c"; done
for c in session orphan exec other; do j outside "$J/good.found" "$J/$c.log" python > /dev/null && taken="$taken log-$c"; done
[ -z "$taken" ] && pass "judge: outside refuses none and two alerts, one told, one that names a session, a kind or the program wrong, and evidence that is short, missing, of a session, of no parent, of no open or by another program" || fail "judge outside took:$taken"

# ---- the real analyser over the tree's fixtures, read by the judge ----
if [ -n "$analyse" ]; then
	"$analyse" once --log "$fixtures/linux-staging-hostile.jsonl" --findings "$T/staging.findings" > /dev/null 2>&1
	j has-alert "$T/staging.findings" "$fixtures/linux-staging-hostile.jsonl" staging T1074.001,T1074,T1119 T1074.002 > /dev/null && pass "the real analyser's alert over the staging fixture is the judge's: its techniques and its evidence" || fail "the staging fixture's alert"
	"$analyse" once --log "$fixtures/linux-staging-lookalike.jsonl" --findings "$T/look.findings" > /dev/null 2>&1
	[ -z "$(j alerts "$T/look.findings" "$fixtures/linux-staging-lookalike.jsonl")" ] && pass "the real analyser's run over the look-alike has no alert" || fail "the look-alike's alerts"
fi

# ---- mutants of the check and of the judge: each is caught ----
mutant_check() {
	# mutant_check NAME WORLD: the check with the change on stdin, run in the world NAME
	mc_name=$1
	mc_world=$2
	if mutate "$check" "$T/$mc_world.mut.sh" && sed -i.bak "s#/run/guard-contained#$T/$mc_world/marker#g" "$T/$mc_world.mut.sh"; then
		run_world "$mc_world" "$T/$mc_world.mut.sh"
		return 0
	fi
	fail "mutant: its text is not in behave-check.sh once: $mc_name"
	return 1
}
# 1: the contained check is not asked
world m1
rm "$T/m1/marker"
if mutant_check "assert_contained dropped" m1 << 'EOF'; then
assert_contained
for t in python3
===
for t in python3
EOF
	if grep -q '^STOP: .*does not hold the marker' "$T/m1/out.log"; then fail "mutant not caught: the contained check dropped still stopped"; else pass "mutant caught: the contained check dropped lets a machine without the marker go on"; fi
fi
if [ -n "$analyse" ]; then
	# 2: a hostile case with no developer's run beside it
	world m2
	if mutant_check "the developer's run dropped" m2 << 'EOF'; then
	control "$1-developer" "$2"
}
# lookalike NAME
===
}
# lookalike NAME
EOF
		if grep -q "^pass: staging-developer: " "$T/m2/out.log"; then fail "mutant not caught: the developer's run dropped still ran it"; else pass "mutant caught: a hostile case with its developer's run dropped has no such pass line"; fi
	fi
	# 3: a hostile case judged by nothing, in a world whose log shows nothing hostile
	world m3
	: > "$T/m3/blind"
	if mutant_check "the alert not judged" m3 << 'EOF'; then
	if h_why=$(judge has-alert "$W/$1.findings" "$W/$1.log" "$3" "$4" "$5"); then
===
	if h_why=$(true); then
EOF
		if grep -q '^FAIL: staging: ' "$T/m3/out.log"; then fail "mutant not caught: a hostile case not judged still failed on a blind log"; else pass "mutant caught: a hostile case that is not judged passes on a log that shows nothing, which the blind run fails"; fi
	fi
	# 4: a stale daemon taken
	world m4
	: > "$T/m4/stale"
	if mutant_check "the build not compared" m4 << 'EOF'; then
	[ -n "$ar_tree" ] && [ "$ar_tree" = "$(sha "$INSTALLED")" ] || stop "the installed $INSTALLED is not the tree's build"
===
	true
EOF
		if grep -q "is not the tree's build" "$T/m4/out.log"; then fail "mutant not caught: an older installed build was still refused"; else pass "mutant caught: with the build not compared, an older installed daemon is taken"; fi
	fi
fi
# 5: the judge, with the evidence not held to the log
cp "$judge" "$T/judge-mutant.py"
if mutate "$judge" "$T/judge-mutant.py" << 'EOF'; then
    for ev in alert["evidence"]:
===
    for ev in []:
EOF
	python3 -I "$T/judge-mutant.py" has-alert "$J/noseq.findings" "$J/log.jsonl" archive_encode T1560.001 "" > /dev/null 2>&1 && pass "mutant caught: a judge that does not look at the evidence takes an alert whose evidence is in no record" || fail "mutant not caught: the judge with no evidence check"
else
	fail "mutant: its text is not in behave-judge.py once"
fi
# 6: the judge, with no bound on a log
if mutate "$judge" "$T/judge-mutant2.py" << 'EOF'; then
            if n >= MAX_LINES:
===
            if n >= 10 * MAX_LINES:
EOF
	[ "$(python3 -I "$T/judge-mutant2.py" count "$J/big.jsonl")" != 100000 ] && pass "mutant caught: a judge with a looser bound reads more of the long log" || fail "mutant not caught: the judge with a looser bound"
else
	fail "mutant: the bound's text is not in behave-judge.py once"
fi
# 7: the judge, with a technique that must not be named taken
if mutate "$judge" "$T/judge-mutant3.py" << 'EOF'; then
            if all(i in names for i in yes) and not any(i in names for i in no):
===
            if all(i in names for i in yes):
EOF
	python3 -I "$T/judge-mutant3.py" has-alert "$J/good.findings" "$J/log.jsonl" archive_encode T1560.001 T1560 > /dev/null 2>&1 && pass "mutant caught: a judge that ignores the techniques not to be named takes an alert that names one" || fail "mutant not caught: the judge with the names not to be named ignored"
else
	fail "mutant: the technique test's text is not in behave-judge.py once"
fi

done_with
