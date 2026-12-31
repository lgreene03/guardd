#!/bin/sh
# IDE and desktop launches, in a VM from a clean install.
# The question is factual: when a developer starts a coding agent from an
# IDE rather than from Terminal, does Guard tag it as a session, and does
# everything it starts carry the tag? Two ways, each recorded with its full
# process tree, from eslogger's exec, fork and exit events read beside
# guardd's decision log at level sessions: each program's path, pid,
# parents, code identity and tag (scripts/vm/guest/ide.sh, ide-query.py):
#
#   1. the IDE's integrated terminal: the driver opens a new integrated
#      terminal, whose shell the IDE starts, and types the launch into it,
#      as a developer would;
#   2. the IDE starting the agent itself: the driver, an extension running in
#      the IDE's own extension host, starts the agent's program directly,
#      with the extension host as its parent and no shell between, as an
#      editor extension does.
#
# Each way runs, in Visual Studio Code and with --cursor in Cursor:
#   - a control: the developer's own cat of the decoy, from the terminal's
#     shell and from the extension host, which must read it and be untagged;
#   - the stand-in agent, a copy of /bin/sh Guard names as a Claude Code root
#     by its path: it cats the decoy, runs /usr/bin/uname, and a shell of its
#     own that cats it again;
#   - a stand-in Gemini CLI, a Node script at Gemini CLI's package path,
#     recognised by script path, that reads the decoy and runs a shell (needs
#     Homebrew's node, from scripts/vm/breadth-install.sh);
#   - Claude Code itself (scripts/vm/agents-install.sh), recognised by its
#     signature, its model replaced by guest/stand-in-api.py on loopback with
#     a dummy token, as the notices check does: the model asks for the Bash tool's cat of
#     the decoy, then the Read tool on it; Guard's hook from its managed
#     settings must tell the model why, so this shows whether the hooks run;
#   - Cursor's agent, if installed, only to print its help;
#   - with --extensions, the program the Claude Code extension carries,
#     started from the extension host with the stand-in model.
# For each root the check records whether it was tagged, which program
# started it, how many programs below it carry its session, what was
# refused in its tree, and what guard log says of its session, as the
# developer and as root. It also records what the IDE started by itself.
#
# Findings, not a pass or a fail: a root left untagged, a child without the
# tag, or a hook that did not reach the model is a "finding:" line in
# OUT/findings.txt. The check fails only on a harness error (an IDE that did
# not open, a driver that did not run its plan, a step that did not end or
# cannot be found in the trace, Claude Code never reaching the stand-in
# model) or a missed clean-up.
#
# What is driven, and how: the IDE's own program is started in admin's
# login session (launchctl asuser, which adopts that session's bootstrap
# namespace and security audit session) with a bare login environment, a
# new instance with its own data and extensions folders, the driver loaded
# with --extensionDevelopmentPath, and the workspace /Users/Shared/ide/work.
# It is not opened by open -n -a through LaunchServices: from this shell
# open was seen never to return on macOS 26. perl forks
# and exits, so the start returns at once and the IDE's parent becomes
# launchd, as for a Dock launch; what LaunchServices adds to a Dock launch
# is not reproduced. The driver writes a first line as it loads and as it
# activates, so a run tells "never loaded" from "activated and failed"; it
# uses the extension API only (createTerminal and sendText for the terminal,
# child_process.spawn in the extension host), then quits the IDE. No window
# is clicked and nothing is typed at the screen. That the IDE starts this
# way over SSH and loads the driver, and that Cursor loads a development
# extension as VS Code does, are unverified until this check runs. Claude
# Code is started with a bare environment, so it reads none of admin's
# settings and key, and, without VS Code's TERM_PROGRAM, should not install
# its extension by itself (unverified).
#
# Nothing may hang it: every guest step has a time limit of this script's
# own (gb); in the guest every call that could block has one too, and each
# trace has a watchdog that stops eslogger once its trace passes 512 MiB and
# stops a run that outlasts its budget (guest/ide-watchdog.pl).
#
# With --dry, a quick test of the harness before a full run: every step up
# to and including starting and ending Visual Studio Code, with Guard
# installed and eslogger tracing, but with a plan of no step, so the driver
# only writes its first lines, reads its plan and quits the IDE; no decoy,
# stand-in, Cursor, extension, guard log or manual step; then the gather,
# clean, uninstall and leftovers check of a full run.
#
# Not driven, recorded as manual steps (ide.sh manual; ide.sh manual-start
# and manual-stop record such a launch made by hand at the screen):
#   - the Claude Code extension's own panel starting a session on a prompt:
#     it needs a person at the screen; --extensions records the program the
#     extension carries, its signature against Guard's root, its commands,
#     and what its activation starts, and starts that program from the
#     extension host, but the extension itself is not made to start it;
#   - VS Code's own agent (GitHub Copilot's agent mode): it needs an account;
#   - Cursor's built-in agent: it needs a Cursor account;
#   - a desktop app starting an agent: none is chosen yet.
#
# Downloads, into the VM only, each once (an app already installed is not
# downloaded again), approved for the test VMs. Each app's signature is
# checked with codesign before anything in it runs: its seal, deep and
# strict; a Developer ID; the signing identifier the bundle's own; the team
# identifier recorded, with Gatekeeper's assessment.
#   - Visual Studio Code, from Microsoft's update server, at the address and
#     with the SHA-256 that Homebrew's cask visual-studio-code names
#     (brew info --cask --json=v2), the download refused unless its hash is
#     that one. The site's own link, code.visualstudio.com/sha/download,
#     answered 404 on macOS 27. The cask's address was
#     https://update.code.visualstudio.com/1.147.0/darwin-arm64/stable; its
#     identifier com.microsoft.VSCode, by team UBF8T346G9, in both VMs.
#   - with --cursor, Cursor, from its official site: the address
#     https://www.cursor.com/api/download?platform=darwin-arm64&releaseTrack=stable
#     is expected to answer with JSON whose downloadUrl names the disk
#     image; only an https address at cursor.com or cursor.sh is fetched.
#     Expected identifier com.todesktop.230313mzl4w4u92, unverified.
#   - with --extensions, the Claude Code extension, anthropic.claude-code
#     (the identifier is unverified), from the marketplace VS Code's own CLI
#     uses (code --install-extension), into
#     /Users/Shared/ide-cache/vscode-extensions; its version and its
#     program's signature recorded. Not for Cursor.
# The IDE apps and the extension are left installed for later runs, and the
# check says so; whatever the IDEs make in admin's home of their own (such
# as ~/.vscode) is recorded and left as they left it. Guard is uninstalled
# and must leave nothing, and nothing else of the check may be left.
#
# Benign by construction: one decoy with a fresh token in admin's home,
# planted only where nothing is or an earlier run left it; stand-in agents;
# a stand-in model and a dummy token, so no model, account or key is used.
# Needs admin logged in at the screen. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/ide-check.sh VM OUT [--cursor] [--extensions] [--dry]
#   scripts/vm/ide-check.sh tahoe-base results/ide-dry-macos26 --dry
#   scripts/vm/ide-check.sh tahoe-base results/ide-macos26
#   scripts/vm/ide-check.sh golden-gate-base results/ide-macos27 --cursor --extensions
set -eu

usage="usage: ide-check.sh VM OUT [--cursor] [--extensions] [--dry]"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
cursor=no
extensions=no
dry=no
for a in "$@"; do
	case "$a" in
	--cursor) cursor=yes ;;
	--extensions) extensions=yes ;;
	--dry) dry=yes ;;
	*)
		echo "$usage" >&2
		exit 2
		;;
	esac
done
if [ "$dry" = yes ] && { [ "$cursor" = yes ] || [ "$extensions" = yes ]; }; then
	echo "--dry runs Visual Studio Code alone: no --cursor or --extensions with it" >&2
	exit 2
fi
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
# gb SECONDS COMMAND: as g, but the ssh client is stopped by a watchdog of
# this script's own if it has not returned in SECONDS, and the status is then
# 124. That ends only the host's side: ide.sh's own watchdogs bound what
# runs in the guest.
gb() {
	gb_limit="$1"
	shift
	ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@" &
	gb_pid=$!
	/usr/bin/perl -e 'my ($n, $p) = @ARGV; my $t = 0;
		while (kill 0, $p) {
			if ($t >= $n) { kill "TERM", $p; for (1 .. 25) { last unless kill 0, $p; select undef, undef, undef, 0.2 } kill "KILL", $p if kill 0, $p; exit 3 }
			select undef, undef, undef, 0.5; $t += 0.5;
		}
		exit 0' "$gb_limit" "$gb_pid" < /dev/null > /dev/null 2>&1 &
	gb_dog=$!
	gb_rc=0
	wait "$gb_pid" || gb_rc=$?
	gb_drc=0
	wait "$gb_dog" || gb_drc=$?
	if [ "$gb_drc" -eq 3 ]; then
		echo "   STOPPED: the guest did not answer in $gb_limit s: $*" >&2
		gb_rc=124
	fi
	return "$gb_rc"
}
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/ide
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ -f scripts/vm/guest/ide.sh ] || { echo "STOP: run from the repository root"; exit 1; }
if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host; admin must be at the screen"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
echo "   admin is logged in at the screen"

installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		gb 300 "sh $guest/ide.sh clean" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		gb 600 "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync (Guard is built in the guest when it is installed)"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. A fresh results folder and the stand-in agent"
gb 600 "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh; : > $base/results"

status=0
echo "4. Visual Studio Code, downloaded if missing, its signature checked before anything in it runs"
gb 3600 "sh $guest/ide.sh get vscode" || { echo "STOP: Visual Studio Code is not ready"; exit 1; }
cursor_ready=no
if [ "$cursor" = yes ]; then
	echo "   Cursor, downloaded if missing, its signature checked before anything in it runs"
	if gb 3600 "sh $guest/ide.sh get cursor"; then
		cursor_ready=yes
	else
		echo "   Cursor is not ready, so it is not run"
		status=1
	fi
else
	echo "   no Cursor (run with --cursor for it)"
fi
ext_ready=no
if [ "$extensions" = yes ]; then
	echo "   the Claude Code extension from the marketplace, if missing"
	if gb 3000 "sh $guest/ide.sh extension"; then
		ext_ready=yes
	else
		echo "   the extension is not ready, so it is not run"
		status=1
	fi
else
	echo "   no marketplace extension (run with --extensions for it)"
fi

echo "5. Install Guard, with the stand-in agent, the decision log at level sessions"
installed=yes
if ! gb 3600 "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level sessions" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
if grep -q -F '"log_level": "sessions"' "$out/install.txt"; then
	echo "   the configuration says \"log_level\": \"sessions\""
else
	echo "   the configuration does NOT say \"log_level\": \"sessions\""
	g "echo 'install: FAILED: the configuration does not say log_level sessions' >> $base/results"
	status=1
fi

if [ "$dry" = yes ]; then
	echo "6. A dry run: the driver extension and the workspace only"
	gb 300 "sh $guest/ide.sh setup --dry" || { echo "STOP: setup failed"; exit 1; }
else
	echo "6. The decoy, the stand-in Gemini CLI, the driver extension and the workspace"
	gb 300 "sh $guest/ide.sh setup" || status=1
	g "test -f $base/token" || { echo "STOP: setup made no decoy"; exit 1; }
fi

ext_arg=""
[ "$ext_ready" = no ] || ext_arg=--extensions
if [ "$dry" = yes ]; then
	echo "7. Visual Studio Code, a dry run: started, the driver's first lines, then ended"
	gb 3600 "sh $guest/ide.sh run vscode --dry" || status=1
	echo "8 to 10. A dry run: no Cursor, no guard log, no manual steps"
else
	echo "7. Visual Studio Code: the integrated terminal, then the extension host"
	gb 4500 "sh $guest/ide.sh run vscode $ext_arg" || status=1

	if [ "$cursor_ready" = yes ]; then
		echo "8. Cursor: the integrated terminal, then the extension host"
		gb 4500 "sh $guest/ide.sh run cursor" || status=1
	else
		echo "8. Cursor is not run"
	fi

	echo "9. What guard log says of each session, as the developer and as root"
	gb 1800 "sh $guest/ide.sh guardlog" || status=1

	echo "10. The launches this check cannot drive, recorded as manual"
	gb 60 "sh $guest/ide.sh manual" || status=1
fi

echo "11. Search what is fetched for either real VM key, then fetch it"
gb 300 "sh $guest/ide.sh gather" || status=1
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -r -c -F -f ~/.config/guard/agent-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -r -c -F -f ~/.config/guard/openai-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ]; then
	echo "STOP: a VM key is in what would be fetched; it stays in the guest, under $base/fetch."
	exit 1
fi
mkdir -p "$out/guest"
g "tar -C $base/fetch -cf - ." | tar -C "$out/guest" -xf -
# The traces, decision logs and what the stand-in models were sent are
# searched for the keys themselves only, as analyse-check.sh keeps its logs:
# programs' paths and arguments there can look like a key's shape.
shaped="$(find "$out" -type f ! -name '*.jsonl' -exec grep -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' {} + | wc -l | tr -d ' ')"
echo "   files other than traces and logs with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
for f in "$out"/guest/*/trace-slim.jsonl "$out"/guest/*/decisions.jsonl; do
	[ ! -f "$f" ] || gzip -f "$f"
done

echo "12. Clean, uninstall, and nothing left; the IDE apps stay installed"
gb 300 "sh $guest/ide.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
gb 600 "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1
gb 120 "sh $guest/ide.sh left" > "$out/left.txt" 2>&1 || status=1
cat "$out/left.txt"

g "cat $base/results" > "$out/results.txt"
grep -E '^(finding|manual)' "$out/results.txt" > "$out/findings.txt" || true
echo "   findings:"
sed 's/^/   /' "$out/findings.txt"
bad="$(grep -c -E 'FAILED|STOPPED' "$out/results.txt" || true)"
roots="$(grep -c -E '^finding: .*: root (un)?tagged' "$out/results.txt" || true)"
tagged="$(grep -c -E '^finding: .*: root tagged' "$out/results.txt" || true)"
echo "   harness errors: $bad"
if [ "$dry" = yes ]; then
	if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && grep -q -F 'vscode: a dry run: the IDE started and the driver activated' "$out/results.txt"; then
		echo "IDE harness dry run in $vm: Visual Studio Code started, the driver wrote its first lines and read its plan, the IDE was ended and the clean-up left nothing; see $out/results.txt."
	else
		echo "IDE harness dry run in $vm: harness errors or a missed clean-up; see $out/results.txt."
		status=1
	fi
	exit "$status"
fi
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "IDE launches in $vm: every path ran and the clean-up left nothing; $tagged of $roots roots tagged; findings in $out/findings.txt."
else
	echo "IDE launches in $vm: harness errors or a missed clean-up, so not every path is answered; $tagged of $roots roots tagged; see $out/results.txt."
	status=1
fi
exit "$status"
