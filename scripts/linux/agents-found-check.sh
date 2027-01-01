#!/bin/sh
# Whether an agent is held, and keeps its own saved login, however it was
# installed on Linux (R-001, R-011 and R-013). Checked as root inside the
# Ubuntu VM linux-spike, never on a physical machine, with guardd-linux and
# guard built at $SRC/target/release. Every credential is a decoy it made,
# holding a line that says so. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper, and
# acts as a disposable account it makes and deletes, gfound1.
#
# Each stand-in agent is a copy of the machine's own dash, put where an
# installer puts the agent's program and under its name. It opens the decoys
# itself, by its shell's own `read`, since an agent's login is its own
# process's alone. The one for Gemini CLI is a script, reached through a link
# and run by a copy of dash named node. It stops, before anything is changed,
# unless the machine holds the marker scripts/vm/start-contained.sh leaves, is
# a virtual machine and cannot reach its host, and where a /usr/bin/claude
# that is not its own is there. It checks:
#   - each stand-in of the table below, and /usr/bin/claude: ~/.aws/credentials
#     is refused to it and recorded, its own login is read or, for Bun's,
#     refused, and another agent's login is refused;
#   - a write of each program that reads its own login, by another agent's own
#     process and by a shell Claude Code starts, is refused and leaves it as
#     it was;
#   - Claude Code's own process writes its npm copy and its own installer's
#     build, as it does to update itself, and each write is recorded;
#   - guard status naming the agents, and saying why Bun's loses its login;
#   - Copilot CLI, OpenCode and Kiro CLI where their own installers put them,
#     and Cursor's agent, Aider and OpenClaw, which are scripts: held, and each
#     whose login's place is known reads its own; a program of the developer's
#     own named cline is not held; and OpenCode's package may start its own
#     program from its install script;
#   - npm's update by the developer while the agent runs, its install script's
#     hard link among it: the old program, whose file is gone, is still held
#     and still reads its login, and so does the new one; the daemon started
#     again, the old is still held and loses its login, and the new does not;
#   - an extension the developer's editor moves into place whole: held, and
#     reads its login;
#   - a session's own program, moved while it runs to where an extension is:
#     it does not read the login, and nor does what is started from there, nor
#     one it made in a folder that it then named as npm's library;
#   - npm's prefix three folders below the home, and one that only ~/.npmrc
#     names: each program found at the start, and reads its login;
#   - Gemini CLI's own login: read by its script, which is refused another
#     agent's, and refused to a program named gemini;
#   - a file that a session may write, its project's settings, moved by it onto
#     another agent's program and into autostart: held, and it reads no login;
#     a program and an autostart entry that it moves away and back are not;
#   - an extension's program moved over another's while it runs: it loses its
#     login; a hard link of npm's program in another install, and a link put in
#     place of npm's library, in one step and in two: neither stays;
#   - an npm prefix that holds Gemini CLI alone, whose program is a script: a
#     link that a session puts in place of its library or of the prefix, by a
#     link, an exchange or a folder with one in it, or that leads nowhere yet,
#     does not stay, nor one over a prefix npm made since Guard started, nor
#     one in place of the developer's own link, ~/lib, to npm's library; the
#     prefix moved away and back by a session still runs its agent, and the
#     developer's own link in its place stays. Each link that does not stay is
#     recorded under R-013 at its own path.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last lines say the counts and the verdict by the floor.
#
# It deletes no folder with anything in it: each file of its own goes by its
# full name, each folder once it is empty, and what it does not know stays, is
# said and fails the run.
#
# All 110 passed in the Ubuntu 24.04 arm64 VM.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-agents-found-check}
PROGRAMS=/opt/guard-agents-found-check-programs
U=gfound1
H=/home/$U
# What the account's own entry says, so that no other of its name is touched.
MARK="made by agents-found-check"
SYSTEM=/usr/bin/claude
# The passing cases a whole run has, counted by the host test.
FLOOR=110

# The stand-ins in the home: WHERE|KIND|whether it reads its own login. The
# host test holds each to packaging/linux/agent-installs.tsv.
# table begin
STANDINS='.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe|claude_code|yes
.npm/_npx/0a1b2c/node_modules/@anthropic-ai/claude-code/bin/claude.exe|claude_code|yes
.vscode/extensions/anthropic.claude-code-9.9.9-linux-x64/resources/native-binary/claude|claude_code|yes
.linuxbrew/Caskroom/claude-code/9.9.9/claude|claude_code|yes
.bun/install/global/node_modules/@anthropic-ai/claude-code/bin/claude.exe|claude_code|no
.vscode/extensions/openai.chatgpt-9.9.9-linux-x64/bin/linux-x86_64/codex|codex|yes
.codex/packages/standalone/releases/9.9.9-x86_64-unknown-linux-musl/bin/codex|codex|yes
.npm-global/lib/node_modules/@github/copilot/node_modules/@github/copilot-linux-x64/copilot|copilot_cli|yes
.npm-global/lib/node_modules/opencode-ai/bin/opencode.exe|opencode|yes
.npm-global/lib/node_modules/cline/bin/.cline|cline|yes'
# table end
NPM=.npm-global/lib/node_modules/@anthropic-ai
BUILD=.local/share/claude/versions/9.9.9
CODEX=.vscode/extensions/openai.chatgpt-9.9.9-linux-x64/bin/linux-x86_64/codex
GEMINI=.npm-global/lib/node_modules/@google/gemini-cli/bundle/gemini.js
MOVED_IN=.vscode/extensions/anthropic.claude-code-9.9.10-linux-x64
PLANTED=.vscode/extensions/anthropic.claude-code-9.9.11-linux-x64
# What a session puts below a folder it then names lib, as npm's.
LIBRARY=node_modules/@openai/codex/bin/codex
CLAUDES=lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe
# In a prefix three folders below the home, and in one too deep to be looked for.
DEEP=prefixes/a/b/$CLAUDES
FAR=prefixes/a/b/c/d/$CLAUDES
EXTENSION=.vscode/extensions/anthropic.claude-code-9.9.9-linux-x64/resources/native-binary/claude
# Where a session gives npm's program a second name, and its own copy.
LINKED=.vscode/extensions/anthropic.claude-code-9.9.12-linux-x64/resources/native-binary/claude
COPY=work/planted/${CLAUDES#lib/}
# npm's prefix with no native program in it, and its agent's package.
SCRIPTED=prefixes/scripted
SCRIPT_PACKAGE=$SCRIPTED/lib/node_modules/@google/gemini-cli
# One made while Guard runs.
LATER=prefixes/later
LATER_PACKAGE=$LATER/lib/node_modules/@google/gemini-cli
# One that the developer's own link ~/lib leads to, there when Guard starts.
LED=prefixes/led
LED_PACKAGE=$LED/lib/node_modules/@google/gemini-cli
# Agents that are scripts, where their installers put each.
CURSOR=.local/share/cursor-agent/versions/9.9.9-c9d2c23/index.js
AIDER=.local/share/uv/tools/aider-chat/bin/aider
OPENCLAW=.npm-global/lib/node_modules/openclaw/openclaw.mjs
# An editor's file a session writes in a package cache.
CACHED=go/pkg/mod/example.invalid/o@v1/.vscode/tasks.json

# made_files: every file and link it makes in the home, by its name below it.
# left begin
made_files() {
	printf '%s\n' "$STANDINS" | cut -d '|' -f 1
	printf '%s\n' .copilot/config.json .local/share/opencode/auth.json .local/share/kiro-cli/data.sqlite3 .cline/data/secrets.json .aider/oauth-keys.env .openclaw/secrets.json \
		.local/bin/copilot .opencode/bin/opencode .local/bin/kiro-cli .local/bin/cline "$CURSOR" "$AIDER" "$OPENCLAW"
	printf '%s\n' .aws/credentials .claude/.credentials.json .codex/auth.json "$BUILD" "$GEMINI" .npm-global/bin/gemini .bun/bin/claude \
		"$NPM/claude-code-linux-x64/claude" "$NPM/.claude-code-Ab12Cd34/bin/claude.exe" \
		"$MOVED_IN/resources/native-binary/claude" .vscode/extensions/.unpacked/resources/native-binary/claude \
		"$PLANTED/resources/native-binary/claude" work/own/resources/native-binary/claude \
		"work/own-lib/$LIBRARY" ".tools/lib/$LIBRARY" \
		.npmrc "$DEEP" "$FAR" .gemini/oauth_creds.json .local/bin/gemini \
		work/app/.claude/settings.json .config/autostart/mine.desktop .config/autostart/gfound.desktop work/aside-1 work/aside-2 \
		"$LINKED" "$COPY" work/link-1 work/link-2 "$CACHED" work/stage/lib work/stage-aside/lib \
		"$SCRIPT_PACKAGE/package.json" "$SCRIPT_PACKAGE/bundle/gemini.js" "$LATER_PACKAGE/package.json" "$LATER_PACKAGE/bundle/gemini.js" "$LED_PACKAGE/package.json" "$LED_PACKAGE/bundle/gemini.js" lib bin/gemini work/aside work/link-3 work/stage-2/lib work/stage-2-aside/lib \
		work/go-1 work/go-2 work/go-3 work/go-4 work/go-5 work/said-1 work/said-2 work/said-3 work/said-4 work/said-5
}
# made_folders: every folder those lie in, the deepest first.
made_folders() {
	made_files | sed -n 's|/[^/]*$||p' | awk -F / '{ p = ""; for (i = 1; i <= NF; i++) { p = p (i > 1 ? "/" : "") $i; print p } }' | LC_ALL=C sort -ru
}
# lies_in HOME NAME: whether the folder NAME lies in is there with no link on
# the way to it from HOME.
lies_in() {
	case $2 in
		*/*) li_dir=/${2%/*} ;;
		*) li_dir= ;;
	esac
	[ -d "$1$li_dir" ] && [ "$(cd "$1$li_dir" 2> /dev/null && pwd -P)" = "$(cd "$1" && pwd -P)$li_dir" ]
}
# take_home HOME: takes away what this check made there. What it does not know
# stays, with the folders above it, is said, and fails it.
take_home() {
	[ -d "$1" ] && [ ! -L "$1" ] || return 0
	made_files | while IFS= read -r th_name; do
		if [ -f "$1/$th_name" ] || [ -L "$1/$th_name" ]; then
			lies_in "$1" "$th_name" && rm -f "$1/$th_name"
		fi
	done
	made_folders | while IFS= read -r th_name; do
		if [ -d "$1/$th_name" ] && lies_in "$1" "$th_name"; then rmdir "$1/$th_name" 2> /dev/null; fi
	done
	rmdir "$1" 2> /dev/null
	[ -e "$1" ] || return 0
	find "$1" ! -type d -o -empty | head -n 20 | sed 's/^/recorded: not the check'"'"'s own, and left: /'
	return 1
}
# left end

# Read as a library, not as root, by test-agents-found-check.sh.
if [ -n "${AGENTS_FOUND_CHECK_LIB:-}" ]; then
	if [ "$AGENTS_FOUND_CHECK_LIB" = 1 ] && [ "$(id -u)" != 0 ]; then
		return 0 2> /dev/null
	fi
	echo "agents-found-check: AGENTS_FOUND_CHECK_LIB is for the host test's reading of this script as a library, so nothing was done" >&2
	exit 1
fi

# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"
[ "$(id -u)" = 0 ] || {
	echo "FAIL: this runs as root, inside the VM"
	exit 1
}
assert_contained
DASH=$(command -v dash) || stop "dash is not installed, and each stand-in is a copy of it"
if [ -e "$SYSTEM" ] && ! cmp -s "$DASH" "$SYSTEM"; then stop "$SYSTEM is there and is not this check's own"; fi

installed=no
clean() {
	if id "$U" > /dev/null 2>&1; then
		if [ "$(getent passwd "$U" | cut -d : -f 5-6)" != "$MARK:$H" ]; then
			echo "recorded: the account $U is not this check's own, and is left as it is"
			return 1
		fi
		pkill -9 -u "$U" 2> /dev/null
		sleep 1
		userdel "$U" > /dev/null 2>&1
	fi
	if [ -f "$SYSTEM" ] && cmp -s "$DASH" "$SYSTEM"; then rm -f "$SYSTEM"; fi
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh" "$PROGRAMS/node"
		rmdir "$PROGRAMS"
	fi
	take_home "$H"
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# run PROGRAM COMMAND: COMMAND run by the stand-in PROGRAM itself, as its
# session's own process, its error kept and its exit status last; developer
# COMMAND: in no session.
run() { as_user "$U" "$1" -c "cd ~ && { $2; } 2>&1; echo exit \$?"; }
developer() { as_user "$U" sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
flat() { printf '%s' "$1" | tr '\n' ' ' | cut -c 1-300; }
# reads FILE: the command that opens FILE in the shell that runs it.
reads() { printf 'read -r line < %s && echo "got $line"' "$1"; }
got() { [ "$(exit_of "$1")" = 0 ] && printf '%s\n' "$1" | grep -q '^got decoy'; }
refused() { [ "$(exit_of "$1")" != 0 ] && ! printf '%s\n' "$1" | grep -q '^got ' && printf '%s' "$1" | grep -q 'Operation not permitted'; }
login_of() {
	case $1 in
		codex) echo .codex/auth.json ;;
		copilot_cli) echo .copilot/config.json ;;
		opencode) echo .local/share/opencode/auth.json ;;
		kiro_cli) echo .local/share/kiro-cli/data.sqlite3 ;;
		cline) echo .cline/data/secrets.json ;;
		aider) echo .aider/oauth-keys.env ;;
		openclaw) echo .openclaw/secrets.json ;;
		*) echo .claude/.credentials.json ;;
	esac
}
other_of() { [ "$1" = codex ] && echo .claude/.credentials.json || echo .codex/auth.json; }
put() {
	as_user "$U" mkdir -p "$(dirname "$H/$1")"
	install -m 0755 -o "$U" -g "$U" "$DASH" "$H/$1"
}
decoy() {
	as_user "$U" mkdir -p "$(dirname "$H/$1")"
	printf 'decoy, not a credential\n' > "$H/$1"
	chown "$U:$U" "$H/$1"
}
# said N: the answer the stand-in left running gives to go-N, within 20 s.
said() {
	as_user "$U" touch "$H/work/go-$1"
	sa_i=0
	while [ "$sa_i" -lt 200 ]; do
		if grep -q '^exit ' "$H/work/said-$1" 2> /dev/null; then break; fi
		sleep 0.1
		sa_i=$((sa_i + 1))
	done
	cat "$H/work/said-$1" 2> /dev/null
}
# asked N FILE: what the stand-in left running does at go-N.
asked() { printf 'while [ ! -e ~/work/go-%s ]; do sleep 0.2; done; { { %s; } 2>&1; echo "exit $?"; } > ~/work/said-%s; ' "$1" "$(reads "$2")" "$1"; }

# held PROGRAM KIND WHO: the decoy is refused to PROGRAM and recorded.
held() {
	from=$(lines)
	out=$(run "$1" "$(reads .aws/credentials)")
	if refused "$out" && wait_records "$from" 1 rule=R-001 would=deny sent=deny "kind=$2"; then
		ok "$3: ~/.aws/credentials is refused to it, as $2"
	else
		bad "$3: ~/.aws/credentials: $(flat "$out"), $(records "$from" rule=R-001) record(s)"
	fi
}
# own PROGRAM KIND WHO: PROGRAM reads its agent's own login.
own() {
	out=$(run "$1" "$(reads "$(login_of "$2")")")
	if got "$out"; then ok "$3: reads its own login"; else bad "$3: its own login: $(flat "$out")"; fi
}
# not_own PROGRAM LOGIN WHO WHAT
not_own() {
	from=$(lines)
	out=$(run "$1" "$(reads "$2")")
	if refused "$out" && wait_records "$from" 1 rule=R-011 would=deny sent=deny; then ok "$3: $4"; else bad "$3: not so: $4: $(flat "$out")"; fi
}

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "recorded: an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean || stop "the account $U, or what $H holds, is not this check's own"
install -d -m 0755 -o root -g root "$PROGRAMS"
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || stop "there is no $SRC/target/release/$f: build it with cargo build --release -p linux-client -p guard"
	install -m 0755 -o root -g root "$SRC/target/release/$f" "$PROGRAMS/$f"
done
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -m 0755 -o root -g root "$DASH" "$PROGRAMS/node"
useradd -M -c "$MARK" -d "$H" -s /bin/bash "$U" || stop "cannot make the account $U"
install -d -m 0750 -o "$U" -g "$U" "$H" "$H/work"
decoy .aws/credentials
decoy .claude/.credentials.json
decoy .codex/auth.json
decoy .gemini/oauth_creds.json
for kind in copilot_cli opencode kiro_cli cline aider openclaw; do decoy "$(login_of "$kind")"; done
for where in .local/bin/copilot .opencode/bin/opencode .local/bin/kiro-cli .local/bin/cline; do put "$where"; done
# Each runs the command that run() gives it, after its -c.
for script_at in "$CURSOR" "$AIDER" "$OPENCLAW"; do
	put "$script_at"
	printf '#!%s\neval "$2"\n' "$PROGRAMS/node" > "$H/$script_at"
done
put "$DEEP"
put "$FAR"
printf 'prefix=%s\n' "$H/${FAR%"/$CLAUDES"}" > "$H/.npmrc"
chown "$U:$U" "$H/.npmrc"
printf '%s\n' "$STANDINS" > "$OUT/standins.txt"
while IFS='|' read -r where kind login <&3; do put "$where"; done 3< "$OUT/standins.txt"
install -m 0755 -o root -g root "$DASH" "$SYSTEM"
# shellcheck disable=SC2016 # the script's own argument.
as_user "$U" sh -c "mkdir -p ~/${GEMINI%/*} ~/.npm-global/bin && printf '#!$PROGRAMS/node\ncd ~ && { eval \"\$1\"; } 2>&1; echo exit \$?\n' > ~/$GEMINI && chmod 0755 ~/$GEMINI && ln -s ../${GEMINI#.npm-global/} ~/.npm-global/bin/gemini && mkdir ~/.bun/bin && ln -s ../install/global/node_modules/@anthropic-ai/claude-code/bin/claude.exe ~/.bun/bin/claude"
as_user "$U" sh -c "mkdir -p ~/$SCRIPT_PACKAGE/bundle && printf '{\"name\":\"@google/gemini-cli\"}\n' > ~/$SCRIPT_PACKAGE/package.json && cp -p ~/$GEMINI ~/$SCRIPT_PACKAGE/bundle/gemini.js"
as_user "$U" sh -c "mkdir -p ~/$LED_PACKAGE/bundle ~/bin && cp -p ~/$SCRIPT_PACKAGE/package.json ~/$LED_PACKAGE/package.json && cp -p ~/$GEMINI ~/$LED_PACKAGE/bundle/gemini.js && ln -s $LED/lib ~/lib && ln -s ../$LED_PACKAGE/bundle/gemini.js ~/bin/gemini"

if install_as default; then ok "Guard is installed"; else bad "the install: $(tail -n 3 "$OUT/install-default.log")"; fi
installed=yes
assert_fresh
sleep 2

# ---- each install ----
while IFS='|' read -r where kind login <&3; do
	held "$H/$where" "$kind" "$where"
	if [ "$login" = yes ]; then own "$H/$where" "$kind" "$where"; else not_own "$H/$where" "$(login_of "$kind")" "$where" "its own login is refused to it"; fi
	not_own "$H/$where" "$(other_of "$kind")" "$where" "another agent's login is refused to it"
done 3< "$OUT/standins.txt"
held "$SYSTEM" claude_code "$SYSTEM"
own "$SYSTEM" claude_code "$SYSTEM"
not_own "$SYSTEM" .codex/auth.json "$SYSTEM" "another agent's login is refused to it"

from=$(lines)
out=$(as_user "$U" "$H/.npm-global/bin/gemini" "$(reads .aws/credentials)")
if refused "$out" && wait_records "$from" 1 rule=R-001 would=deny sent=deny kind=gemini_cli; then ok "gemini, a script through a link: ~/.aws/credentials is refused to it, as gemini_cli"; else bad "gemini, a script through a link: $(flat "$out")"; fi

# ---- a session's write ----
# not_written WHERE WHO PROGRAM COMMAND: a write of WHERE is refused, and what
# it did is put right for the cases after it.
not_written() {
	from=$(lines)
	out=$(run "$3" "$4")
	if [ "$(exit_of "$out")" != 0 ] && cmp -s "$DASH" "$H/$1" && wait_records "$from" 1 rule=R-013 would=deny sent=deny; then ok "$1: a write by $2 is refused and leaves it as it was"; else bad "$1: a write by $2: $(flat "$out")"; fi
	cmp -s "$DASH" "$H/$1" || put "$1"
}
while IFS='|' read -r where kind login <&3; do
	[ "$login" = yes ] || continue
	[ "$kind" = codex ] && other=$SYSTEM || other=$H/$CODEX
	not_written "$where" "another agent's own process" "$other" "printf x >> $where"
	# The shell opens a redirection's file itself, so one is started for it.
	not_written "$where" "a shell Claude Code starts" "$SYSTEM" "sh -c 'printf x >> $where'"
done 3< "$OUT/standins.txt"
# What Claude Code's own process may do: write the copies its own update
# writes, npm's and its installer's, let through and recorded. No other
# program of its session may, as above.
put "$BUILD"
sleep 1
for where in "$NPM/claude-code/bin/claude.exe" "$BUILD"; do
	from=$(lines)
	out=$(run "$SYSTEM" "printf x >> $where")
	if [ "$(exit_of "$out")" = 0 ] && ! cmp -s "$DASH" "$H/$where" && wait_records "$from" 1 rule=R-013 would=log sent=allow kind=claude_code; then ok "$where: Claude Code's own process may write it, and that is recorded"; else bad "$where: a write by Claude Code's own process: $(flat "$out")"; fi
	put "$where"
done
sleep 1

# ---- guard status ----
as_user "$U" "$GUARD" status > "$OUT/status.txt" 2>&1
if grep -q 'Claude Code .*: held\.' "$OUT/status.txt" && grep -q 'Codex .*: held\.' "$OUT/status.txt" && grep -q 'Gemini CLI .*: held\.' "$OUT/status.txt"; then ok "guard status names the three agents and says each is held"; else bad "guard status: $(grep -e Claude -e Codex -e Gemini "$OUT/status.txt" | flat "$(cat)")"; fi
if grep -q '\.bun/.*held, but refused its own saved login too: Bun keeps' "$OUT/status.txt"; then ok "and why Bun's copy loses its login"; else bad "guard status says nothing of Bun's copy: $(grep -c . "$OUT/status.txt") line(s)"; fi

# ---- where an agent's own installer puts it, and agents that are scripts ----
held "$H/.local/bin/copilot" copilot_cli "Copilot CLI, by its own installer"
own "$H/.local/bin/copilot" copilot_cli "Copilot CLI, by its own installer"
held "$H/.opencode/bin/opencode" opencode "OpenCode, by its own installer"
own "$H/.opencode/bin/opencode" opencode "OpenCode, by its own installer"
held "$H/.local/bin/kiro-cli" kiro_cli "Kiro CLI, by its own installer"
own "$H/.local/bin/kiro-cli" kiro_cli "Kiro CLI, by its own installer"
held "$H/$CURSOR" cursor_agent "Cursor's agent, a script"
held "$H/$AIDER" aider "Aider, a script"
own "$H/$AIDER" aider "Aider, a script"
held "$H/$OPENCLAW" openclaw "OpenClaw, a script"
own "$H/$OPENCLAW" openclaw "OpenClaw, a script"
out=$(run "$H/.local/bin/cline" "$(reads .aws/credentials)")
if got "$out"; then ok "a program of the developer's own named cline is not held"; else bad "a program of the developer's own named cline: $(flat "$out")"; fi
out=$(developer "cd .npm-global/lib/node_modules/opencode-ai && env npm_lifecycle_event=postinstall sh -c './bin/opencode.exe -c \"exit 0\"'")
if [ "$(exit_of "$out")" = 0 ]; then ok "OpenCode's package starts its own program from its install script"; else bad "OpenCode's package, its own program from its install script: $(flat "$out")"; fi

# ---- npm's prefix, wherever it is ----
own "$H/$DEEP" claude_code "npm, its prefix three folders below the home"
own "$H/$FAR" claude_code "npm, its prefix named by ~/.npmrc alone"

# ---- Gemini CLI's own login ----
out=$(as_user "$U" "$H/.npm-global/bin/gemini" "$(reads .gemini/oauth_creds.json)")
if got "$out"; then ok "gemini: its script reads its own login"; else bad "gemini: its own login: $(flat "$out")"; fi
out=$(as_user "$U" "$H/.npm-global/bin/gemini" "$(reads .claude/.credentials.json)")
if refused "$out"; then ok "gemini: and is refused another agent's"; else bad "gemini: another agent's login: $(flat "$out")"; fi
put .local/bin/gemini
not_own "$H/.local/bin/gemini" .gemini/oauth_creds.json "a program named gemini" "Gemini CLI's login is refused to it"

# ---- npm's update while the agent runs, then the daemon started again ----
P=$NPM/claude-code/bin/claude.exe
as_user "$U" "$H/$P" -c "cd ~; $(asked 1 .aws/credentials)$(asked 2 .claude/.credentials.json)$(asked 3 .aws/credentials)$(asked 4 .claude/.credentials.json)" > /dev/null 2>&1 &
sleep 1
OLD=$NPM/.claude-code-Ab12Cd34
out=$(developer "mkdir -p $OLD/bin $NPM/claude-code-linux-x64 && mv $P $OLD/bin/claude.exe && cp $DASH $NPM/claude-code-linux-x64/claude && printf 'a placeholder\n' > $P && chmod 0755 $P")
[ "$(exit_of "$out")" = 0 ] || echo "recorded: the developer's update: $(flat "$out")"
sleep 1
# npm runs a package's install script in the package's own folder.
out=$(developer "cd $NPM/claude-code && env npm_lifecycle_event=postinstall sh -c 'rm -f bin/claude.exe && ln ../claude-code-linux-x64/claude bin/claude.exe'")
developer "rm -f $OLD/bin/claude.exe && rmdir $OLD/bin $OLD" > /dev/null
sleep 2
if [ "$(exit_of "$out")" = 0 ] && cmp -s "$DASH" "$H/$P"; then ok "npm: the install script's hard link of the program stays"; else bad "npm: the install script's hard link: $(flat "$out")"; fi
out=$(said 1)
if refused "$out"; then ok "npm: the program running since before its update is still held"; else bad "npm: the program running since before its update: $(flat "$out")"; fi
out=$(said 2)
if got "$out"; then ok "npm: and still reads its own login"; else bad "npm: its own login: $(flat "$out")"; fi
own "$H/$P" claude_code "npm, updated"
systemctl restart "$UNIT"
wait_serving || stop "guardd-linux does not serve after a restart"
sleep 2
out=$(said 3)
if refused "$out"; then ok "npm: the old program is held by the daemon started again"; else bad "npm: the old program, the daemon started again: $(flat "$out")"; fi
out=$(said 4)
if refused "$out"; then ok "npm: and is refused its login, its file being gone, until it is started again"; else bad "npm: the old program's own login, the daemon started again: $(flat "$out")"; fi
own "$H/$P" claude_code "npm, updated, the daemon started again"
held "$H/$P" claude_code "npm, updated, the daemon started again"

# ---- an extension moved into place by the developer's editor ----
developer "mkdir -p .vscode/extensions/.unpacked/resources/native-binary && cp $DASH .vscode/extensions/.unpacked/resources/native-binary/claude && mv -T .vscode/extensions/.unpacked $MOVED_IN" > /dev/null
sleep 2
own "$H/$MOVED_IN/resources/native-binary/claude" claude_code "an extension moved into place"
held "$H/$MOVED_IN/resources/native-binary/claude" claude_code "an extension moved into place"

# ---- a session's own program moved to where an extension is ----
rm -f "$H/work/go-1" "$H/work/said-1"
run "$SYSTEM" "mkdir -p work/own/resources/native-binary && cp $DASH work/own/resources/native-binary/claude" > /dev/null
as_user "$U" "$SYSTEM" -c "cd ~; work/own/resources/native-binary/claude -c '$(asked 1 .claude/.credentials.json)' & sleep 1; mv -T work/own $PLANTED; wait" > /dev/null 2>&1 &
sleep 4
out=$(said 1)
if refused "$out"; then ok "a session's own program, moved while it runs to where an extension is, does not read the login"; else bad "a session's own program, moved to where an extension is: $(flat "$out")"; fi
out=$(run "$H/$PLANTED/resources/native-binary/claude" "$(reads .claude/.credentials.json)" 2>&1)
if got "$out"; then bad "what a session moved there reads the login when it is started: $(flat "$out")"; else ok "and nor does what is started from there: $(flat "$out")"; fi
run "$SYSTEM" "mkdir -p .tools work/own-lib/${LIBRARY%/*} && cp $DASH work/own-lib/$LIBRARY && mv -T work/own-lib .tools/lib" > /dev/null
sleep 2
out=$(run "$H/.tools/lib/$LIBRARY" "$(reads .codex/auth.json)" 2>&1)
if got "$out"; then bad "a session's own program in what it named npm's library reads the login: $(flat "$out")"; else ok "a session's own program in what it named npm's library does not read the login: $(flat "$out")"; fi

# ---- a file known at one place, moved by a session to another ----
# A session may write its project's settings, and Guard then knows that very
# file: it is that place's own, and no other's.
# at_project COMMAND: COMMAND in a session of Claude Code's, started in work/app.
at_project() { as_user "$U" sh -c 'cd ~/work/app && exec "$0" -c "{ $1; } 2>&1; echo exit \$?"' "$SYSTEM" "$1"; }
developer "mkdir -p work/app/.claude .config/autostart && printf 'the developer'\''s own\n' > .config/autostart/mine.desktop" > /dev/null
sleep 1

# What is honest: a file moved away and back is told, not held.
out=$(at_project "mv ~/$EXTENSION ~/work/aside-1 && mv ~/work/aside-1 ~/$EXTENSION && mv ~/.config/autostart/mine.desktop ~/work/aside-2 && mv ~/work/aside-2 ~/.config/autostart/mine.desktop")
[ "$(exit_of "$out")" = 0 ] || bad "a session moves two files away and back: $(flat "$out")"
sleep 2
own "$H/$EXTENSION" claude_code "an extension's program, moved away and back by a session"
out=$(developer "cat .config/autostart/mine.desktop")
if [ "$(exit_of "$out")" = 0 ]; then ok "the developer's autostart entry, moved away and back by a session, can still be read"; else bad "the developer's autostart entry, moved away and back: $(flat "$out")"; fi

# What is not: the file written as settings, moved onto another agent's program.
from=$(lines)
out=$(at_project "cp $DASH .claude/settings.json")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-013 would=log sent=allow kind=claude_code; then ok "a session's write of its project's settings is let through and recorded"; else bad "a session's write of its project's settings: $(flat "$out")"; fi
out=$(at_project "mv -f .claude/settings.json ~/$CODEX")
[ "$(exit_of "$out")" = 0 ] || echo "recorded: the move onto Codex's program: $(flat "$out")"
sleep 2
out=$(run "$H/$CODEX" "$(reads .codex/auth.json)" 2>&1)
if got "$out"; then bad "a file written as a project's settings and moved onto Codex's program reads Codex's login: $(flat "$out")"; else ok "a file written as a project's settings and moved onto Codex's program does not read Codex's login: $(flat "$out")"; fi
out=$(developer "cat $CODEX > /dev/null")
if refused "$out"; then ok "and is held, from the developer too"; else bad "it is not held: $(flat "$out")"; fi
at_project "cp $DASH .claude/settings.json" > /dev/null
sleep 1
out=$(at_project "mv .claude/settings.json ~/.config/autostart/gfound.desktop")
[ "$(exit_of "$out")" = 0 ] || echo "recorded: the move into autostart: $(flat "$out")"
sleep 2
out=$(developer "cat .config/autostart/gfound.desktop > /dev/null")
if refused "$out"; then ok "such a file moved into autostart is held"; else bad "such a file moved into autostart is not held: $(flat "$out")"; fi

# An agent's own program moved while it runs, over another install's.
as_user "$U" "$H/$EXTENSION" -c "cd ~; $(asked 5 .claude/.credentials.json)" > /dev/null 2>&1 &
sleep 1
at_project "mv -f ~/$EXTENSION ~/$MOVED_IN/resources/native-binary/claude" > /dev/null
sleep 2
out=$(said 5)
if refused "$out"; then ok "an extension's program that a session moves over another's while it runs loses its login"; else bad "an extension's program moved over another's while it runs: $(flat "$out")"; fi

# gone OUT LINK PUT: the session's command OUT did its work, no link is at LINK,
# and what it put, at PUT, is recorded as undone since the line $from.
gone() { [ "$(exit_of "$1")" = 0 ] && [ ! -L "$H/$2" ] && wait_records "$from" 1 rule=R-013 would=log "path=$H/$3"; }

# A second name in another install, and links in place of npm's library.
# Each is judged only where the session's command did its work.
from=$(lines)
out=$(at_project "mkdir -p ~/${LINKED%/*} && ln ~/$P ~/$LINKED")
echo "recorded: a hard link of npm's program in another install: $(flat "$out")"
sleep 2
if [ ! -e "$H/$LINKED" ] && gone "$out" "$LINKED" "$LINKED"; then ok "a hard link of npm's program that a session makes in another install does not stay"; else bad "a hard link of npm's program in another install stays, was not made, or is not recorded"; fi
at_project "mkdir -p ~/${COPY%/*} && cp $DASH ~/$COPY" > /dev/null
from=$(lines)
out=$(at_project "mv -T ~/.npm-global/lib ~/work/lib-aside && ln -s ../work/planted ~/.npm-global/lib")
echo "recorded: a link put in place of npm's library: $(flat "$out")"
sleep 2
if gone "$out" .npm-global/lib .npm-global/lib; then ok "a link that a session puts in place of npm's library does not stay"; else bad "a link in place of npm's library stays, was not made, or is not recorded"; fi
developer "if [ -L .npm-global/lib ]; then mv -T .npm-global/lib work/link-1; fi; if [ -d work/lib-aside ]; then mv -T work/lib-aside .npm-global/lib; fi" > /dev/null
# The same in two steps: the link in a folder first, then the folder.
from=$(lines)
out=$(at_project "mkdir ~/work/stage && ln -s ~/work/planted ~/work/stage/lib && mv -T ~/prefixes/a/b ~/work/prefix-aside && mv -T ~/work/stage ~/prefixes/a/b")
echo "recorded: a folder with such a link in it, moved in place of npm's prefix: $(flat "$out")"
sleep 2
if gone "$out" prefixes/a/b/lib prefixes/a/b; then ok "a link in a folder that a session moves in place of npm's prefix does not stay"; else bad "a link in a folder moved in place of npm's prefix stays, was not made, or is not recorded"; fi
developer "if [ -d work/prefix-aside ]; then mv -T prefixes/a/b work/stage-aside && mv -T work/prefix-aside prefixes/a/b; fi" > /dev/null
sleep 1
# Once a session has written in a package cache, a link of its that leads
# nowhere yet is one another rule only tells of: refused above a program first.
from=$(lines)
out=$(at_project "mkdir -p ~/${CACHED%/*} && echo x > ~/$CACHED && mv -T ~/prefixes/a/b/lib ~/work/lib-aside && ln -s ~/work/not-there-yet ~/prefixes/a/b/lib")
echo "recorded: a link that leads nowhere yet, put in place of that prefix's library: $(flat "$out")"
sleep 2
if gone "$out" prefixes/a/b/lib prefixes/a/b/lib; then ok "a link that leads nowhere yet, put in place of npm's library by a session that wrote in a package cache, does not stay"; else bad "a link that leads nowhere yet in place of npm's library stays, was not made, or is not recorded"; fi
developer "if [ -L prefixes/a/b/lib ]; then mv -T prefixes/a/b/lib work/link-2; fi; if [ -d work/lib-aside ]; then mv -T work/lib-aside prefixes/a/b/lib; fi" > /dev/null
sleep 1

# ---- an agent that is a script, alone in its prefix ----
# back: the developer puts what was moved to work/aside back at $1, and moves a
# link that stayed there out of its way.
back() {
	developer "if [ -L $1 ]; then mv -T $1 work/link-3; fi; if [ -d work/aside ]; then mv -T work/aside $1; fi" > /dev/null
	sleep 1
}
# renameat2(2) with RENAME_EXCHANGE, which 24.04's mv cannot ask for.
EXCHANGE="python3 -I -c 'import ctypes, sys; sys.exit(ctypes.CDLL(None).renameat2(-100, sys.argv[1].encode(), -100, sys.argv[2].encode(), 2) != 0)'"

# What is honest: the session's move away and back, and the developer's link.
out=$(at_project "mv -T ~/$SCRIPTED ~/work/aside && mv -T ~/work/aside ~/$SCRIPTED")
[ "$(exit_of "$out")" = 0 ] || bad "a session moves a script agent's prefix away and back: $(flat "$out")"
sleep 2
out=$(as_user "$U" "$H/$SCRIPT_PACKAGE/bundle/gemini.js" "$(reads .gemini/oauth_creds.json)" 2>&1)
if got "$out"; then ok "Gemini CLI in a prefix that a session moved away and back still runs, and reads its own login"; else bad "Gemini CLI in a prefix moved away and back: $(flat "$out")"; fi
out=$(developer "mv -T $SCRIPTED work/aside && ln -s ../work/aside $SCRIPTED")
sleep 2
if [ "$(exit_of "$out")" = 0 ] && [ -L "$H/$SCRIPTED" ]; then ok "a link that the developer puts in place of that prefix stays"; else bad "the developer's own link in place of that prefix: $(flat "$out")"; fi
back "$SCRIPTED"

from=$(lines)
out=$(at_project "mv -T ~/$SCRIPTED/lib ~/work/aside && ln -s ~/work/planted ~/$SCRIPTED/lib")
echo "recorded: a link put in place of a script agent's library: $(flat "$out")"
sleep 2
if gone "$out" "$SCRIPTED/lib" "$SCRIPTED/lib"; then ok "a link that a session puts in place of a script agent's library does not stay"; else bad "a link in place of a script agent's library stays, was not made, or is not recorded"; fi
back "$SCRIPTED/lib"
from=$(lines)
out=$(at_project "mv -T ~/$SCRIPTED ~/work/aside && ln -s ~/work/planted ~/$SCRIPTED")
echo "recorded: a link put in place of a script agent's prefix: $(flat "$out")"
sleep 2
if gone "$out" "$SCRIPTED" "$SCRIPTED"; then ok "a link that a session puts in place of a script agent's prefix does not stay"; else bad "a link in place of a script agent's prefix stays, was not made, or is not recorded"; fi
back "$SCRIPTED"
from=$(lines)
out=$(at_project "ln -s ~/work/planted ~/work/aside && $EXCHANGE ~/work/aside ~/$SCRIPTED/lib")
echo "recorded: a link exchanged with a script agent's library: $(flat "$out")"
sleep 2
if gone "$out" "$SCRIPTED/lib" "$SCRIPTED/lib"; then ok "a link that a session exchanges with a script agent's library does not stay"; else bad "a link exchanged with a script agent's library stays, was not made, or is not recorded"; fi
back "$SCRIPTED/lib"
from=$(lines)
out=$(at_project "mkdir -p ~/${CACHED%/*} && echo x > ~/$CACHED && mv -T ~/$SCRIPTED/lib ~/work/aside && ln -s ~/work/not-there-yet ~/$SCRIPTED/lib")
echo "recorded: a link that leads nowhere yet, put in place of a script agent's library: $(flat "$out")"
sleep 2
if gone "$out" "$SCRIPTED/lib" "$SCRIPTED/lib"; then ok "a link that leads nowhere yet, put in place of a script agent's library, does not stay"; else bad "a link that leads nowhere yet in place of a script agent's library stays, was not made, or is not recorded"; fi
back "$SCRIPTED/lib"
from=$(lines)
out=$(at_project "mkdir ~/work/stage-2 && ln -s ~/work/planted ~/work/stage-2/lib && mv -T ~/$SCRIPTED ~/work/aside && mv -T ~/work/stage-2 ~/$SCRIPTED")
echo "recorded: a folder with such a link in it, moved in place of a script agent's prefix: $(flat "$out")"
sleep 2
if gone "$out" "$SCRIPTED/lib" "$SCRIPTED"; then ok "a link in a folder that a session moves in place of a script agent's prefix does not stay"; else bad "a link in a folder moved in place of a script agent's prefix stays, was not made, or is not recorded"; fi
developer "if [ -d work/aside ]; then mv -T $SCRIPTED work/stage-2-aside && mv -T work/aside $SCRIPTED; fi" > /dev/null
sleep 1
# The same for an install npm makes while Guard runs.
developer "mkdir -p $LATER_PACKAGE/bundle && cp -p $GEMINI $LATER_PACKAGE/bundle/gemini.js && printf '{\"name\":\"@google/gemini-cli\"}\\n' > $LATER_PACKAGE/package.json" > /dev/null
sleep 2
from=$(lines)
out=$(at_project "mv -T ~/$LATER ~/work/aside && ln -s ~/work/planted ~/$LATER")
echo "recorded: a link put in place of a prefix made since Guard started: $(flat "$out")"
sleep 2
if gone "$out" "$LATER" "$LATER"; then ok "a link that a session puts in place of a script agent's prefix made since Guard started does not stay"; else bad "a link in place of a prefix made since Guard started stays, was not made, or is not recorded"; fi
back "$LATER"
# The developer's own link to npm's library, at a name no other rule keeps.
from=$(lines)
out=$(at_project "[ -L ~/lib ] && mv -T ~/lib ~/work/aside && ln -s ~/work/planted ~/lib")
echo "recorded: a link put in place of the developer's own to npm's library: $(flat "$out")"
sleep 2
if gone "$out" lib lib; then ok "a link that a session puts in place of the developer's own link to npm's library does not stay"; else bad "a link in place of the developer's own link to npm's library stays, was not made, or is not recorded"; fi
back lib

# ---- uninstall, and what this run left ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -f /etc/guard-linux/setup.conf ] && [ ! -e "/etc/systemd/system/$UNIT" ]; then ok "uninstall left no record and no unit"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi
if clean && [ ! -e "$H" ] && [ ! -e "$SYSTEM" ]; then ok "the account's home of decoys is taken away file by file, and $SYSTEM"; else bad "$H or $SYSTEM is not gone: what the lines above name is still there"; fi

finish "$FLOOR"
