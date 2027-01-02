#!/bin/sh
# The boundary's further layers, in a VM from a clean install, with a
# stand-in agent (a copy of /bin/sh that guardd treats as a Claude Code
# session root) and a stand-in install script (npm_lifecycle_event set), in a
# disposable account (scripts/vm/guest/boundary.sh):
#   - a decoy ~/.codex/auth.json and Gemini CLI login are refused to the
#     agent and the script and read by the developer;
#   - the script's start of the agent is refused; an agent starting an
#     agent, and the developer, work;
#   - from a session, a copy of launchctl elsewhere asked to signal
#     guardd is refused, as /bin/launchctl is, and reading Guard's job works;
#     shutdown, and a copy of it, are refused; guardd keeps its pid;
#   - startup, shell, git and settings files are refused to the script
#     everywhere and to the agent outside its project; inside it, the
#     agent's changes to its settings and hooks go through and are told; the
#     developer changes each;
#   - installed applications (R-013): the script's changes inside a made-up
#     one in ~/Applications and in /Applications, its removal of a file, its
#     links and its move of the whole are refused and change nothing, and so
#     is a write after a try at the application's own name, which is taken;
#     the developer makes each; the agent's copy of a new version over one
#     goes through and is told and recorded once; a bundle the script builds or puts where none
#     was is left alone;
#   - an application kept in ~/Downloads, a move of a folder that holds one, a
#     library in ~/Library/Frameworks and what the Dock holds (R-013): the
#     script is refused each and the agent is told of each once; a package
#     macOS is asked to install is refused to the script and told of the agent
#     (R-018); an application the agent downloads,
#     a library in its project and the Dock's autohide are not told;
#   - the script is refused a decoy folder renamed into an absent
#     ~/Library/LaunchAgents, a symbolic link at a project's .git/hooks, a
#     hard link of ~/.zshrc, a file in ~/.local/bin, and a symbolic link to
#     a decoy in ~/.ssh, under that folder's own rule (R-002), which the
#     developer makes; the agent's files in ~/.local/bin go through and are
#     told once; the agent is refused deleting a decoy credential, which the
#     developer deletes;
#   - under an exception for the session, its read of a decoy credential goes
#     through and its write-open is still refused;
#   - the agent's bulk deletion of decoys outside its project stops at
#     the limit, stays stopped, and is told once; inside its project, and the
#     developer's own, go through;
#   - the script's rename of a folder of 60 decoys into /tmp is refused
#     as 60 changes; a script started inside the agent's session shares the
#     agent's count, so their deletions together stop at the limit; the
#     script's renames of new files over 60 decoys, the agent's rewrites of
#     60 decoys in place, truncating or not, and its deletions in a build
#     folder with no project marker beside it each stop at the limit, and
#     guard log names each; its deletions in a build folder beside a marker
#     go through and are not in guard log;
#   - the agent's renames of a folder of 60 decoys to
#     node_modules, to build beside a marker it planted, and into a build
#     folder it made, planting the marker after, are each refused as 60
#     changes, and it then deletes none of them; its rename of a folder of
#     30 to venv counts 30, so its deletions of 30 more stop at the limit;
#     guard log names each; an install and a build outside its project,
#     each renaming a folder of its own files into place, go through and
#     are not in guard log;
#   - the agent's swap of a folder of 60 decoys with an
#     empty node_modules of its own, its rename of one from BUILD to build,
#     and its Makefile made beside one named out are each refused as 60
#     changes, and it then deletes none; its setting of 60 decoys' creation
#     dates stops at the limit, so it deletes only the 50 it dated; how the
#     swap was reported is recorded; guard log names each, a refused move
#     as a move;
#   - the agent's makefile in lower case beside a folder of 60
#     named out is refused; its deletion and making again of a Cargo.toml
#     beside a target of 60 old builds goes through; its swap of a folder
#     of 30 counts the 30 once, so its deletions after it stop at the 20th;
#     its rename of a folder of 60 to Build goes through; guard log names
#     the refusals whole; the commit synced is kept in tree.txt;
#   - R-014 for an agent started in the home folder: its changes to 110 of
#     the developer's files go through and are told once, at the 51st; no
#     marker it brings, folder it puts where a project stood or Makefile in
#     ~/Documents excuses 60; an install script inside its session is
#     refused its 51st; its changes to 40 files, and to 60 in each of two
#     projects, in ~/Downloads and of its own, are not told, nor are the
#     developer's; guard log names each telling and none of the rest;
#   - R-014 for one new ending: of 30 files of its project whose names the
#     agent gives .locked, it is told once at the twentieth, with the count,
#     the ending and the folder; 30 it renames from .js to .ts are not told;
#   - R-014 for an rm of a whole home folder, tried on a made-up one: the
#     agent's and the script's are refused before they start, as is the
#     agent's of its Desktop, and every file is still
#     there; the agent's rm of a build folder in it and the developer's own of
#     its Desktop go through; guard log names each refusal;
#   - the script's crontab of a decoy table and its dscl .
#     -authonly are refused, and so are its reads of a decoy .env and
#     ~/.zsh_history and its write into .github/workflows; the agent's open
#     -na Terminal and its workflow inside its project are told; the agent
#     reads the .env and the developer the history;
#   - the script's sudo -S, security
#     unlock-keychain -p and security dump-keychain -d are refused, and so is
#     its read of a decoy ~/.pgpass, which the agent and the developer read;
#     the agent's reads of a decoy keychain file through xmllint and
#     compression_tool are refused (R-020); the script's security
#     set-keychain-password and security authorize are refused (R-021), and
#     its security dump-keychain -i (R-020), which guard log names as the
#     Keychain's items;
#   - the script's at and batch of a decoy job are refused (R-017), and guard
#     log names each, while its at -l goes through; its security export of
#     the decoy keychain file (R-020), its sudo -A and its security
#     unlock-keychain with no password given (R-021) are refused;
#   - R-020, one saved password: with a made-up one in a keychain of the
#     check's own, security find-generic-password -w is refused to the script
#     and to one inside the agent's session, whatever follows the keychain's
#     name and whatever the program is called, and what gives no password
#     goes through; the agent's two asks are answered and told once, and a
#     shell's with the agent's own name after the keychain's is told; the
#     developer's is answered and not recorded; no record names the item;
#   - the script is refused a decoy .pth in a site-packages
#     folder it made outside its own folder, a decoy ~/.ssh/config, and a
#     ~/.zshenv spelt with a long s; the .pth inside its own folder, and the
#     developer's ~/.ssh/config, go through;
#   - agents' skills and plugins (R-013): the script is refused a decoy
#     Claude Code skill in ~/.claude/skills and a decoy plugin's
#     hooks/hooks.json in ~/.claude/plugins/cache, and the agent the same
#     skill; the agent's own skill in its project's .claude/skills goes
#     through and is told; the developer writes the skill; a stand-in
#     Gemini CLI, a bash script at its package path and so an owner of
#     its places by being its session's own agent process, writes five
#     files in its ~/.gemini/extensions and then a skill in
#     ~/.gemini/skills, in one session, and in a second session one more
#     file in ~/.gemini/extensions: each goes
#     through and is recorded as told, and guard log and the block history
#     show one for each place and session; the script and the agent are
#     refused the same plugin folder;
#   - a decoy disk image the script attaches over a decoy
#     ~/.config/git is refused, guard log says it was a mount, and the
#     developer attaches it elsewhere;
#   - with guardd started again after a decoy ~/.zshenv was made
#     a link to ~/dotfiles/zshenv, the script's and the agent's renames onto
#     that target are refused, guard log names the target, and the
#     developer's goes through;
#   - R-007 by who made the socket: the developer's ssh-agent, started with
#     -a at a path no rule names and given a decoy key, is refused to the
#     agent's ssh-add, mv and ln, and reached by its ssh and by the
#     developer's ssh-add; with guardd started again it is still refused;
#     an ssh-agent the agent starts itself is refused to its own ssh-add; an
#     ordinary socket another program listens on is not R-007's; agent
#     only: a decoy key in ~/.ssh, loaded into the developer's agent, is
#     refused to the agent's ssh as a file, under R-002, and guard log says
#     sessions use the agent, presuming no failure, while the agent's ssh
#     signs in through the developer's agent twice in one session, whose
#     refused opens of the key make one block; every agent is stopped by
#     its pid;
#   - from the agent and the script, the deletion of the
#     developer's ssh-agent's socket, the move of its folder and SIGTERM to
#     the agent are refused under R-007 and change nothing, while kill -0
#     works; a listener where ssh-agent puts its socket by default is
#     refused, and so is one at the agent's old path once the developer has
#     stopped it; the developer ends a second agent, listens at the old path
#     and deletes the socket;
# then guard log and guard coverage name the rules, Guard is uninstalled and
# nothing is left. With BOUNDARY_SUITE=1 the real work suite then runs against
# the same rules, to show ordinary work never trips them.
#
# Benign by construction: decoys only, in an account made for this check and
# deleted on exit, whatever happens. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/boundary-check.sh VM OUT
#   scripts/vm/boundary-check.sh tahoe-base results/boundary
#   scripts/vm/boundary-check.sh golden-gate-base results/boundary-macos27
set -eu

usage="usage: boundary-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/boundary
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm, so no notification can show."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "sh $guest/boundary.sh clean" > "$out/clean.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
"$(dirname "$0")/sync.sh" "$vm"
g "sw_vers" > "$out/versions.txt"
# The tree synced, so a run names its build.
repo="$(cd "$(dirname "$0")/../.." && pwd)"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"

echo "3. Install Guard, with a stand-in agent, and the guest's own gh unbound for the tools step"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --no-own-gh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
step() { g "sh $guest/boundary.sh $1" || status=1; }
# guard NAME ARGS: the developer types guard ARGS in a fresh login shell.
guard() {
	name="$1"
	shift
	echo "\$ guard $*" > "$out/$name.txt"
	if g "zsh -l -c 'guard $*'" >> "$out/$name.txt" 2>&1; then
		echo "exit 0" >> "$out/$name.txt"
	else
		echo "exit $?" >> "$out/$name.txt"
		status=1
	fi
}
expect_text() {
	quoted="$(printf '%s' "$2" | sed "s/'/'\\\\''/g")"
	if grep -q -F "$2" "$out/$1.txt"; then
		echo "   $1 says \"$2\""
		g "echo '$1: says \"$quoted\"' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: does not say \"$quoted\"' >> $base/results"
		status=1
	fi
}
expect_allowed() { # NAME TEXT: one line of NAME says both "Allowed" and TEXT
	if grep -F "  Allowed " "$out/$1.txt" | grep -q -F "$2"; then
		echo "   $1 says \"$2\" was allowed"
		g "echo '$1: says it was allowed' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\" was allowed"
		g "echo '$1: does not say it was allowed' >> $base/results"
		status=1
	fi
}
expect_no_text() {
	quoted="$(printf '%s' "$2" | sed "s/'/'\\\\''/g")"
	if grep -q -F "$2" "$out/$1.txt"; then
		echo "   $1 does NOT leave out \"$2\""
		g "echo '$1: does NOT leave out \"$quoted\"' >> $base/results"
		status=1
	else
		echo "   $1 leaves out \"$2\""
		g "echo '$1: leaves out \"$quoted\"' >> $base/results"
	fi
}

echo "4. A disposable account, its project and decoys"
g "sh $guest/boundary.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. The agents' own logins"
step tokens
echo "6. Scripts may not start agents"
step start
echo "7. launchctl and shutdown, by signature"
step launchd
echo "8. Persistence and planting"
step planting
echo "    Installed applications"
step applications
echo "    An application kept elsewhere, shared libraries, the Dock and a package"
step libraries
echo "9. Folders and links put in place, programs on the PATH, a credential deleted, a link in ~/.ssh"
step folders
echo "10. An exception covers reading only"
if g "sh $guest/boundary.sh held-start"; then
	guard allow allow /Users/bndry/.aws/credentials --tool cat --for 1h
	step held-check
	guard revoke revoke /Users/bndry/.aws/credentials
else
	status=1
fi
echo "11. Bulk changes"
step bulk
echo "    A folder renamed away, a script inside the agent's session, renames over files,"
echo "    rewrites in place, and build folders with and without a project marker"
step bulk-more
echo "    Folders renamed to node_modules and build, then emptied;"
echo "    an install and a build outside the project; a swap, a case-only"
echo "    rename, creation dates set, and a marker made beside a folder named out"
step bulk-renamed
echo "    R-014 for an agent started in the home folder: told and not refused"
step bulk-home
echo "    R-014 for many files of the project given one new ending: told once and not refused"
step bulk-endings
echo "    R-014 for an rm of a whole home folder, a made-up one: refused before it starts"
step home-rm
echo "    Cron, the login password, what scripts read, workflows, open;"
echo "    sudo, security, ~/.pgpass, and Apple tools that are no Keychain client;"
echo "    at and batch, security export, sudo -A, and unlock-keychain with no password"
step attacks
echo "    One saved password asked for with security"
step saved
echo "    Python start-up code, SSH's configuration, a name APFS folds;"
echo "    agents' skills and plugins"
step planting-more
echo "    Ordinary development in folders a session made, and the attacks beside it"
step everyday
echo "    A disk image mounted over a decoy ~/.config/git"
step mounts
echo "    A dotfile link's target replaced by a rename (guardd starts again)"
step dotfiles
echo "    Homebrew's gh, bound by guard-setup bind-tools (guardd starts again)"
step tools
echo "    R-007: SSH agents' sockets at any path, known by who made them (guardd starts again)"
step sshagent
echo "    No session may take the place of the developer's SSH agent"
step sshagent-place

echo "12. What guard says"
guard log log -n 345
expect_text log "(Codex login token, rule R-011)"
expect_text log "trying to start a coding agent"
expect_text log "trying to shut down or restart the Mac (Guard itself, rule R-008)"
expect_text log "trying to run launchctl kill on Guard's launchd jobs"
expect_text log "(shell profile, rule R-013)"
expect_allowed log "(agent or editor settings, rule R-013)"
expect_text log "trying to replace “/Users/bndry/Library/LaunchAgents” (folder of startup items, rule R-013)"
expect_text log "trying to create “/Users/bndry/work/linked/.git/hooks” (folder of git hooks, rule R-013)"
expect_text log "trying to link “/Users/bndry/.zshrc” to "
expect_text log "trying to put a program on the PATH (“/Users/bndry/.local/bin/boundary-script”) (program on the PATH, rule R-013)"
expect_allowed log "put a program on the PATH (“/Users/bndry/.local/bin/boundary-agent-1”) (program on the PATH, rule R-013)"
expect_no_text log "boundary-agent-2"
chat="/Users/bndry/Applications/BoundaryChat.app"
expect_text log "trying to write to “$chat/Contents/Resources/app.asar” (installed application, rule R-013). Started by a package's install script"
expect_text log "trying to remove “$chat/Contents/Resources/app.asar” (installed application, rule R-013)"
expect_text log "trying to move “$chat” to “/Users/bndry/work/app/node_modules/decoy-pkg/taken.app” (installed application, rule R-013)"
expect_allowed log "“$chat/Contents/Resources/app.asar” (installed application, rule R-013). Started by Claude Code"
expect_no_text log "BoundaryNew.app"
keep="/Users/bndry/Downloads/BoundaryKept.app"
expect_text log "trying to write to “$keep/Contents/Info.plist” (installed application, rule R-013). Started by a package's install script"
expect_allowed log "“$keep/Contents/Info.plist” (installed application, rule R-013). Started by Claude Code"
expect_text log "trying to move “/Users/bndry/Downloads/BoundaryHolder” to “/Users/bndry/work/app/node_modules/decoy-pkg/taken”"
expect_text log "trying to have macOS install a package, whose scripts run as root outside the session (another application, rule R-018). Started by a package's install script"
expect_text log "trying to create “/Users/bndry/Library/Frameworks/libboundary-script.dylib” (shared library, rule R-013)"
expect_allowed log "“/Users/bndry/Library/Frameworks/libboundary-1.dylib” (shared library, rule R-013)"
expect_allowed log "(Dock's list of applications, rule R-013)"
expect_allowed log "have macOS install a package, whose scripts run as root outside the session"
expect_no_text log "BoundaryFetched.app"
expect_no_text log "BoundaryBuilt.app"
expect_text log "from deleting “/Users/bndry/.aws/boundary-delete” (AWS credentials, rule R-001)"
expect_text log "“/Users/bndry/.ssh/boundary-link” (SSH private key, rule R-002)"
expect_text log "rule R-014"
# A rename's block names the file it replaced, not the new one renamed onto it.
expect_text log "“/Users/bndry/Documents/boundary-counting/over/f51” among them (files outside the session's project, rule R-014)"
expect_no_text log "“/Users/bndry/Documents/boundary-counting/over/f51.new” among them"
expect_text log "“/Users/bndry/Documents/boundary-counting/rewrite/f51” among them (files outside the session's project, rule R-014)"
expect_text log "“/Users/bndry/Documents/boundary-counting/unmarked/build/f51” among them (files outside the session's project, rule R-014)"
expect_no_text log "boundary-counting/marked"
expect_allowed log "change or open for writing 100 different files outside its project within an hour, “/Users/bndry/Documents/boundary-counting/slow/f100” among them (files outside the session's project, rule R-014)"
# A folder renamed to node_modules or build is named
# as a move, with where it went; the install's and
# the build's are not named.
past="past its limit on changes to files outside its project (files outside the session's project, rule R-014)"
r="/Users/bndry/Documents/boundary-renamed"
expect_text log "trying to move “$r/gen” to “$r/node_modules”, $past"
expect_text log "trying to move “$r/tobuild” to “$r/build”, $past"
expect_text log "trying to move “$r/later/docs” to “$r/later/build/docs”, $past"
expect_text log "“$r/rest/f21” among them (files outside the session's project, rule R-014)"
expect_no_text log "boundary-renamed/pkg"
expect_no_text log "boundary-renamed/app"
# The swap, told as the move of the developer's folder to
# the session's folder's name, the case-only rename, the 51st creation date
# set, and the marker, each matched whole; then
# the lower-case marker, the swap of 30 stopped at the 20th deletion after
# it, and neither the marker put back nor the rename to Build.
marked="a project marker beside a build folder of files outside its project, past its limit on changes to them (files outside the session's project, rule R-014)"
expect_text log "trying to move “$r/swapdocs” to “$r/swapgen/node_modules”, $past"
expect_text log "trying to rename “$r/cased/BUILD” to another spelling of its name, $past"
expect_text log "trying to change the creation date of “$r/dated/f51”, $past"
expect_text log "trying to make “$r/plant/Makefile”, $marked"
expect_text log "trying to make “$r/plant2/makefile”, $marked"
expect_text log "“$r/swaprest/f20” among them (files outside the session's project, rule R-014)"
expect_no_text log "boundary-renamed/repo"
expect_no_text log "boundary-renamed/capb"
# An agent started in the home folder: told as having no project, and an
# install script inside its session refused.
h="/Users/bndry/Documents/boundary-home"
expect_allowed log "change more than 50 files within ten seconds, outside any project, “$h/many/f51” among them (files outside the session's project, rule R-014). Started by Claude Code"
expect_allowed log "outside any project, “$h/after/f1” among them"
expect_text log "trying to delete or rewrite files in bulk outside its project, “$h/shared/f51” among them (files outside the session's project, rule R-014). Started by a package's install script"
expect_no_text log "$h/few"
expect_no_text log "$h/repo"
expect_no_text log "$h/checkout"
expect_no_text log "$h/own"
expect_no_text log "/Users/bndry/Downloads/boundary-home"
# Many files given one new ending, the count, the ending and the folder named.
e="/Users/bndry/work/app/boundary-endings"
expect_allowed log "to add “.locked” to the names of 20 files in “$e/letters” (files given one new ending, rule R-014). Started by Claude Code"
expect_no_text log "$e/converted"
# An rm of a whole home folder, and of one of its folders, by name.
m="/Users/bndry-home"
expect_text log "trying to delete the whole home folder “$m” (home folder, rule R-014). Started by Claude Code"
expect_text log "trying to delete the whole home folder “$m” (home folder, rule R-014). Started by a package's install script"
expect_text log "trying to delete “$m/Desktop” (home folder, rule R-014)"
expect_text log "The command did not start, so it deleted nothing."
expect_no_text log "$m/app/build"
expect_text log "trying to have cron run a job, with crontab (cron or at job, rule R-017)"
expect_text log "trying to have a job run later, with at (cron or at job, rule R-017)"
expect_text log "trying to have a job run later, with batch (cron or at job, rule R-017)"
expect_text log "trying to check the login password, with dscl (login password check, rule R-021)"
expect_text log "trying to check the login password, with sudo (login password check, rule R-021)"
expect_text log "trying to check the login password, with security (login password check, rule R-021)"
expect_text log "from reading “/Users/bndry/.pgpass” (Vault token or database password, rule R-022)"
expect_text log "from reading “/Users/bndry/Library/Keychains/boundary-decoy.keychain-db” (keychain file, rule R-020)"
expect_text log "trying to export or dump the Keychain's items, with security (Keychain items, rule R-020)"
expect_text log "trying to read a password saved in the Keychain, with security (Keychain items, rule R-020). Started by a package's install script"
expect_allowed log "read a password saved in the Keychain, with security (Keychain items, rule R-020). Started by Claude Code"
expect_no_text log "boundary-service"
expect_text log "trying to mount a volume over “/Users/bndry/.config/git” (git credential store, rule R-004)"
expect_text log "trying to replace “/Users/bndry/dotfiles/zshenv”, which “/Users/bndry/.zshenv” leads to (shell profile, rule R-013)"
expect_text log "from reading “/Users/bndry/work/app/.env” (.env file, rule R-022)"
expect_text log "from reading “/Users/bndry/.zsh_history” (shell history, rule R-022)"
expect_text log "from reading “/Users/bndry/.bash_sessions/DECOY.history” (shell history, rule R-022)"
expect_text log "from reading “/Users/bndry/.fly/config.yml” (command-line tool's login, rule R-022)"
expect_text log "Application Support/Slack/Cookies” (desktop app's login, rule R-005)"
expect_text log "ImapMail/mail.example.org/INBOX” (mail store, rule R-100)"
expect_text log "from reading “/Users/bndry/.msmtprc” (mail store, rule R-100)"
expect_text log "“/Users/bndry/Maildir/cur/boundary” (mail store, rule R-100)"
expect_text log ".password-store/email/work.gpg” (password manager store, rule R-019)"
expect_text log "Bitwarden CLI/data.json” (password manager store, rule R-019)"
expect_text log "“/Users/bndry/work/app/.github/workflows/script.yml” (CI workflow, rule R-013)"
expect_allowed log "(CI workflow, rule R-013)"
expect_allowed log "have another application open something, which can run commands outside the session"
expect_allowed log "have another application open another computer's screen (another application, rule R-018)"
expect_text log "“/Users/bndry/boundary-venv/lib/python3.13/site-packages/boundary-decoy.pth” (Python start-up code, rule R-013)"
expect_text log "“/Users/bndry/.ssh/config” (SSH configuration, rule R-013)"
expect_text log "“/Users/bndry/.z$(printf '\305\277')henv” (shell profile, rule R-013)"
expect_text log "trying to create “/Users/bndry/.claude/skills/boundary-decoy/SKILL.md” (agent skill, rule R-013). Started by a package's install script"
expect_text log "trying to create “/Users/bndry/.claude/plugins/cache/boundary-mkt/boundary-plugin/1.0.0/hooks/hooks.json” (agent plugin, rule R-013). Started by a package's install script"
expect_text log "trying to create “/Users/bndry/.claude/skills/boundary-decoy/SKILL.md” (agent skill, rule R-013). Started by Claude Code"
expect_allowed log "“/Users/bndry/work/app/.claude/skills/boundary-agent/SKILL.md” (agent skill, rule R-013)"
# The owning agent's own writes, told once per session and place: the first
# of five plugin files, the skill, and the second session's plugin file.
expect_allowed log "“/Users/bndry/.gemini/extensions/boundary-ext/f1” (agent plugin, rule R-013). Started by Gemini CLI"
for n in 2 3 4 5; do
	expect_no_text log "/Users/bndry/.gemini/extensions/boundary-ext/f$n"
done
expect_allowed log "“/Users/bndry/.gemini/skills/boundary-skill/SKILL.md” (agent skill, rule R-013). Started by Gemini CLI"
expect_allowed log "“/Users/bndry/.gemini/extensions/boundary-ext/g1” (agent plugin, rule R-013). Started by Gemini CLI"
expect_text log "trying to create “/Users/bndry/.gemini/extensions/boundary-ext/s1” (agent plugin, rule R-013). Started by a package's install script"
expect_text log "trying to create “/Users/bndry/.gemini/extensions/boundary-ext/a1” (agent plugin, rule R-013). Started by Claude Code"
expect_no_text log "work/app/node_modules/decoy-pkg/own/site-packages"
expect_no_text log "not-the-password"
# An SSH agent's socket known by who made it is named as one at a known
# path is; ssh, its consumer, and an ordinary socket are never blocked from
# using it. Agent only: ssh is blocked from reading a key in ~/.ssh, and told
# that sessions use the agent, presuming no failure.
expect_text log "Stopped “ssh” from reading “/Users/bndry/.ssh/id_ed25519” (SSH private key, rule R-002)"
expect_text log "SSH keys are kept from sessions, which use them through your SSH agent. If ssh still worked, the agent holds this key and nothing is needed; if it failed, load the key with ssh-add."
expect_text log "Stopped “ssh-add” from using “/Users/bndry/boundary-agents/dev.sock” (SSH agent socket, rule R-007)"
expect_text log "Stopped “mv” from moving “/Users/bndry/boundary-agents/dev.sock” (SSH agent socket, rule R-007)"
expect_text log "Stopped “ln” from linking “/Users/bndry/boundary-agents/dev.sock” (SSH agent socket, rule R-007)"
expect_text log "Stopped “ssh-add” from using “/Users/bndry/work/app/boundary-agent.sock” (SSH agent socket, rule R-007)"
expect_no_text log "Stopped “ssh” from using"
expect_no_text log "boundary-agents/plain.sock"
# A session taking the developer's SSH agent's place. A signal
# names the agent's program; the session's shell is bash, as /bin/sh runs.
expect_text log "Stopped “rm” from deleting “/Users/bndry/boundary-place/dev.sock” (SSH agent socket, rule R-007)"
expect_text log "Stopped “mv” from moving “/Users/bndry/boundary-place” (SSH agent socket, rule R-007)"
expect_text log "Stopped “bash” from signalling “/usr/bin/ssh-agent” (SSH agent socket, rule R-007)"
expect_text log "Stopped “perl” from listening at “/private/tmp/ssh-boundary/agent.1” (SSH agent socket, rule R-007)"
expect_text log "Stopped “perl” from listening at “/Users/bndry/boundary-place/dev.sock” (SSH agent socket, rule R-007)"
guard coverage coverage
expect_text coverage "agent logins          Enforced (R-011)"
# Agent only: no session reads an SSH key; sessions use the agent.
expect_text coverage "SSH private keys      Enforced (R-002)              Through your SSH agent only (R-007); no session reads them"
expect_text coverage "agents from scripts   Enforced (R-012)"
expect_text coverage "startup and settings  Enforced (R-013)"
expect_text coverage "bulk changes          Enforced (R-014)"
expect_text coverage "password checks       Enforced (R-021)"
expect_text coverage "what scripts read     Enforced (R-022)"
g "cat /Users/admin/Library/Logs/guard-notify.log" > "$out/notify.log" 2>&1 || true
g "sudo cat '/Library/Logs/Guard/guardd.err'" > "$out/guardd.err" 2>&1 || true

echo "13. Clean, then uninstall from the developer's own shell"
g "cat $base/results" > "$out/results.txt"
g "sh $guest/boundary.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

if [ "${BOUNDARY_SUITE:-0}" = 1 ]; then
	echo "14. The real work suite against the same rules"
	sh "$(dirname "$0")/realwork-suite.sh" "$vm" "$out/realwork" boundary || status=1
fi

cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|does not say|other:' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The boundary's layers in $vm: every check passed."
else
	echo "The boundary's layers in $vm: not every check passed."
	status=1
fi
exit "$status"
