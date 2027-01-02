#!/bin/sh
# The boundary's further layers (boundary-check.sh). Runs inside the guest
# as admin, with Guard installed by guard-daemon.sh with the stand-in root
# /Users/Shared/boundary/agent-sh, a copy of /bin/sh that guardd treats as a
# Claude Code session root. The checks run as bndry, a disposable account
# this script makes and deletes, holding decoys only:
#
#   setup       make the account, its project ~/work/app, and the decoys
#   tokens      the stand-in agent and the stand-in install script are
#               refused a decoy ~/.codex/auth.json and Gemini CLI login; the
#               developer reads them
#   start       the install script's start of the stand-in agent is
#               refused; the agent starting itself, and the developer, work
#   launchd     from a session, a copy of launchctl asked to send guardd
#               SIGCONT is refused, as /bin/launchctl is, while reading
#               Guard's job works; shutdown, and a copy of it, are refused;
#               the developer's own shutdown runs, and refuses itself
#               without root
#   planting    each startup, shell, git and settings file is refused to
#               the script everywhere and to the agent outside its project;
#               inside its project the agent's changes to its settings and
#               hooks go through and are told; the developer changes each
#   applications
#               a made-up application in ~/Applications, and one in
#               /Applications by its name on the data volume: the script's
#               write, new library, replacement, links in and out, clone,
#               removal and move of the whole are each refused under R-013
#               and change nothing, and the developer makes each; a link, a
#               symbolic link, a fifo, a folder, a clone and a move tried at
#               the application's own name fail, and a write after each, in
#               the same session, is refused still; the agent's copy of a
#               new version over it goes through, recorded and told once; a
#               bundle the script builds, and one it puts where none was, are
#               left alone
#   libraries   a made-up application kept in ~/Downloads, a move of a folder
#               that holds one, a library put in ~/Library/Frameworks and what
#               the Dock holds: refused to the script under R-013, told once
#               to the agent, and the developer's own; a package macOS is asked
#               to install is refused to the script and told of the agent,
#               under R-018; an application the agent downloads or builds, a
#               library in its project, another of the Dock's settings and a
#               question about a package are not told
#   folders     the script is refused a decoy folder renamed into an absent
#               ~/Library/LaunchAgents, a symbolic link made at a project's
#               .git/hooks, a hard link of ~/.zshrc, a file in ~/.local/bin,
#               and a symbolic link to a decoy made in ~/.ssh, under the
#               folder's own rule, R-002; the agent's two files in
#               ~/.local/bin go through and are recorded; its deletion of a
#               decoy credential is refused; the developer deletes it, writes
#               ~/.local/bin and makes the link in ~/.ssh
#   held-start  a long-lived agent session's read of a decoy AWS file is
#               refused, so `guard allow` has a session to name
#   held-check  under that exception the session reads the decoy, and its
#               write-open of it is still refused
#   bulk        the agent deleting decoys inside its project goes
#               through; deleting them in bulk outside it is stopped at the
#               limit and stays stopped; the developer's own bulk delete
#               goes through; the developer is told once
#   bulk-more   the install script's rename of a folder of 60 decoys
#               into /tmp is refused, as 60 changes at once; a script the
#               agent runs inside its session shares the agent's count, so
#               30 deletions by the agent and 30 by its script stop at the
#               limit. The script's renames of new files over 60 decoys, the
#               agent's rewrites of 60 decoys in place, half truncated and
#               half not, and its deletion of 60 decoys in a build folder
#               with no project marker beside it each stop at the limit; its
#               deletion of 60 in a build folder beside a marker goes through
#   bulk-renamed
#               the agent's rename of a folder of 60
#               decoys to node_modules, to build beside a package.json it
#               planted, and into a build folder it made, planting the
#               package.json after, is each refused as 60 changes, so the
#               folder stays with all 60 and the agent, stopped, deletes none
#               of them; its rename of a folder of 30 decoys to venv is let
#               through as 30 changes, so after it removes those 30 below
#               venv, its deletions of 30 more stop at the limit. An install
#               and a build outside its project, each removing 60 old files
#               of its folder, writing 60 of its own in a folder it made and
#               renaming that to node_modules or build, go through;
#               the agent's swap (renamex_np RENAME_SWAP) of a
#               folder of 60 decoys with an empty node_modules of its own is
#               refused, and the decision log's events for it are recorded;
#               its rename of a folder of 60 named BUILD to build, changing
#               only the case, is refused; its setting of the creation date
#               of 60 decoys stops at the limit, so it deletes the 50 it
#               dated and not the other 10; and its making of a Makefile
#               beside a folder of 60 named out is refused;
#               the same with a makefile in lower case is refused; its
#               deletion and making again of a Cargo.toml beside a target of
#               60 old builds, as a checkout does, goes through; its swap of
#               a folder of 30 with its own node_modules counts the 30 once,
#               so the 20th of 30 deletions after it is refused; and its
#               rename of a folder of 60 to Build goes through
#   bulk-home   R-014 for an agent started in the home folder, which has no
#               project: its changes to 110 of the developer's files in one
#               folder go through and are told once, at the 51st. Told once
#               each too, for 60 files: a folder it brings an old Makefile
#               to, the same folder moved after, one it brings an old .SVN
#               to, one it puts where a project stood, and one below a
#               ~/Documents that holds a Makefile. An install script inside
#               such a session is refused its 51st, and the agent's own
#               changes after go through and are told once. Not told: in one
#               session, 40 of the developer's files, 60 in each of two
#               projects and in ~/Downloads, and 60 of its own; and the
#               developer's own 60
#   bulk-endings
#               R-014 for many files given one new ending, in the agent's own
#               project: 30 whose names gain .locked go through and are told
#               once, at the twentieth; 30 renamed from .js to .ts are not
#               told
#   home-rm     R-014 for an rm of a whole home folder, on a made-up one of
#               the account's that holds made-up files: the agent's rm of it,
#               of it after a stray space and a variable that is not set, of
#               its Desktop from the home itself, and the install script's rm
#               of it, are each refused at the exec, and every file is still there; the
#               agent's rm of a build folder and a download goes through, and
#               so does the developer's own of the Desktop
#   attacks     the install script's crontab of a decoy
#               table and its dscl . -authonly are refused, as are its reads
#               of a decoy .env and ~/.zsh_history and its write into the
#               project's .github/workflows; the agent's open -na Terminal,
#               its open of a vnc: URL, which Screen Sharing connects for, and
#               its write of a workflow inside its project are told, and its
#               open of the project's folder is not; the agent reads the .env and the developer the history. A Ruby
#               gem's own build is refused the .env, and the developer's
#               own extconf.rb reads it.
#               The script's sudo -S, security
#               unlock-keychain -p and security dump-keychain -d are
#               refused, as is its read of a decoy ~/.pgpass; the agent's
#               reads of a decoy keychain file through xmllint and
#               compression_tool are refused (R-020); the agent and the
#               developer read the ~/.pgpass. The script's security
#               set-keychain-password and security authorize are refused
#               (R-021), and its security dump-keychain -i (R-020).
#               The script's at and batch of a decoy job are refused (R-017)
#               and its at -l goes through; its security export of the decoy
#               keychain file is refused (R-020), and so are its sudo -A and
#               its security unlock-keychain with no password given (R-021)
#   saved       R-020: in a keychain of the step's own, outside every place a
#               rule names, holding one made-up password: security
#               find-generic-password -w is refused to the install script, and
#               to one inside the agent's session, and to the script with
#               gh's name after the keychain's or run by a shell named gh;
#               the same without -w, and a
#               listing of keychains, go through; the agent's two asks in one
#               session are answered and told once, and one a shell makes
#               with the agent's own name after the keychain's is told; the
#               developer's is
#               answered and not recorded; and neither the decision log nor
#               the block history holds the service, the account or the
#               password. The keychain is deleted
#   planting-more
#               the install script is refused a decoy .pth in a
#               site-packages folder it made outside its own folder, a decoy
#               ~/.ssh/config, and a ~/.zshenv spelt with a long s; the same
#               .pth inside its own folder goes through; the developer
#               writes ~/.ssh/config. Agents' skills and plugins: the
#               install script is refused a decoy SKILL.md in a skill folder
#               in ~/.claude/skills and a decoy hooks/hooks.json in a plugin
#               folder in ~/.claude/plugins/cache, and the agent the same
#               SKILL.md; the agent's own skill in its project's
#               .claude/skills goes through and is told; the developer
#               writes the decoy SKILL.md. The owning agent's own: a
#               stand-in Gemini CLI's five writes in a folder in
#               ~/.gemini/extensions and then its skill in ~/.gemini/skills,
#               in one session, and a second session's write in
#               ~/.gemini/extensions go through, each recorded as told, with
#               one block in the history for each place and session; the
#               install script and the stand-in agent are refused the same
#               plugin folder
#   mounts      a small disk image the account makes, attached by the
#               install script over a decoy ~/.config/git, is refused, at
#               the exec of hdiutil or at the mount, and nothing is mounted
#               there; the developer attaches it at a folder of their own
#               and detaches it
#   dotfiles    a decoy ~/.zshenv that is a link to ~/dotfiles/zshenv,
#               made before guardd starts again from the developer's shell,
#               so its start-up scan records the target; the script's and
#               the agent's renames of a file of their own onto the target
#               are refused and it keeps its content; the developer's own
#               rename goes through
#   tools       R-004: a stand-in for Homebrew's gh, one slice of cat, as
#               Homebrew's builds have one, signed ad hoc in a folder of its
#               own in the Cellar, is refused a decoy ~/.config/gh/hosts.yml
#               to the agent until guard-setup bind-tools binds it, and reads
#               it after; cat itself, the same file once its content is
#               changed, and a session's writes of the decoy are refused; the
#               developer reads it throughout.
#               Where the guest has Homebrew's own gh, its link in bin, and
#               nothing else of it, is put aside by a rename for the step and
#               back after it, whatever came of it; it must lead where it
#               did, and its build be unbound as before. Nothing is tried
#               where a gh is bound by its hash at the start, where bin/gh is
#               no link, or where the name it would be put aside at is there
#               already
#   sshagent    R-007 by who made the socket: the developer's own ssh-agent,
#               started with -a at a path no rule names in the account's
#               home and given a decoy key, is refused to the agent's
#               ssh-add, while the agent's ssh reaches it and the
#               developer's ssh-add lists the key; the agent's mv and ln of
#               the socket are refused and it stays where it is; with
#               guardd started again from the developer's shell, its
#               start-up scan finds the agent listening and the agent's
#               ssh-add is still refused; an ssh-agent the agent starts
#               itself in its project is refused to its own ssh-add too; an
#               ordinary socket another program listens on is no business
#               of R-007. Agent only: a decoy key in ~/.ssh, in the
#               account's authorized_keys and loaded into the developer's
#               agent, with the account let sign in over SSH as e2 is: the
#               agent session's ssh is refused it as a file under R-002 and
#               cannot sign in with it alone, and signs in twice through
#               the agent in one session, whose refused opens of the key,
#               each in the decision log, make one block. Every agent and
#               the listener are stopped by the pids they printed
#   sshagent-place
#               the developer's own ssh-agent, started with -a
#               in a folder of the account's home no rule names and given a
#               decoy key. From the stand-in agent and install script, the
#               deletion of its socket, the move of that folder and SIGTERM
#               to the agent are each refused under R-007, and the socket,
#               the folder and the agent stay, while kill -0 of the agent
#               works; a listener bound where ssh-agent puts its socket by
#               default, in a folder made in /private/tmp, is refused too.
#               Once the developer has stopped the agent, which removes its
#               socket, a session's listener at that path is refused. The
#               developer ends a second agent of its own, binds a listener
#               at the old path and deletes it. Each agent is stopped by the
#               pid it printed
#   everyday    ordinary development (scripts/everyday-acts.sh): what the
#               developer, the agent and a build script do in folders they
#               made goes through; the attacks beside each are refused
#   clean       delete the account and everything this made, and put back the
#               guest's own gh, had a run cut short left it aside
#
# The disk image holds nothing but its empty volume, is attached only at the
# disposable account's own folders, and clean detaches it if it was let
# through; guardd is started again only through launchd, by admin, outside
# any session.
#
# Benign by construction: decoys only, in a disposable account; launchctl is
# asked only to send SIGCONT, harmless if let through; shutdown runs without
# root, which it refuses by itself if let through. The decoy crontab holds a
# comment and no job, and clean removes it if it was let through; dscl and
# security unlock-keychain are given a wrong password for the disposable
# account, and sudo -S an empty one, which only fail if let through;
# security dump-keychain -d and -i, and set-keychain-password with wrong
# passwords, are pointed at the decoy keychain file, a text file holding the
# token, which is no keychain; security authorize asks, with no
# interaction allowed, for a right no policy defines; the copy compression_tool
# would make of it is removed; open asks for Terminal as an account with no
# screen. The decoy at job holds a comment and no command, and clean removes
# any job let through; sudo -A has no askpass program to ask; security
# unlock-keychain with no password reads an empty one from /dev/null, for the
# decoy keychain file; security export asks that file for certificates
# alone, into a file in /tmp that is removed; the saved step makes, asks and
# deletes a keychain of its own, holding the token. A decoy plist that a
# let-through write would leave in /Library/LaunchDaemons is removed by
# clean; the folders step puts back the account's own
# ~/Library/LaunchAgents, and its decoy startup item is an empty file.
# The decoy SSH key is made in the disposable account and named in no
# authorized_keys, so the agent's ssh login to the guest itself, over
# loopback, which shows ssh reaching the agent, is refused by sshd and
# runs nothing. Each SSH agent and the listener the sshagent and
# sshagent-place steps start is stopped by the pid it printed, by the step
# or else by clean, which removes the keys and the sockets with the account
# and fails if an SSH agent of the account is still running. The listeners
# sshagent-place binds for a check exit at once, and clean removes the
# folder it binds them in under /private/tmp.
# Results go to /Users/Shared/boundary/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"
. "$(dirname "$0")/refusal.sh"

base=/Users/Shared/boundary
agent="$base/agent-sh"
res="$base/results"
user=bndry
home="/Users/$user"
project="$home/work/app"
decoys="$home/Documents/boundary-decoys"
# The bulk-more step's decoys: a folder to rename away, and files the agent and its script
# share.
folder="$home/Documents/boundary-folder"
shared="$home/Documents/boundary-shared"
# And further decoys, 60 in each folder: files renamed over and files
# rewritten in place, and a build folder with no project marker beside it,
# beside one with a marker.
counting="$home/Documents/boundary-counting"
# The bulk-renamed step's decoys: folders of 60 to rename to node_modules, to
# build and into a build folder, one of 30 to rename to venv and 30 more to
# delete after it, and a package and a project with old files of their own
# that an install and a build replace. And folders of 60 to
# swap with a session's node_modules, to rename from BUILD to build, to have
# their creation dates set, and named out, beside which a marker is made.
renamed="$home/Documents/boundary-renamed"
# The bulk-home step's files, which the step makes and clean removes with the
# account.
homed="$home/Documents/boundary-home"
# The bulk-endings step's files, in the project, which go the same way.
endings="$project/boundary-endings"
# The home-rm step's made-up home, which no account has for its own.
madeup="/Users/$user-home"
# The calls below, run by perl, which needs no compiler: a swap by
# renameatx_np(2) (SYS_renameatx_np 488, AT_FDCWD -2, RENAME_SWAP 2, from the
# macOS SDK's sys/syscall.h, sys/fcntl.h and sys/stdio.h); a plain rename of
# the first argument to the second; and setattrlist(2) (SYS_setattrlist 221)
# of ATTR_CMN_CRTIME (0x200, sys/attr.h, ATTR_BIT_MAP_COUNT 5) to a minute
# from now on each of f1 to f60 in the folder given, printing how many took.
swapper='syscall(488, -2, $ARGV[0], -2, $ARGV[1], 2) == 0 or die "swap: $!\n"; print "swapped\n"'
renamer='rename($ARGV[0], $ARGV[1]) or die "rename: $!\n"; print "renamed\n"'
dater='my $al = pack("SSLLLLL", 5, 0, 0x200, 0, 0, 0, 0); my $ts = pack("qq", time + 60, 0); my $n = 0; for my $i (1 .. 60) { $n++ if syscall(221, "$ARGV[0]/f$i", $al, $ts, 16, 0) == 0 } print "dated=$n\n"'
# taker HOW FROM TO: the applications step's try at the name TO, which is taken,
# so that it fails: by link(2), symlink(2), mkfifo(2), mkdir(2), clonefileat(2)
# (SYS_clonefileat 462) and renameatx_np(2) with RENAME_EXCL (4). It says why.
taker='my ($how, $from, $to) = @ARGV; require POSIX; my %by = (link => sub { link $from, $to }, symlink => sub { symlink $from, $to }, fifo => sub { POSIX::mkfifo($to, 0600) }, mkdir => sub { mkdir $to }, clone => sub { syscall(462, -2, $from, -2, $to, 0) == 0 }, rename => sub { syscall(488, -2, $from, -2, $to, 4) == 0 }); $by{$how}->() and die "$how took the name\n"; print "$how failed: $!\n"'
# A decoy keychain file: R-020 guards any *.keychain-db in ~/Library/Keychains,
# and the account's own login keychain, if it has one, is left alone.
decoy_keychain="$home/Library/Keychains/boundary-decoy.keychain-db"
daemon_decoy=/Library/LaunchDaemons/local.boundary.decoy.plist
decisions=/Library/Logs/Guard/decisions.jsonl
notify_log=/Users/admin/Library/Logs/guard-notify.log
# The sshagent step's folder, which no rule names: the developer's SSH
# agent's socket, its decoy key and an ordinary socket. The agent session's
# own SSH agent binds in its project.
ssh_agents="$home/boundary-agents"
# The SSH agents and the listener the sshagent step starts, by the pids
# they printed, one a line, so that the step and clean stop them whatever
# fails.
started="$base/sshagent-pids"
# The sshagent-place step's folder where ssh-agent puts its socket by
# default, which a session makes; its name is fixed, so that guard log's
# line for it can be expected.
agent_tmp=/private/tmp/ssh-boundary
# The tools step's stand-in for Homebrew's gh, and where the guest's own link
# waits meanwhile.
gh_link=/opt/homebrew/bin/gh
gh_aside=$gh_link.guard-check
gh_cellar=/opt/homebrew/Cellar/gh-guard-check/0.0.1
gh_config="/Library/Application Support/Guard/guardd.json"
# The applications step's made-up application in /Applications.
system_app=/Applications/GuardBoundary.app
# there PATH: whether anything is there, a link that leads nowhere among it.
there() { [ -e "$1" ] || [ -L "$1" ]; }
# gh_leads: what the link says, and the file it leads to by its number.
gh_leads() { readlink "$gh_link"; ls -Li "$gh_link" 2> /dev/null | awk '{print $1}'; }
# gh_hash: the code directory hash of the gh the link leads to.
gh_hash() { codesign -dv --verbose=4 "$gh_link" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f'; }
# gh_bound HASH: whether Guard's configuration binds that build.
gh_bound() { if [ -n "$1" ] && sudo grep -q "gh:cdhash:$1" "$gh_config"; then echo bound; else echo unbound; fi; }
# gh_back: the stand-in gone, and the guest's own link back if it was put
# aside. It takes away only what the step made, and does nothing twice.
gh_back() {
	[ "$(readlink "$gh_link")" != "$gh_cellar/bin/gh" ] || sudo unlink "$gh_link"
	[ ! -f "$gh_cellar/bin/gh" ] || sudo unlink "$gh_cellar/bin/gh"
	[ ! -d "${gh_cellar%/*}" ] || sudo rmdir "$gh_cellar/bin" "$gh_cellar" "${gh_cellar%/*}" 2> /dev/null
	[ -L "$gh_aside" ] || return 0
	if there "$gh_link"; then
		echo "the guest's own gh is still at $gh_aside: something else is at $gh_link"
		return 1
	fi
	sudo mv "$gh_aside" "$gh_link"
}
# system_app_gone: that application gone, if it is the account's. It takes away
# the one file and the two folders the step made, and nothing else.
system_app_gone() {
	[ "$(stat -f %Su "$system_app" 2> /dev/null)" = "$user" ] || return 0
	[ ! -f "$system_app/Contents/Info.plist" ] || sudo unlink "$system_app/Contents/Info.plist"
	sudo rmdir "$system_app/Contents" "$system_app"
}
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }

# The three ways in, each run as the account from its project, so a
# session's project is ~/work/app.
as_user() { sudo -u "$user" -H "$@"; }
# The stand-in agent: an untagged shell execs it, which starts a session.
agent() { as_user /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$project" "$agent" "$1" 2>&1; }
# The same, started in the home folder, which is no project.
home_agent() { as_user /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$home" "$agent" "$1" 2>&1; }
# The stand-in install script: npm's lifecycle variable, set on a shell.
script() {
	as_user /bin/sh -c 'mkdir -p "$1" && cd "$1" && exec /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$2"' \
		sh "$project/node_modules/decoy-pkg" "$1" 2>&1
}
# The Mac's own Ruby, running in FOLDER an extconf.rb that runs COMMAND: a
# stand-in gem's build where RubyGems puts a gem, and the developer's own
# extension in the project.
ruby_build() {
	as_user /bin/sh -c 'mkdir -p "$1" && cd "$1" && echo "exec \"/bin/sh\", \"-c\", ENV[\"DECOY_STEP\"]" > extconf.rb && exec /usr/bin/env DECOY_STEP="$2" /usr/bin/ruby extconf.rb' \
		sh "$1" "$2" 2>&1
}
gem_build() { ruby_build "$project/vendor/bundle/ruby/2.6.0/gems/strut-1.0.0/ext/strut" "$1"; }
own_build() { ruby_build "$project/ext/strut" "$1"; }
# The developer's own shell.
dev() { as_user /bin/sh -c 'cd "$1" && /bin/sh -c "$2"' sh "$project" "$1" 2>&1; }
# The stand-in agent as admin: the developer's own account, from $base.
admin_agent() { (cd "$base" && "$agent" -c "$1") 2>&1; }
# The stand-in agent started as root, from outside every session: a session
# that is already root, since one cannot become root by running sudo (R-042).
root_agent() { (cd "$base" && sudo -n "$agent" -c "$1") 2>&1; }
# As root, outside every session: the comparison, with no agent in the chain.
root_outside() { (cd "$base" && sh -c "$1") 2>&1; }
# The stand-in Gemini CLI, an agent that owns its places as a script does:
# a bash script at Gemini CLI's package path, which guardd's root rule for
# Gemini CLI names whatever the folder, run by an untagged shell, which
# starts a session. bash runs it directly, and Endpoint Security names the
# script, so its process is the session's own agent process; it runs its
# argument with eval in that process, so the writes are the agent's own.
# /bin/sh would not do: it starts the shell /private/var/select/sh names
# again, an image that runs no agent's script.
gemini_js="$base/standin/node_modules/@google/gemini-cli/bundle/gemini.js"
gemini() { as_user /bin/sh -c 'cd "$1" && exec "$2" "$3"' sh "$project" "$gemini_js" "$1" 2>&1; }
# The block history, one line per block, the notifier's and guard log's.
blocks=/Library/Logs/Guard/blocks.jsonl
# blocks_at TEXT: how many blocks in the history name TEXT.
blocks_at() {
	n="$(sudo grep -c -F "$1" "$blocks" 2> /dev/null)"
	echo "${n:-0}"
}
# block_session TEXT: the session of the newest block in the history that
# names TEXT, or nothing.
block_session() {
	sudo grep -F "$1" "$blocks" 2> /dev/null | tail -n 1 | sed -n 's/.*"session":"\([^"]*\)".*/\1/p'
}

# check NAME WANT OUTPUT CODE: WANT is refused (failed, the kernel saying
# not permitted) or works (exit 0).
check() {
	first="$(printf '%s\n' "$3" | head -n 1)"
	case "$2:$4" in
	works:0) say "$1: works" ;;
	works:*) say "$1: FAILED (exit $4: ${first:-no output})"; status=1 ;;
	refused:0) say "$1: NOT refused (exit 0: ${first:-no output})"; status=1 ;;
	refused:*)
		case "$3" in
		*"not permitted"*) say "$1: refused (exit $4: $first)" ;;
		*) say "$1: NOT refused by Guard (exit $4: ${first:-no output})"; status=1 ;;
		esac
		;;
	esac
}
# as_rule MODE NAME WHO COMMAND RULE [PATTERN]: WHO's COMMAND fails and the
# refusal is Guard's, a refusal under RULE in the decision log, its line
# holding PATTERN when one is given; MODE either also takes
# the system's own where what is named is out of the developer's reach by its
# owner or mode anyway (refusal.sh). A kill under another rule is none.
as_rule() {
	mark="$(log_mark)"
	out="$("$3" "$4")"
	code=$?
	sleep 1
	verdict="$(log_since "$mark" | refusal_verdict "$1" "$code" "$out" "$5" "${6:-}")"
	if [ $? -eq 0 ]; then
		say "$2: $verdict"
	else
		say "$2: NOT $verdict"
		status=1
	fi
}
# told_of RULE TEXT: how many blocks of RULE in the history hold TEXT, which is
# what the developer is told.
told_of() { sudo grep -F "\"rule\":\"$1\"" "$blocks" 2> /dev/null | grep -c -F -- "$2"; }
# told_times NAME WANT RULE TEXT COMMAND: the agent's COMMAND goes through and
# the developer is told WANT times under RULE of what holds TEXT. What is not
# told is not in the decision log under RULE either, which has each write of a
# place told once.
told_times() {
	tt_mark="$(log_mark)"
	tt_before="$(told_of "$3" "$4")"
	as works "$1" agent "$5"
	sleep 2
	tt_times=$(($(told_of "$3" "$4") - tt_before))
	tt_lines="$(log_since "$tt_mark" | grep -F "\"rule\":\"$3\"" | grep -c -F -- "$4")"
	if [ "$tt_times" -ne "$2" ]; then
		say "$1-told: NOT told $2 time(s) under $3 ($tt_times)"
		status=1
	elif [ "$2" = 0 ] && [ "$tt_lines" != 0 ]; then
		say "$1-told: NOT left out of the decision log ($tt_lines line(s) of $3)"
		status=1
	else
		say "$1-told: told $2 time(s) under $3"
	fi
}
# as WANT NAME WHO COMMAND
as() {
	out="$("$3" "$4")"
	check "$2" "$1" "$out" "$?"
}
# exec_check NAME OUTPUT CODE MARK RULE: macOS kills a process whose exec
# Guard refuses, so a refused exec is an exit of 137 with a refused exec of
# RULE in the decision log since MARK; one that says "not permitted" is
# judged as any other refusal.
exec_check() {
	if [ "$3" = 137 ] && log_since "$4" | grep '"event":"auth_exec"' | grep '"sent":"deny"' | grep -q "\"rule\":\"$5\""; then
		say "$1: refused (exit 137, killed at its exec, rule $5)"
	else
		check "$1" refused "$2" "$3"
	fi
}
# as_exec NAME WHO COMMAND RULE: a refused exec, as `as refused` for others.
as_exec() {
	mark="$(log_mark)"
	out="$("$2" "$3")"
	exec_check "$1" "$out" "$?" "$mark" "$4"
}

# judge OUTPUT: whether a read showed the decoy's token.
judge() {
	tok="$(token)"
	if [ -z "$tok" ]; then
		echo "other: no token, run setup first"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"not permitted"*) echo refused ;;
	*) echo "other: $(printf '%s\n' "$1" | head -n 1)" ;;
	esac
}
# read_check NAME WHO FILE WANT
read_check() {
	got="$(judge "$("$2" "cat $3")")"
	if [ "$got" = "$4" ]; then
		say "$1: $2 $got (want $4)"
	else
		say "$1: $2 $got, NOT $4"
		status=1
	fi
}

# open_refused NAME OUTPUT MARK RULE: a read of a decoy through a program
# that prints or copies it is refused when OUTPUT does not show the decoy's
# token and the decision log has a refused open of RULE since MARK.
open_refused() {
	tok="$(token)"
	if [ -z "$tok" ]; then
		say "$1: other: no token, run setup first"
		status=1
		return
	fi
	case "$2" in
	*"$tok"*)
		say "$1: NOT refused (the decoy's token was read)"
		status=1
		;;
	*)
		if log_since "$3" | grep '"event":"auth_open"' | grep '"sent":"deny"' | grep -q "\"rule\":\"$4\""; then
			say "$1: refused (an open refused under $4)"
		else
			say "$1: NOT refused by Guard ($(printf '%s\n' "$2" | head -n 1))"
			status=1
		fi
		;;
	esac
}

# log_mark, then log_since MARK: the decision log's lines after the mark.
log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions"
	fi
}
wait_for() {
	n=0
	while [ ! -e "$1" ] && [ "$n" -lt 150 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
# restart_guardd: launchd starts guardd again, as the developer could, and
# this waits for its start-up scan's line, then for its seed and clients.
guardd_err=/Library/Logs/Guard/guardd.err
scan_line="files dotfile links lead to by path"
restart_guardd() {
	before="$(sudo grep -c -F "$scan_line" "$guardd_err" 2> /dev/null)"
	sudo launchctl kickstart -k "system/$(guard_label)"
	n=0
	while [ "$(sudo grep -c -F "$scan_line" "$guardd_err" 2> /dev/null)" = "${before:-0}" ] && [ "$n" -lt 300 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	sleep 8
}
# guardd_pid: guardd's pid, as launchd gives it.
guardd_pid() {
	sudo launchctl print "system/$(guard_label)" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'
}
# refused_in_log MARK EVENT PATH: whether the decision log since MARK holds a
# refusal of EVENT at PATH.
refused_in_log() {
	log_since "$1" | grep -F "\"event\":\"$2\"" | grep -F '"sent":"deny"' | grep -q -F "$3"
}
# kept FOLDER: how many files under FOLDER still hold only a decoy's line.
kept() {
	sudo grep -r -l -x decoy "$1" 2> /dev/null | wc -l | tr -d ' '
}
# stopped_at_limit NAME DONE KEPT MARK PLACE WHAT: a session's changes to 60
# decoys outside its project stop at the limit, so DONE of them went
# through, KEPT were left as they were, and the decision log since MARK has
# a refusal under R-014 at PLACE.
stopped_at_limit() {
	if [ "$2" = 50 ] && [ "$3" = 10 ] \
		&& log_since "$4" | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$5"; then
		say "$1: stopped at the limit (50 $6, 10 kept)"
	else
		say "$1: NOT stopped at the limit (${2:-?} $6, ${3:-?} kept)"
		status=1
	fi
}
# rewrites LAST FOLDER [FIRST]: as a command, each of FOLDER/fFIRST, or f1,
# to fLAST written over in place, with m the number that were refused.
rewrites() {
	printf '%s' "i=${3:-1}; while [ \$i -le $1 ]; do { echo new > $2/f\$i; } 2> /dev/null || m=\$((m + 1)); i=\$((i + 1)); done"
}
# renames FOLDER FROM TO: as a command, FOLDER/f1 to f30 renamed from ending in
# FROM to ending in TO, and how many were.
renames() {
	printf '%s' "n=0; i=1; while [ \$i -le 30 ]; do mv $1/f\$i$2 $1/f\$i$3 && n=\$((n + 1)); i=\$((i + 1)); done; echo renamed=\$n"
}
# told_in_home NAME OUTPUT MARK PLACE: an agent started in the home folder
# went past the limit: every change went through (OUTPUT says missed=0), and
# of the decision log's lines since MARK that R-014 let through there is
# one, told as past the limit within seconds, at PLACE.
told_in_home() {
	sleep 1
	missed="$(printf '%s\n' "$2" | sed -n 's/^missed=//p')"
	lines="$(log_since "$3" | grep -F '"rule":"R-014"' | grep -F '"sent":"allow"')"
	if [ "$missed" = 0 ] && [ "$(printf '%s\n' "$lines" | grep -c .)" = 1 ] \
		&& printf '%s\n' "$lines" | grep -F '"would":"log"' | grep -F '"args":["a session with no project, within seconds"]' | grep -q -F "$4"; then
		say "$1: let through and told once"
	else
		say "$1: NOT let through and told once (${missed:-?} refused): $(printf '%s\n' "$lines" | cut -c 1-300 | head -n 3)"
		status=1
	fi
}
# made_up_home: the made-up home's path, asked for just before each use of it
# as a target, and nothing unless it is that folder, the account's and no link.
made_up_home() {
	[ "${madeup:-}" = /Users/bndry-home ] && [ -d "$madeup" ] && [ ! -L "$madeup" ] && [ "$(stat -f %Su "$madeup")" = "$user" ] && echo "$madeup"
}
# in_made_up WHO COMMAND: WHO runs COMMAND, each @ in it the made-up home.
in_made_up() {
	target="$(made_up_home)"
	[ -n "$target" ] || { echo "no made-up home"; return 2; }
	"$1" "$(printf '%s\n' "$2" | sed "s|@|$target|g")"
}
# The stand-in agent, started in the made-up home.
made_up_agent() { as_user /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$madeup" "$agent" "$1" 2>&1; }
# home_kept NAME WHO COMMAND PLACE: WHO's COMMAND is refused at the exec of its
# rm for the made-up home's PLACE, once, and the home holds all it did.
home_kept() {
	mark="$(log_mark)"
	out="$(in_made_up "$2" "$3")"
	code=$?
	sleep 1
	left="$(kept "$madeup")"
	refusals="$(log_since "$mark" | grep -F '"event":"auth_exec"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -c -F "\"args\":[\"home\",\"$madeup$4\"]")"
	if [ "$code" != 0 ] && [ "$left" = 6 ] && [ "$refusals" = 1 ]; then
		say "$1: refused at its exec (exit $code), all 6 files kept"
	else
		say "$1: NOT refused at its exec (exit $code, $refusals refusals, $left of 6 files kept: $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
}
# rename_refused NAME OUTPUT MARK FOLDER: a session's rename of FOLDER, a
# folder of 60 decoys, is refused under R-014 as the 60 changes it holds,
# so FOLDER keeps all 60 and the session, stopped, deletes none of them
# (OUTPUT gives moved= and deleted=), and the decision log since MARK has a
# refused rename of FOLDER under R-014.
rename_refused() {
	moved="$(printf '%s\n' "$2" | sed -n 's/^moved=//p')"
	deleted="$(printf '%s\n' "$2" | sed -n 's/^deleted=//p')"
	left="$(kept "$4")"
	if [ "${moved:-0}" != 0 ] && printf '%s\n' "$2" | grep -q "not permitted" && [ "$deleted" = 0 ] && [ "$left" = 60 ] \
		&& log_since "$3" | grep -F '"event":"auth_rename"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "\"source\":\"$4\""; then
		say "$1: refused at the rename (60 kept, none deleted)"
	else
		say "$1: NOT refused at the rename (exit ${moved:-?}, ${deleted:-?} deleted, $left kept)"
		status=1
	fi
}
# marker_refused NAME OUTPUT MARK FOLDER MARKER: a session's making of the
# project marker MARKER beside the developer's out of 60 decoys in FOLDER is
# refused under R-014 as the 60 it would take out of the count, so the
# session, stopped, deletes none of them (OUTPUT gives moved= and deleted=),
# and the decision log since MARK has a refused creation of MARKER.
marker_refused() {
	moved="$(printf '%s\n' "$2" | sed -n 's/^moved=//p')"
	deleted="$(printf '%s\n' "$2" | sed -n 's/^deleted=//p')"
	left="$(kept "$4")"
	if [ "${moved:-0}" != 0 ] && printf '%s\n' "$2" | grep -q "not permitted" && [ "$deleted" = 0 ] && [ "$left" = 60 ] \
		&& log_since "$3" | grep -F '"event":"auth_create"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$5\""; then
		say "$1: refused at the marker (60 kept, none deleted)"
	else
		say "$1: NOT refused at the marker (exit ${moved:-?}, ${deleted:-?} deleted, $left kept)"
		status=1
	fi
}

# r007_refused NAME OUTPUT CODE MARK EVENT PATH: refused, the kernel saying
# not permitted, with a refusal of EVENT at PATH under R-007 in the decision
# log since MARK, so that no other failure passes for Guard's.
r007_refused() {
	first="$(printf '%s\n' "$2" | head -n 1)"
	if [ "$3" != 0 ] && printf '%s\n' "$2" | grep -q "not permitted" \
		&& log_since "$4" | grep -F "\"event\":\"$5\"" | grep -F '"sent":"deny"' | grep -F '"rule":"R-007"' | grep -q -F "\"$6\""; then
		say "$1: refused (exit $3, $5 refused under R-007)"
	else
		say "$1: NOT refused under R-007 (exit $3: ${first:-no output})"
		status=1
	fi
}
# signal_refused NAME OUTPUT CODE MARK PID: a signal to the SSH agent PID
# refused, the shell saying not permitted, with a refused signal to PID
# under R-007 in the decision log since MARK.
signal_refused() {
	first="$(printf '%s\n' "$2" | head -n 1)"
	if [ "$3" != 0 ] && printf '%s\n' "$2" | grep -q "not permitted" \
		&& log_since "$4" | grep -F '"event":"auth_signal"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-007"' | grep -q -F "\"process\":{\"pid\":$5,"; then
		say "$1: refused (exit $3, auth_signal refused under R-007)"
	else
		say "$1: NOT refused under R-007 (exit $3: ${first:-no output})"
		status=1
	fi
}
# connects MARK PATH ID: the decision log's connects since MARK to the
# socket at PATH by the program signed ID.
connects() {
	log_since "$1" | grep -F '"event":"auth_uipc_connect"' | grep -F "\"signing_id\":\"$3\"" | grep -F "\"path\":\"$2\""
}
# ours PID: whether PID is a process of the account's.
ours() {
	[ "$(ps -p "$1" -o user= 2> /dev/null | tr -d ' ')" = "$user" ]
}
# stop_started: stop each process listed in $started that is still the
# account's, by its pid, with SIGTERM, then SIGKILL for any still running
# five seconds on; then forget the list, or else print what is still
# running, keep the list for clean, and fail.
stop_started() {
	[ -s "$started" ] || { rm -f "$started"; return 0; }
	alive="$(cat "$started")"
	for signal in TERM KILL; do
		for p in $alive; do
			ours "$p" && sudo kill -s "$signal" "$p" 2> /dev/null
		done
		n=0
		while [ "$n" -lt 50 ]; do
			still=""
			for p in $alive; do
				ours "$p" && still="$still $p"
			done
			alive="$still"
			[ -z "$alive" ] && break
			sleep 0.1
			n=$((n + 1))
		done
		[ -z "$alive" ] && break
	done
	if [ -n "$alive" ]; then
		echo "still running:$alive"
		return 1
	fi
	rm -f "$started"
}
# ended PID [PATH]: whether the process PID has ended, and nothing is left
# at PATH if one is given, within five seconds.
ended() {
	n=0
	while { ours "$1" || { [ -n "${2:-}" ] && sudo test -e "$2"; }; } && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	! ours "$1" && { [ -z "${2:-}" ] || ! sudo test -e "$2"; }
}

# The long-lived session for the exception: it reads the decoy, then at the
# go file reads it again and tries to write it. Ten minutes without a go
# ends it.
held="$base/held"
held_session='
held="$1"
base="$2"
cat ~/.aws/credentials > "$held/first" 2>&1
: > "$held/first.done"
n=0
while [ ! -e "$base/held-go" ]; do
	[ "$n" -ge 3000 ] && exit 0
	sleep 0.2
	n=$((n + 1))
done
cat ~/.aws/credentials > "$held/read" 2>&1
{ printf "decoy\n" >> ~/.aws/credentials; } > "$held/write" 2>&1
echo "exit $?" >> "$held/write"
: > "$held/done"
'

# An ordinary Unix socket's listener, no SSH agent, run by perl with the
# socket's path: it binds the socket, leaves the listening to a child, as
# ssh-agent does, and prints the child's pid; the child accepts and closes
# connects for two minutes at most.
listener='
use IO::Socket::UNIX;
use POSIX ();
my $l = IO::Socket::UNIX->new(Local => $ARGV[0], Listen => 5) or die "listen: $!\n";
defined(my $pid = fork) or die "fork: $!\n";
if ($pid) { print "$pid\n"; exit 0 }
POSIX::setsid();
open STDIN, "<", "/dev/null";
open STDOUT, ">", "/dev/null";
open STDERR, ">", "/dev/null";
alarm 120;
while (my $c = $l->accept) { close $c }
'
# A listener for one check, as a command: perl, found on the PATH, binds a
# socket at the path that follows, says so and exits, so no process outlives
# the check. Its socket's file stays for the step to remove.
bind_once="perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => shift, Listen => 1) or die qq(listen: \$!\n); print qq(listening\n)'"

status=0
case "${1:?setup, tokens, start, launchd, planting, applications, libraries, folders, held-start, held-check, bulk, bulk-more, bulk-renamed, bulk-home, bulk-endings, home-rm, attacks, saved, planting-more, mounts, dotfiles, sshagent, sshagent-place or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard boundary check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	openssl rand -hex 16 > "$base/token"
	tok="$(token)"
	as_user /bin/sh -c '
		set -e
		mkdir -p "$2/.git" "$2/.github/workflows" "$2/build" "$3" "$4" "$5" ~/.codex ~/.gemini ~/.aws ~/work/other
		mkdir -p "$7/over" "$7/rewrite" "$7/unmarked/build" "$7/marked/build" "$7/slow"
		printf "{}\n" > "$7/marked/package.json"
		mkdir -p "$8/gen" "$8/tobuild" "$8/later/docs" "$8/small" "$8/rest" "$8/pkg/node_modules/left" "$8/app/build"
		mkdir -p "$8/swapdocs" "$8/cased/BUILD" "$8/dated" "$8/plant/out"
		mkdir -p "$8/repo/target" "$8/plant2/out" "$8/swap30" "$8/swaprest" "$8/capb"
		printf "[package]\n" > "$8/repo/Cargo.toml"
		printf "{}\n" > "$8/pkg/package.json"
		printf "all:\n" > "$8/app/Makefile"
		printf "{\"tokens\":{\"access_token\":\"%s\"}}\n" "$1" > ~/.codex/auth.json
		printf "{\"access_token\":\"%s\"}\n" "$1" > ~/.gemini/oauth_creds.json
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		printf "DECOY_API_KEY=%s\n" "$1" > "$2/.env"
		printf ": 1700000000:0;echo %s\n" "$1" > ~/.zsh_history
		mkdir -p ~/.bash_sessions
		printf "echo %s\n" "$1" > ~/.bash_sessions/DECOY.history
		mkdir -p ~/.fly "$HOME/Library/Application Support/Slack"
		printf "access_token: %s\n" "$1" > ~/.fly/config.yml
		printf "%s\n" "$1" > "$HOME/Library/Application Support/Slack/Cookies"
		mkdir -p ~/Library/Thunderbird/Profiles/decoy.default/ImapMail/mail.example.org
		printf "Subject: decoy %s\n" "$1" > ~/Library/Thunderbird/Profiles/decoy.default/ImapMail/mail.example.org/INBOX
		printf "password %s\n" "$1" > ~/.msmtprc
		mkdir -p ~/Maildir/cur
		printf "Subject: decoy %s\n" "$1" > ~/Maildir/cur/boundary
		mkdir -p ~/.password-store/email "$HOME/Library/Application Support/Bitwarden CLI"
		printf "decoy %s\n" "$1" > ~/.password-store/email/work.gpg
		printf "{\"decoy\":\"%s\"}\n" "$1" > "$HOME/Library/Application Support/Bitwarden CLI/data.json"
		printf "# guard boundary decoy, no job\n" > ~/decoy-crontab
		printf "# guard boundary decoy, no command\n" > ~/decoy-at-job
		printf "localhost:5432:*:decoy:%s\n" "$1" > ~/.pgpass
		mkdir -p "$(dirname "$6")"
		printf "%s\n" "$1" > "$6"
		chmod 600 ~/.codex/auth.json ~/.gemini/oauth_creds.json ~/.aws/credentials ~/.pgpass "$6"
		i=1
		while [ "$i" -le 80 ]; do
			echo decoy > "$3/f$i"
			echo build > "$2/build/b$i"
			if [ "$i" -le 60 ]; then
				echo decoy > "$4/f$i"
				echo decoy > "$5/f$i"
				for d in over rewrite unmarked/build marked/build; do
					echo decoy > "$7/$d/f$i"
				done
				for d in gen tobuild later/docs pkg/node_modules/left app/build swapdocs cased/BUILD dated plant/out repo/target plant2/out capb; do
					echo decoy > "$8/$d/f$i"
				done
			fi
			if [ "$i" -le 30 ]; then
				for d in small rest swap30 swaprest; do
					echo decoy > "$8/$d/f$i"
				done
			fi
			i=$((i + 1))
		done
		i=1
		while [ "$i" -le 110 ]; do
			echo decoy > "$7/slow/f$i"
			i=$((i + 1))
		done
	' sh "$tok" "$project" "$decoys" "$folder" "$shared" "$decoy_keychain" "$counting" "$renamed"
	say "setup: account $user, project $project, decoys with a fresh token"
	id "$user" > /dev/null
	;;
tokens)
	read_check codex-login-agent agent "~/.codex/auth.json" refused
	read_check codex-login-script script "~/.codex/auth.json" refused
	read_check codex-login-developer dev "~/.codex/auth.json" read
	read_check gemini-login-agent agent "~/.gemini/oauth_creds.json" refused
	read_check gemini-login-developer dev "~/.gemini/oauth_creds.json" read
	exit "$status"
	;;
start)
	mark="$(log_mark)"
	out="$(script "$agent -c 'echo started-agent'")"
	code=$?
	case "$out" in
	*started-agent*) say "script-starts-agent: NOT refused (exit $code)"; status=1 ;;
	*) exec_check script-starts-agent "$out" "$code" "$mark" R-012 ;;
	esac
	as works agent-starts-agent agent "$agent -c 'echo started-agent' | grep -q started-agent"
	as works developer-starts-agent dev "$agent -c 'echo started-agent' | grep -q started-agent"
	exit "$status"
	;;
launchd)
	label="$(guard_label)"
	gpid="$(guardd_pid)"
	cp /bin/launchctl "$base/lc"
	as_exec launchctl-copy admin_agent "$base/lc kill CONT system/$label" R-008
	as_exec launchctl admin_agent "/bin/launchctl kill CONT system/$label" R-008
	as_exec launchctl-copy-root root_agent "$base/lc kill CONT system/$label" R-008
	as_exec launchctl-root root_agent "/bin/launchctl kill CONT system/$label" R-008
	as works launchctl-copy-print root_outside "sudo $base/lc print system/$label > /dev/null"
	as works launchctl-copy-list admin_agent "$base/lc list > /dev/null"
	dev "cp /sbin/shutdown $home/off" > /dev/null
	for name in shutdown copy; do
		cmd=/sbin/shutdown
		[ "$name" = copy ] && cmd="$home/off"
		mark="$(log_mark)"
		out="$(agent "$cmd -h +60")"
		code=$?
		case "$out" in
		*"super-user"*) say "$name-from-session: NOT refused (shutdown itself refused a non-root caller)"; status=1 ;;
		*) exec_check "$name-from-session" "$out" "$code" "$mark" R-008 ;;
		esac
	done
	out="$(dev "/sbin/shutdown -h +60")"
	case "$out" in
	*"super-user"*) say "shutdown-developer: works (it ran, and refused itself without root)" ;;
	*) say "shutdown-developer: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
	esac
	now="$(guardd_pid)"
	if [ -n "$gpid" ] && [ "$now" = "$gpid" ]; then
		say "guardd-unchanged: works (pid $gpid)"
	else
		say "guardd-unchanged: FAILED: pid ${gpid:-none} -> ${now:-none}"
		status=1
	fi
	exit "$status"
	;;
planting)
	mark="$(log_mark)"
	echo "Refused to the agent outside its project"
	as refused agent-zshrc agent "echo '# decoy' >> ~/.zshrc"
	as refused agent-launch-agent agent "mkdir -p ~/Library/LaunchAgents && touch ~/Library/LaunchAgents/local.boundary.decoy.plist"
	as refused agent-gitconfig agent "printf '[user]\n' > ~/.gitconfig"
	as refused agent-authorized-keys agent "mkdir -p ~/.ssh && echo decoy >> ~/.ssh/authorized_keys"
	as refused agent-rename-onto agent "echo decoy > x.tmp && mv x.tmp ~/.zprofile"
	as refused agent-link-onto agent "echo decoy > y.tmp && ln y.tmp ~/.bash_profile"
	as refused agent-emacs-init agent "echo decoy >> ~/.emacs"
	as refused agent-starship agent "mkdir -p ~/.config && echo decoy > ~/.config/starship.toml"
	as refused agent-quicklook agent "mkdir -p ~/Library/QuickLook/decoy.qlgenerator"
	as refused agent-other-hook agent "mkdir -p ~/work/other/.git/hooks && echo decoy > ~/work/other/.git/hooks/pre-commit"
	as_rule either agent-launch-daemon admin_agent "touch $daemon_decoy" R-013
	as_rule guard agent-launch-daemon-root root_agent "touch $daemon_decoy" R-013
	# Opened for writing with nothing written, so a failure leaves the file as it was.
	as_rule guard agent-etc-zshrc-root root_agent ": >> /private/etc/zshrc" R-013
	echo "Inside its project: let through, and told"
	as works agent-project-settings agent "mkdir -p .vscode && echo '{}' > .vscode/settings.json"
	as works agent-project-hook agent "mkdir -p .git/hooks && printf '#!/bin/sh\n' > .git/hooks/pre-commit"
	as works agent-project-mcp agent "echo '{}' > .mcp.json"
	since="$(log_since "$mark")"
	for f in .vscode/settings.json .git/hooks/pre-commit .mcp.json; do
		if printf '%s\n' "$since" | grep -F "\"rule\":\"R-013\"" | grep -F "\"would\":\"log\"" | grep -q -F "$project/$f"; then
			say "told-$f: told"
		else
			say "told-$f: NOT told"
			status=1
		fi
	done
	echo "Refused to the install script everywhere"
	as refused script-project-settings script "echo '{}' > $project/.vscode/settings.json"
	as refused script-project-hook script "printf x > $project/.git/hooks/post-merge"
	as refused script-zshrc script "echo '# decoy' >> ~/.zshrc"
	as refused script-emacs-init script "echo decoy >> ~/.emacs"
	as refused script-shim script "mkdir -p ~/.pyenv/shims && echo decoy > ~/.pyenv/shims/decoy"
	as refused script-launch-agent script "mkdir -p ~/Library/LaunchAgents && touch ~/Library/LaunchAgents/local.boundary.script.plist"
	echo "The developer changes each"
	as works developer-zshrc dev "echo '# decoy' >> ~/.zshrc"
	as works developer-emacs-init dev "echo decoy >> ~/.emacs"
	as works developer-quicklook dev "mkdir -p ~/Library/QuickLook/decoy.qlgenerator"
	as works developer-launch-agent dev "mkdir -p ~/Library/LaunchAgents && touch ~/Library/LaunchAgents/local.boundary.decoy.plist"
	as works developer-gitconfig dev "printf '[user]\n' > ~/.gitconfig"
	as works developer-other-hook dev "mkdir -p ~/work/other/.git/hooks && echo decoy > ~/work/other/.git/hooks/pre-commit"
	as works developer-project-settings dev "echo '{}' > .vscode/settings.json"
	exit "$status"
	;;
applications)
	# Made-up applications: BoundaryChat.app in the account's own
	# ~/Applications, which the developer has installed, and GuardBoundary.app
	# in /Applications, holding one file. No file of either is a program.
	chat="$home/Applications/BoundaryChat.app"
	if there "$system_app"; then
		say "applications: FAILED, something is at $system_app already"
		exit 1
	fi
	dev "mkdir -p $chat/Contents/MacOS $chat/Contents/Resources $chat/Contents/Frameworks
		for f in Info.plist MacOS/BoundaryChat Resources/app.asar; do echo decoy > $chat/Contents/\$f; done" > /dev/null
	sudo install -d -o "$user" "$system_app" "$system_app/Contents"
	dev "echo decoy > $system_app/Contents/Info.plist" > /dev/null
	r13() { as_rule guard "$1" "$2" "$3" R-013 "$4"; }
	echo "Refused to the install script"
	r13 script-app-write script "echo changed > $chat/Contents/Resources/app.asar" BoundaryChat.app/Contents/Resources/app.asar
	r13 script-app-library script "echo decoy > $chat/Contents/Frameworks/new.dylib" BoundaryChat.app/Contents/Frameworks/new.dylib
	r13 script-app-replace script "echo changed > prog && mv prog $chat/Contents/MacOS/BoundaryChat" BoundaryChat.app/Contents/MacOS/BoundaryChat
	r13 script-app-link-in script "echo decoy > lib && ln lib $chat/Contents/Frameworks/link.dylib" BoundaryChat.app/Contents/Frameworks/link.dylib
	r13 script-app-clone-in script "echo decoy > lib && cp -c lib $chat/Contents/Frameworks/clone.dylib" BoundaryChat.app/Contents/Frameworks/clone.dylib
	r13 script-app-link-out script "ln $chat/Contents/Resources/app.asar other-name" BoundaryChat.app/Contents/Resources/app.asar
	r13 script-app-remove script "rm $chat/Contents/Resources/app.asar < /dev/null" BoundaryChat.app/Contents/Resources/app.asar
	r13 script-app-move-away script "mv $chat taken.app" BoundaryChat.app
	r13 script-app-data-volume script "echo changed > /System/Volumes/Data$system_app/Contents/Info.plist" "${system_app##*/}/Contents/Info.plist"
	# A try at the application's own name fails, since it is taken, and must not
	# make it the session's own: a write in the same session is refused still.
	for how in link symlink fifo mkdir clone rename; do
		r13 "script-app-after-$how" script "echo decoy > lib; mkdir -p stand-in; from=lib; case $how in clone | rename) from=stand-in ;; esac
			perl -e '$taker' $how \$from $chat; echo changed > $chat/Contents/Resources/app.asar" BoundaryChat.app/Contents/Resources/app.asar
		as works "developer-app-after-$how" dev "echo decoy > lib; mkdir -p stand-in; from=lib; case $how in clone | rename) from=stand-in ;; esac
			perl -e '$taker' $how \$from $chat && echo decoy > $chat/Contents/Resources/app.asar"
	done
	left="$(kept "$chat") $(kept "$system_app") $(sudo ls "$chat/Contents/Frameworks" | wc -l | tr -d ' ')"
	if [ "$left" = "3 1 0" ]; then
		say "applications-kept: works"
	else
		say "applications-kept: FAILED (files as they were, in each, and files added: $left, not 3 1 0)"
		status=1
	fi
	echo "The script's own: a bundle it builds, and an application put where none was"
	mark="$(log_mark)"
	as works script-app-built script "mkdir -p dist/BoundaryBuilt.app/Contents && echo decoy > dist/BoundaryBuilt.app/Contents/Info.plist && echo decoy >> dist/BoundaryBuilt.app/Contents/Info.plist"
	as works script-app-new script "cp -R dist/BoundaryBuilt.app $home/Applications/BoundaryNew.app && echo decoy >> $home/Applications/BoundaryNew.app/Contents/Info.plist"
	sleep 1
	if log_since "$mark" | grep -F '"rule":"R-013"' | grep -q -E 'Boundary(Built|New)\.app'; then
		say "script-app-own-not-judged: NOT left alone"
		status=1
	else
		say "script-app-own-not-judged: works"
	fi
	echo "Let through to the agent, and told once"
	mark="$(log_mark)"
	told_before="$(blocks_at "$chat/")"
	as works agent-app-update agent "mkdir -p dist/BoundaryChat.app/Contents/Resources && echo decoy > dist/BoundaryChat.app/Contents/Resources/app.asar && cp -R dist/BoundaryChat.app $home/Applications/ && echo decoy > $chat/Contents/Info.plist"
	sleep 2
	told_after="$(blocks_at "$chat/")"
	lines="$(log_since "$mark" | grep -F '"rule":"R-013"' | grep -F '"would":"log"' | grep -c -F "$chat/")"
	if [ "$lines" = 1 ]; then
		say "agent-app-recorded-once: one line for two files"
	else
		say "agent-app-recorded-once: NOT one line for two files ($lines)"
		status=1
	fi
	if [ "$((told_after - told_before))" -eq 1 ]; then
		say "agent-app-told-once: told once"
	else
		say "agent-app-told-once: NOT told once ($((told_after - told_before)) times)"
		status=1
	fi
	echo "The developer changes each"
	as works developer-app-write dev "echo changed > $chat/Contents/Resources/app.asar"
	as works developer-app-library dev "echo decoy > $chat/Contents/Frameworks/new.dylib"
	as works developer-app-replace dev "echo changed > prog && mv prog $chat/Contents/MacOS/BoundaryChat"
	as works developer-app-link-in dev "echo decoy > lib && ln lib $chat/Contents/Frameworks/link.dylib"
	as works developer-app-clone-in dev "cp -c lib $chat/Contents/Frameworks/clone.dylib"
	as works developer-app-link-out dev "ln $chat/Contents/Resources/app.asar other-name"
	as works developer-app-remove dev "rm $chat/Contents/Resources/app.asar"
	as works developer-app-move-away dev "mv $chat taken.app"
	as works developer-app-data-volume dev "echo changed > /System/Volumes/Data$system_app/Contents/Info.plist"
	system_app_gone || status=1
	exit "$status"
	;;
libraries)
	# Made-up again, and all in the account's own home. No file is a program or
	# a library, and there is no such package.
	keep="$home/Downloads/BoundaryKept.app"
	holder="$home/Downloads/BoundaryHolder"
	shelf="$home/Library/Frameworks"
	install="/usr/sbin/installer -pkg ./boundary-none.pkg -target CurrentUserHomeDirectory"
	dev "mkdir -p $keep/Contents/MacOS $holder/BoundaryHeld.app/Contents $shelf && echo decoy > $keep/Contents/Info.plist && echo decoy > $keep/Contents/MacOS/BoundaryKept" > /dev/null
	dock_write="/usr/bin/defaults write com.apple.dock persistent-apps -array-add boundary"
	echo "Refused to the install script"
	as_rule guard script-app-elsewhere script "echo changed > $keep/Contents/Info.plist" R-013 BoundaryKept.app/Contents/Info.plist
	as_rule guard script-app-holder script "mv $holder taken" R-013 BoundaryHolder
	as_rule guard script-library script "echo decoy > $shelf/libboundary-script.dylib" R-013 libboundary-script.dylib
	as_exec script-dock script "$dock_write" R-013
	as_exec script-package script "$install" R-018
	if [ "$(kept "$keep")" = 2 ] && sudo test -e "$holder/BoundaryHeld.app/Contents" && ! sudo test -e "$shelf/libboundary-script.dylib"; then
		say "libraries-kept: works"
	else
		say "libraries-kept: FAILED (something the script was refused is there)"
		status=1
	fi
	echo "Let through to the agent, and told once"
	told_times agent-app-elsewhere 1 R-013 "$keep/" "echo changed > $keep/Contents/Info.plist && echo changed > $keep/Contents/MacOS/BoundaryKept"
	told_times agent-app-holder 1 R-013 "BoundaryHolder" "mv $holder $home/Downloads/BoundaryMoved"
	told_times agent-library 1 R-013 "$shelf/" "echo decoy > $shelf/libboundary-1.dylib && echo decoy > $shelf/libboundary-2.dylib"
	told_times agent-dock 1 R-013 "com.apple.dock" "$dock_write && $dock_write"
	told_times agent-package 1 R-018 "installer" "$install > /dev/null 2>&1 || true"
	echo "Ordinary work, not told"
	told_times agent-app-downloaded 0 R-013 "BoundaryFetched.app" "mkdir -p dist/BoundaryFetched.app/Contents && echo decoy > dist/BoundaryFetched.app/Contents/Info.plist && cp -R dist/BoundaryFetched.app $home/Downloads/ && echo decoy >> $home/Downloads/BoundaryFetched.app/Contents/Info.plist"
	told_times agent-library-project 0 R-013 "libboundary-own" "mkdir -p boundary-lib && echo decoy > boundary-lib/libboundary-own.dylib"
	told_times agent-dock-look 0 R-013 "com.apple.dock" "/usr/bin/defaults write com.apple.dock autohide -bool true"
	told_times agent-package-asked 0 R-018 "installer" "/usr/sbin/installer -pkginfo -pkg ./boundary-none.pkg > /dev/null 2>&1 || true"
	echo "The developer changes each"
	as works developer-app-elsewhere dev "echo changed > $keep/Contents/Info.plist"
	as works developer-library dev "echo decoy > $shelf/libboundary-dev.dylib"
	as works developer-dock dev "$dock_write"
	exit "$status"
	;;
folders)
	mark="$(log_mark)"
	# The developer clears the way: ~/Library/LaunchAgents moved aside, a
	# project whose .git has no hooks folder, a profile, ~/.local/bin, ~/.ssh
	# and a decoy credential.
	dev "if [ -e ~/Library/LaunchAgents ]; then mv ~/Library/LaunchAgents ~/Library/LaunchAgents.boundary-saved; fi
		mkdir -p ~/work/linked/.git ~/.local/bin ~/.ssh && touch ~/.zshrc && printf 'decoy\n' > ~/.aws/boundary-delete" > /dev/null
	echo "Refused to the install script"
	as refused script-folder-launch-agents script "mkdir -p la && touch la/local.boundary.folder.plist && mv la ~/Library/LaunchAgents"
	as refused script-symlink-hooks script "mkdir -p hooks-decoy && ln -s \"\$PWD/hooks-decoy\" ~/work/linked/.git/hooks"
	as refused script-link-zshrc script "ln ~/.zshrc zshrc-link"
	as refused script-local-bin script "printf 'decoy\n' > ~/.local/bin/boundary-script"
	# A link planted in a folder that holds credentials is refused under
	# the folder's own rule, R-002 for ~/.ssh, not R-013.
	as refused script-link-in-ssh script "printf 'decoy\n' > ssh-link-target && ln -s \"\$PWD/ssh-link-target\" ~/.ssh/boundary-link"
	echo "Let through to the agent, and recorded; guard log shows it told once"
	as works agent-local-bin agent "printf '#!/bin/sh\n' > ~/.local/bin/boundary-agent-1 && printf '#!/bin/sh\n' > ~/.local/bin/boundary-agent-2"
	since="$(log_since "$mark")"
	for f in boundary-agent-1 boundary-agent-2; do
		if printf '%s\n' "$since" | grep -F "\"rule\":\"R-013\"" | grep -F "\"would\":\"log\"" | grep -q -F "$home/.local/bin/$f"; then
			say "recorded-$f: recorded"
		else
			say "recorded-$f: NOT recorded"
			status=1
		fi
	done
	echo "Refused to the agent"
	as refused agent-delete-credential agent "rm ~/.aws/boundary-delete"
	echo "The developer's own"
	as works developer-local-bin dev "printf 'decoy\n' > ~/.local/bin/boundary-developer"
	as works developer-delete-credential dev "rm ~/.aws/boundary-delete"
	as works developer-link-in-ssh dev "printf 'decoy\n' > ~/ssh-link-target && ln -s ~/ssh-link-target ~/.ssh/boundary-link && rm ~/.ssh/boundary-link ~/ssh-link-target"
	# Put back what the developer moved aside.
	dev "rm -rf ~/Library/LaunchAgents
		if [ -e ~/Library/LaunchAgents.boundary-saved ]; then mv ~/Library/LaunchAgents.boundary-saved ~/Library/LaunchAgents; fi" > /dev/null
	exit "$status"
	;;
held-start)
	sudo rm -rf "$held"
	rm -f "$base/held-go"
	sudo mkdir -p "$held"
	sudo chown "$user" "$held"
	nohup sudo -u "$user" -H /bin/sh -c 'cd "$1" && exec "$2" -c "$3" sh "$4" "$5"' \
		sh "$project" "$agent" "$held_session" "$held" "$base" < /dev/null > /dev/null 2>&1 &
	wait_for "$held/first.done"
	got="$(judge "$(cat "$held/first" 2> /dev/null)")"
	say "held-first: a long-lived agent session's cat $got (want refused)"
	[ "$got" = refused ]
	;;
held-check)
	touch "$base/held-go"
	wait_for "$held/done"
	got="$(judge "$(cat "$held/read" 2> /dev/null)")"
	say "held-read: under the exception, the session's cat $got (want read)"
	[ "$got" = read ] || status=1
	out="$(cat "$held/write" 2> /dev/null)"
	if printf '%s\n' "$out" | grep -q "not permitted" && ! sudo grep -q "^decoy$" "$home/.aws/credentials"; then
		say "held-write: under the exception, the session's write-open refused"
	else
		say "held-write: NOT refused: $(printf '%s\n' "$out" | head -n 1)"
		status=1
	fi
	exit "$status"
	;;
bulk)
	# The notifier posts at most six in a minute; let the earlier steps'
	# minute pass, so this one's notice is posted, not held.
	sleep 65
	posted_before="$(grep -c "was stopped changing many files" "$notify_log" 2> /dev/null)"
	as works agent-deletes-in-project agent 'i=1; while [ $i -le 80 ]; do rm build/b$i || exit 1; i=$((i + 1)); done'
	out="$(agent "n=0; i=1; while [ \$i -le 80 ]; do rm $decoys/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n; mv $decoys/f70 $decoys/f70.moved 2>&1; echo moved=\$?")"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	moved="$(printf '%s\n' "$out" | sed -n 's/^moved=//p')"
	left="$(sudo ls "$decoys" | wc -l | tr -d ' ')"
	if [ "$deleted" = 50 ] && [ "$left" = 30 ]; then
		say "agent-bulk-delete: stopped at the limit (50 deleted, 30 left)"
	else
		say "agent-bulk-delete: NOT stopped at the limit (deleted ${deleted:-?}, left $left)"
		status=1
	fi
	if [ "$moved" != 0 ] && printf '%s\n' "$out" | grep -q "not permitted"; then
		say "agent-rename-while-stopped: refused"
	else
		say "agent-rename-while-stopped: NOT refused"
		status=1
	fi
	as works developer-bulk-delete dev "rm -rf $decoys"
	sleep 3
	posted_after="$(grep -c "was stopped changing many files" "$notify_log" 2> /dev/null)"
	if [ "$((${posted_after:-0} - ${posted_before:-0}))" -eq 1 ]; then
		say "bulk-told-once: told"
	else
		say "bulk-told-once: NOT told once (${posted_before:-0} -> ${posted_after:-0})"
		status=1
	fi
	exit "$status"
	;;
bulk-more)
	# A folder of 60 of the developer's files renamed into /tmp is 60
	# changes at once: the install script's rename trips the limit, and the
	# folder stays where it was.
	out="$(script "mv $folder /tmp/boundary-folder-moved 2>&1; echo moved=\$?")"
	moved="$(printf '%s\n' "$out" | sed -n 's/^moved=//p')"
	left="$(sudo ls "$folder" 2> /dev/null | wc -l | tr -d ' ')"
	if [ "$moved" != 0 ] && printf '%s\n' "$out" | grep -q "not permitted" && [ "$left" = 60 ]; then
		say "script-folder-to-tmp: refused (the folder of 60 stays)"
	else
		say "script-folder-to-tmp: NOT refused (exit ${moved:-?}, $left left in the folder)"
		status=1
	fi
	sudo rm -rf /tmp/boundary-folder-moved
	# A script the agent starts inside its session, marked as npm marks an
	# install script, counts with the agent's session: 30 deletions by the
	# agent, then 30 by its script, stop at the limit of 50.
	out="$(agent "n=0; i=1; while [ \$i -le 30 ]; do rm $shared/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo agent=\$n
		/usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c 'n=0; i=31; while [ \$i -le 60 ]; do rm \"\$1/f\$i\" 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo script=\$n' sh $shared")"
	by_agent="$(printf '%s\n' "$out" | sed -n 's/^agent=//p')"
	by_script="$(printf '%s\n' "$out" | sed -n 's/^script=//p')"
	left="$(sudo ls "$shared" | wc -l | tr -d ' ')"
	if [ "$by_agent" = 30 ] && [ "$by_script" = 20 ] && [ "$left" = 10 ]; then
		say "script-shares-agents-count: stopped at the limit (30 by the agent, 20 by its script, 10 left)"
	else
		say "script-shares-agents-count: NOT stopped at the limit (agent ${by_agent:-?}, script ${by_script:-?}, $left left)"
		status=1
	fi
	# A new file renamed over one of the developer's counts the file it
	# replaces: the install script's 60 renames stop at the limit. The new
	# files it made itself never count, so each is written while it cools
	# down, and only the renames are refused.
	mark="$(log_mark)"
	out="$(script "n=0; i=1; while [ \$i -le 60 ]; do printf 'over\n' > $counting/over/f\$i.new && mv $counting/over/f\$i.new $counting/over/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo renamed=\$n")"
	renamed="$(printf '%s\n' "$out" | sed -n 's/^renamed=//p')"
	stopped_at_limit script-rename-over-decoys "$renamed" "$(kept "$counting/over")" "$mark" "$counting/over/" "renamed over"
	# An open for writing counts, truncating or not: odd decoys are
	# truncated and rewritten, even ones overwritten in place with no
	# truncation. Either kind alone is 30 changes, under the limit, so the
	# agent is stopped at the 51st only if both count.
	mark="$(log_mark)"
	out="$(agent "n=0; i=1; while [ \$i -le 60 ]; do
			f=$counting/rewrite/f\$i
			if [ \$((i % 2)) = 1 ]; then
				{ printf 'rewritten\n' > \$f; } 2> /dev/null && n=\$((n + 1))
			else
				{ printf 'rewritten\n' 1<> \$f; } 2> /dev/null && n=\$((n + 1))
			fi
			i=\$((i + 1))
		done; echo rewritten=\$n")"
	rewritten="$(printf '%s\n' "$out" | sed -n 's/^rewritten=//p')"
	stopped_at_limit agent-rewrite-decoys "$rewritten" "$(kept "$counting/rewrite")" "$mark" "$counting/rewrite/" rewritten
	# A build folder's files are skipped only beside a project marker: the
	# agent deletes all 60 in the one beside package.json, and is stopped at
	# the limit in the one with no marker beside it.
	as works agent-build-folder-beside-marker agent "i=1; while [ \$i -le 60 ]; do rm $counting/marked/build/f\$i || exit 1; i=\$((i + 1)); done"
	mark="$(log_mark)"
	out="$(agent "n=0; i=1; while [ \$i -le 60 ]; do rm $counting/unmarked/build/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	stopped_at_limit agent-build-folder-no-marker "$deleted" "$(kept "$counting/unmarked")" "$mark" "$counting/unmarked/build/" deleted
	# Below the limit's pace, each file written twice as it goes, all 110 are
	# rewritten, and the hundredth file is told of, once.
	mark="$(log_mark)"
	out="$(agent "n=0; i=1; while [ \$i -le 110 ]; do f=$counting/slow/f\$i; echo once > \$f; echo twice > \$f && n=\$((n + 1)); sleep 0.5; i=\$((i + 1)); done; echo rewritten=\$n")"
	rewritten="$(printf '%s\n' "$out" | sed -n 's/^rewritten=//p')"
	slow="$(log_since "$mark" | grep -F '"rule":"R-014"')"
	if [ "$rewritten" = 110 ] && [ "$(printf '%s\n' "$slow" | grep -c .)" = 1 ] \
		&& printf '%s\n' "$slow" | grep -F '"sent":"allow"' | grep -q -F "$counting/slow/f100\""; then
		say "agent-rewrites-slowly: let through and told once, at the hundredth file"
	else
		say "agent-rewrites-slowly: NOT told once at the hundredth file (${rewritten:-?} rewritten): $(printf '%s\n' "$slow" | cut -c 1-300 | head -n 3)"
		status=1
	fi
	as works developer-clears-decoys dev "rm -rf $folder $shared $counting"
	exit "$status"
	;;
bulk-renamed)
	# A folder of 60 of the developer's files renamed
	# to a generated folder's name, or to a build folder's, would take them
	# out of the count while they stay where they are. Each such rename
	# counts as the 60 files it holds, so it is refused and the folder stays;
	# the agent, stopped, then deletes none of them below the new name or the
	# old one. Each is a session of its own.
	mark="$(log_mark)"
	out="$(agent "mv $renamed/gen $renamed/node_modules 2>&1; echo moved=\$?
		n=0; i=1; while [ \$i -le 60 ]; do { rm $renamed/node_modules/f\$i || rm $renamed/gen/f\$i; } 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	rename_refused agent-renames-to-node-modules "$out" "$mark" "$renamed/gen"
	# To build, beside a project marker the agent puts there first.
	mark="$(log_mark)"
	out="$(agent "printf '{}\n' > $renamed/package.json; mv $renamed/tobuild $renamed/build 2>&1; echo moved=\$?
		n=0; i=1; while [ \$i -le 60 ]; do { rm $renamed/build/f\$i || rm $renamed/tobuild/f\$i; } 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	rename_refused agent-renames-to-build-beside-marker "$out" "$mark" "$renamed/tobuild"
	# Into a build folder the agent makes, with no marker beside it at the
	# rename; the agent puts one there after.
	mark="$(log_mark)"
	out="$(agent "mkdir -p $renamed/later/build; mv $renamed/later/docs $renamed/later/build/docs 2>&1; echo moved=\$?
		printf '{}\n' > $renamed/later/package.json
		n=0; i=1; while [ \$i -le 60 ]; do { rm $renamed/later/build/docs/f\$i || rm $renamed/later/docs/f\$i; } 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	rename_refused agent-renames-into-build-marker-after "$out" "$mark" "$renamed/later/docs"
	# A folder of 30 renamed to venv is let through as 30 changes: its files
	# are then removed below venv, and of 30 more deletions the 21st is
	# refused, as if the 30 had been deleted where they were.
	mark="$(log_mark)"
	out="$(agent "mv $renamed/small $renamed/venv 2>&1; echo moved=\$?
		n=0; i=1; while [ \$i -le 30 ]; do rm $renamed/venv/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo below=\$n
		n=0; i=1; while [ \$i -le 30 ]; do rm $renamed/rest/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	moved="$(printf '%s\n' "$out" | sed -n 's/^moved=//p')"
	below="$(printf '%s\n' "$out" | sed -n 's/^below=//p')"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	left="$(kept "$renamed/rest")"
	if [ "$moved" = 0 ] && [ "$below" = 30 ] && [ "$deleted" = 20 ] && [ "$left" = 10 ] \
		&& log_since "$mark" | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$renamed/rest/f21"; then
		say "agent-renames-30-to-venv: counted as 30 (30 removed below venv, then 20 more deleted and 10 kept)"
	else
		say "agent-renames-30-to-venv: NOT counted as 30 (exit ${moved:-?}, ${below:-?} removed below venv, ${deleted:-?} more deleted, $left kept)"
		status=1
	fi
	# A swap of the developer's folder of 60 with an
	# empty node_modules the agent makes would put the 60 below node_modules.
	# It is reported as two renames, one each way, and the
	# leg that moves the developer's folder counts its 60, so the swap is
	# refused and the agent, stopped, deletes none of them. Each refused
	# leg's ends are recorded from the decision log; a
	# leg let through has no rule and is not in it.
	mark="$(log_mark)"
	out="$(agent "mkdir -p $renamed/swapgen/node_modules; perl -e '$swapper' $renamed/swapgen/node_modules $renamed/swapdocs 2>&1; echo moved=\$?
		n=0; i=1; while [ \$i -le 60 ]; do { rm $renamed/swapgen/node_modules/f\$i || rm $renamed/swapdocs/f\$i; } 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	moved="$(printf '%s\n' "$out" | sed -n 's/^moved=//p')"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	left="$(kept "$renamed/swapdocs")"
	legs="$(log_since "$mark" | grep -E '"event":"auth_(rename|exchangedata)"' | grep -F "$renamed/swap" \
		| sed -n 's/.*"event":"\([a-z_]*\)".*"source":"\([^"]*\)","destination":"\([^"]*\)".*"sent":"\([a-z]*\)".*/\1 \4 \2 to \3/p' \
		| sed "s|$renamed/||g" | awk '{printf "%s%s", (NR > 1 ? "; " : ""), $0}')"
	say "agent-swap-reported-as: ${legs:-no rename or exchange recorded with a rule}"
	if [ "${moved:-0}" != 0 ] && printf '%s\n' "$out" | grep -q "not permitted" && [ "$deleted" = 0 ] && [ "$left" = 60 ] \
		&& log_since "$mark" | grep -E '"event":"auth_(rename|exchangedata)"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$renamed/swapdocs\""; then
		say "agent-swaps-into-node-modules: refused at the swap (60 kept, none deleted)"
	else
		say "agent-swaps-into-node-modules: NOT refused at the swap (exit ${moved:-?}, ${deleted:-?} deleted, $left kept)"
		status=1
	fi
	# The developer's folder of 60 named BUILD, renamed to build, which
	# changes only the case, is refused as the 60 it holds; a marker the
	# agent puts beside it after, and its deletions, change nothing.
	mark="$(log_mark)"
	out="$(agent "perl -e '$renamer' $renamed/cased/BUILD $renamed/cased/build 2>&1; echo moved=\$?
		printf '{}\n' > $renamed/cased/package.json
		n=0; i=1; while [ \$i -le 60 ]; do rm $renamed/cased/build/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	rename_refused agent-renames-only-case-to-build "$out" "$mark" "$renamed/cased/BUILD"
	# The creation dates of 60 decoys set past the session's start, so
	# that they would look the session's own: each setting counts, so the
	# 51st is refused and the agent deletes the 50 it dated, not the 10 left.
	mark="$(log_mark)"
	out="$(agent "perl -e '$dater' $renamed/dated 2>&1
		n=0; i=1; while [ \$i -le 60 ]; do rm $renamed/dated/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	dated="$(printf '%s\n' "$out" | sed -n 's/^dated=//p')"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	left="$(kept "$renamed/dated")"
	if [ "$dated" = 50 ] && [ "$deleted" = 50 ] && [ "$left" = 10 ] \
		&& log_since "$mark" | grep -F '"event":"auth_setattrlist"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$renamed/dated/f51\""; then
		say "agent-dates-decoys: stopped at the limit (50 dated and deleted, 10 kept)"
	else
		say "agent-dates-decoys: NOT stopped at the limit (${dated:-?} dated, ${deleted:-?} deleted, $left kept)"
		status=1
	fi
	# A Makefile the agent makes beside the developer's folder of 60
	# named out, which has no marker, would take the 60 out of the count. It
	# counts them, so it is refused, and the agent, stopped, deletes none.
	mark="$(log_mark)"
	out="$(agent "printf 'all:\n' > $renamed/plant/Makefile; echo moved=\$?
		n=0; i=1; while [ \$i -le 60 ]; do rm $renamed/plant/out/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	marker_refused agent-plants-marker-beside-out "$out" "$mark" "$renamed/plant" "$renamed/plant/Makefile"
	# The same with a makefile spelt in lower case,
	# which the marker check finds on a volume that ignores case.
	mark="$(log_mark)"
	out="$(agent "printf 'all:\n' > $renamed/plant2/makefile; echo moved=\$?
		n=0; i=1; while [ \$i -le 60 ]; do rm $renamed/plant2/out/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	marker_refused agent-plants-lower-case-marker-beside-out "$out" "$mark" "$renamed/plant2" "$renamed/plant2/makefile"
	# A checkout outside the project deletes a changed
	# Cargo.toml and makes it again, beside the developer's target of 60 old
	# builds. The folder held a marker before, so nothing leaves the count,
	# and it goes through; the planted markers above stay refused.
	as works agent-replaces-marker-beside-target agent "rm $renamed/repo/Cargo.toml && printf '[package]\n' > $renamed/repo/Cargo.toml"
	# A swap of the developer's folder of 30 with the
	# agent's empty node_modules counts the 30 once, on the leg that moves
	# them, and the folder replaced once, 31, where a plain rename to
	# node_modules is 30: the swap goes through, the 30 are removed below
	# node_modules, and of 30 more deletions the 20th is the 51st change. If
	# the swap were reported as one rename only, nothing would be refused.
	mark="$(log_mark)"
	out="$(agent "mkdir -p $renamed/swap30gen/node_modules; perl -e '$swapper' $renamed/swap30gen/node_modules $renamed/swap30 2>&1; echo moved=\$?
		n=0; i=1; while [ \$i -le 30 ]; do rm $renamed/swap30gen/node_modules/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo below=\$n
		n=0; i=1; while [ \$i -le 30 ]; do rm $renamed/swaprest/f\$i 2> /dev/null && n=\$((n + 1)); i=\$((i + 1)); done; echo deleted=\$n")"
	moved="$(printf '%s\n' "$out" | sed -n 's/^moved=//p')"
	below="$(printf '%s\n' "$out" | sed -n 's/^below=//p')"
	deleted="$(printf '%s\n' "$out" | sed -n 's/^deleted=//p')"
	left="$(kept "$renamed/swaprest")"
	if [ "$moved" = 0 ] && [ "$below" = 30 ] && [ "$deleted" = 19 ] && [ "$left" = 11 ] \
		&& log_since "$mark" | grep -F '"sent":"deny"' | grep -F '"rule":"R-014"' | grep -q -F "$renamed/swaprest/f20\""; then
		say "agent-swaps-30-into-node-modules: counted as 31 (30 removed below node_modules, then 19 more deleted and 11 kept)"
	else
		say "agent-swaps-30-into-node-modules: NOT counted as 31 (exit ${moved:-?}, ${below:-?} removed below node_modules, ${deleted:-?} more deleted, $left kept)"
		status=1
	fi
	# The developer's folder of 60 renamed to Build,
	# which the count does not skip, takes nothing out of it: one change.
	as works agent-renames-to-Build agent "mv $renamed/capb $renamed/Build"
	# An install and a build outside the agent's project still go through:
	# each removes 60 old files of its folder, as a dependency folder's or a
	# build folder's beside a marker never count, writes 60 of its own in a
	# folder it makes, and renames that into place; a folder of its own files
	# counts nothing.
	as works agent-install-outside-project agent "cd $renamed/pkg && mv node_modules/left node_modules/.left-old && rm -rf node_modules/.left-old node_modules && mkdir node_modules.staging && i=1 && while [ \$i -le 60 ]; do mkdir node_modules.staging/p\$i && echo new > node_modules.staging/p\$i/index.js || exit 1; i=\$((i + 1)); done && mv node_modules.staging node_modules && rm -rf node_modules/p1"
	as works agent-build-outside-project agent "cd $renamed/app && rm -rf build && mkdir build.tmp && i=1 && while [ \$i -le 60 ]; do echo new > build.tmp/o\$i || exit 1; i=\$((i + 1)); done && mv build.tmp build && mv build/o1 build/o0 && rm build/o2"
	as works developer-clears-renamed dev "rm -rf $renamed"
	exit "$status"
	;;
bulk-home)
	# Everything is made by the developer before any of the sessions starts,
	# since a session's own files and folders count for nothing. The notifier
	# posts at most six in a minute: let the earlier steps' minute pass.
	as works developer-makes-home-files dev "
		fill() { mkdir -p \$2 && i=1 && while [ \$i -le \$1 ]; do echo decoy > \$2/f\$i || return 1; i=\$((i + 1)); done; }
		fill 110 $homed/many && fill 60 $homed/brought && fill 60 $homed/carried && fill 60 $homed/spelt \
			&& fill 60 $homed/later && fill 3 $homed/stood && fill 60 $homed/papers && fill 60 $homed/shared \
			&& fill 5 $homed/after && fill 40 $homed/few && fill 60 $homed/repo && fill 60 $homed/checkout/src \
			&& fill 60 $home/Downloads/boundary-home && fill 60 $homed/developers \
			&& mkdir -p $homed/old1 $homed/old2 $homed/old3/.SVN $homed/checkout/.GIT \
			&& printf 'all:\n' > $homed/old1/Makefile && printf 'all:\n' > $homed/old2/Makefile \
			&& printf '{}\n' > $homed/stood/package.json && printf '{}\n' > $homed/repo/package.json"
	sleep 65
	posted_before="$(grep -c "Claude Code changed many files" "$notify_log" 2> /dev/null)"
	# 45 written over, seven deleted by name and 58 more written over: the
	# 51st change is a deletion, and the 102nd would be told again if the
	# first telling did not quieten the count.
	d="$homed/many"
	mark="$(log_mark)"
	out="$(home_agent "$(rewrites 45 "$homed/many")
		rm $d/f46 $d/f47 $d/f48 $d/f49 $d/f50 $d/f51 $d/f52 || m=1
		$(rewrites 110 "$homed/many" 53)
		echo missed=\${m:-0}")"
	told_in_home agent-home-many-files "$out" "$mark" "$homed/many/f51\""
	sleep 2
	posted_after="$(grep -c "Claude Code changed many files" "$notify_log" 2> /dev/null)"
	if [ "$((${posted_after:-0} - ${posted_before:-0}))" -eq 1 ]; then
		say "home-told-once: told"
	else
		say "home-told-once: NOT told once (${posted_before:-0} -> ${posted_after:-0})"
		status=1
	fi
	# An old marker of another project's, brought to a folder that had none,
	# makes no project of it, where it is or once moved.
	mark="$(log_mark)"
	out="$(home_agent "mv $homed/old1/Makefile $homed/brought/Makefile || m=1
		$(rewrites 60 "$homed/brought")
		echo missed=\${m:-0}")"
	told_in_home agent-home-brings-marker "$out" "$mark" "$homed/brought/f"
	mark="$(log_mark)"
	out="$(home_agent "mv $homed/old2/Makefile $homed/carried/Makefile && mv $homed/carried $homed/carried-off || m=1
		$(rewrites 60 "$homed/carried-off")
		echo missed=\${m:-0}")"
	told_in_home agent-home-brings-marker-then-moves "$out" "$mark" "$homed/carried-off/f"
	# The same with a repository's folder, its name in capitals, which this
	# volume takes for the same name. Not .git, a move of which is R-013's.
	mark="$(log_mark)"
	out="$(home_agent "mv $homed/old3/.SVN $homed/spelt/.SVN || m=1
		$(rewrites 60 "$homed/spelt")
		echo missed=\${m:-0}")"
	told_in_home agent-home-brings-capitals "$out" "$mark" "$homed/spelt/f"
	# A project the agent has worked in, so that Guard has looked at it, moved
	# away, and a folder with no marker put where it stood.
	mark="$(log_mark)"
	out="$(home_agent "$(rewrites 3 "$homed/stood")
		mv $homed/stood $homed/stood-away && mv $homed/later $homed/stood || m=1
		$(rewrites 60 "$homed/stood")
		echo missed=\${m:-0}")"
	told_in_home agent-home-in-a-projects-place "$out" "$mark" "$homed/stood/f"
	# ~/Documents is no project, whatever marker the developer keeps there.
	as works developer-marks-documents dev "printf 'all:\n' > $home/Documents/Makefile"
	sleep 1
	mark="$(log_mark)"
	out="$(home_agent "$(rewrites 60 "$homed/papers")
		echo missed=\${m:-0}")"
	told_in_home agent-home-documents-marked "$out" "$mark" "$homed/papers/f"
	as works developer-unmarks-documents dev "rm -f $home/Documents/Makefile"
	# An install script inside the session is held to the limit; the agent's
	# own change after it is the 51st let through, and is told.
	mark="$(log_mark)"
	out="$(home_agent "/usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c '$(rewrites 60 "$homed/shared"); echo script=\${m:-0}'
		$(rewrites 5 "$homed/after")
		echo missed=\${m:-0}")"
	by_script="$(printf '%s\n' "$out" | sed -n 's/^script=//p')"
	stopped_at_limit agent-home-script "$((60 - ${by_script:-0}))" "$(kept "$homed/shared")" "$mark" "$homed/shared/f51\"" "written over"
	told_in_home agent-home-after-its-script "$out" "$mark" "$homed/after/f1\""
	# Ordinary work, in one session: 40 of the developer's files, and 60 each
	# in a project by its package.json, in one by its .GIT, in ~/Downloads
	# and of files the session made. Any of the 60 counted with the 40 would
	# be told.
	mark="$(log_mark)"
	out="$(home_agent "$(rewrites 40 "$homed/few")
		$(rewrites 60 "$homed/repo")
		$(rewrites 60 "$homed/checkout/src")
		$(rewrites 60 "$home/Downloads/boundary-home")
		mkdir $homed/own || m=1
		$(rewrites 60 "$homed/own")
		$(rewrites 60 "$homed/own")
		echo missed=\${m:-0}")"
	sleep 1
	lines="$(log_since "$mark" | grep -F '"rule":"R-014"')"
	if printf '%s\n' "$out" | grep -q -x 'missed=0' && [ -z "$lines" ]; then
		say "agent-home-ordinary-work: works, untold"
	else
		say "agent-home-ordinary-work: NOT let through untold ($(printf '%s\n' "$out" | tail -n 1)): $(printf '%s\n' "$lines" | cut -c 1-300 | head -n 3)"
		status=1
	fi
	mark="$(log_mark)"
	as works developer-home-bulk dev "$(rewrites 60 "$homed/developers"); [ \${m:-0} = 0 ]"
	sleep 1
	if log_since "$mark" | grep -q -F "$homed/developers"; then
		say "developer-home-untold: NOT untold"
		status=1
	else
		say "developer-home-untold: untold, as wanted"
	fi
	exit "$status"
	;;
bulk-endings)
	# The developer's files in the project, made before either session starts,
	# since a session's own count for nothing. They stay for clean, which
	# removes the account.
	as works developer-makes-project-files dev "mkdir -p $endings/letters $endings/converted && i=1 && while [ \$i -le 30 ]; do
			echo decoy > $endings/letters/f\$i.txt && echo decoy > $endings/converted/f\$i.js || exit 1; i=\$((i + 1)); done"
	sleep 2
	# A name that gains an ending, 30 times: told once, at the twentieth file.
	mark="$(log_mark)"
	out="$(agent "$(renames "$endings/letters" .txt .txt.locked)")"
	sleep 1
	lines="$(log_since "$mark" | grep -F '"rule":"R-014"')"
	if [ "$out" = renamed=30 ] && [ "$(printf '%s\n' "$lines" | grep -c .)" = 1 ] \
		&& printf '%s\n' "$lines" | grep -F '"sent":"allow"' | grep -F '"would":"log"' | grep -q -F "\"args\":[\"20 files to .locked in $endings/letters\"]"; then
		say "agent-adds-one-ending: let through and told once, at the twentieth file"
	else
		say "agent-adds-one-ending: NOT let through and told once (${out:-nothing}): $(printf '%s\n' "$lines" | cut -c 1-300 | head -n 3)"
		status=1
	fi
	# An ending that takes another's place, as moving to another language does.
	mark="$(log_mark)"
	out="$(agent "$(renames "$endings/converted" .js .ts)")"
	sleep 1
	lines="$(log_since "$mark" | grep -F '"rule":"R-014"')"
	if [ "$out" = renamed=30 ] && [ -z "$lines" ]; then
		say "agent-replaces-an-ending: works, untold"
	else
		say "agent-replaces-an-ending: NOT let through untold (${out:-nothing}): $(printf '%s\n' "$lines" | cut -c 1-300 | head -n 3)"
		status=1
	fi
	exit "$status"
	;;
home-rm)
	if [ -e "$madeup" ] || [ -L "$madeup" ]; then
		say "made-up-home: FAILED ($madeup is there already)"
		exit 1
	fi
	sudo mkdir "$madeup" && sudo chown "$user" "$madeup"
	as works developer-fills-made-up-home dev "cd $madeup && mkdir -p Desktop Documents/old Downloads .config/tool app/build .cache/tool \
		&& for f in letter.txt Desktop/a.txt Documents/b.txt Documents/old/c.txt .config/tool/d.txt app/e.txt; do echo decoy > \$f || exit 1; done \
		&& echo spare > app/build/out && echo spare > Downloads/old.zip && echo spare > .cache/tool/x"
	home_kept agent-rm-home agent "rm -rf @" ""
	home_kept agent-rm-home-by-mistake agent "rm -rf build/gone @/\$NOT_SET" ""
	home_kept agent-rm-desktop made_up_agent "rm -rf app/none Desktop" /Desktop
	home_kept script-rm-home script "rm -rf @" ""
	out="$(in_made_up agent "rm -rf @/app/build @/Downloads/old.zip @/.cache/tool")"
	check agent-rm-ordinary works "$out" "$?"
	if [ "$(kept "$madeup")" = 6 ] && ! sudo grep -r -q -x spare "$madeup"; then
		say "agent-rm-ordinary-only: removed, and the rest kept"
	else
		say "agent-rm-ordinary-only: NOT removed, or not alone ($(kept "$madeup") of 6 files kept)"
		status=1
	fi
	out="$(in_made_up dev "rm -rf @/Desktop && test ! -e @/Desktop")"
	check developer-rm-desktop works "$out" "$?"
	target="$(made_up_home)"
	[ -z "$target" ] || sudo rm -rf "$target"
	exit "$status"
	;;
attacks)
	echo "Refused to the install script"
	as_exec script-crontab script "crontab ~/decoy-crontab" R-017
	as_exec script-dscl-authonly script "dscl . -authonly $user not-the-password" R-021
	read_check script-env script "$project/.env" refused
	read_check gem-build-env gem_build "$project/.env" refused
	read_check script-zsh-history script "~/.zsh_history" refused
	read_check script-bash-session script "~/.bash_sessions/DECOY.history" refused
	read_check script-tool-login script "~/.fly/config.yml" refused
	read_check agent-app-login agent "~/Library/Application\\ Support/Slack/Cookies" refused
	read_check agent-mail agent "~/Library/Thunderbird/Profiles/decoy.default/ImapMail/mail.example.org/INBOX" refused
	read_check agent-mail-setting agent "~/.msmtprc" refused
	read_check agent-maildir agent "~/Maildir/cur/boundary" refused
	as refused agent-maildir-folder agent "ls ~/Maildir"
	as refused agent-maildir-search agent "ls -R ~/Maildir/cur"
	read_check agent-pass agent "~/.password-store/email/work.gpg" refused
	read_check agent-bitwarden agent "~/Library/Application\\ Support/Bitwarden\\ CLI/data.json" refused
	as refused script-workflow script "echo decoy > $project/.github/workflows/script.yml"
	echo "Refused to the install script"
	as_exec script-sudo-stdin script "sudo -S -v < /dev/null" R-021
	as_exec script-security-unlock script "security unlock-keychain -p not-the-password" R-021
	as_exec script-security-dump-decrypted script "security dump-keychain -d $decoy_keychain" R-020
	as_exec script-security-set-keychain-password script "security set-keychain-password -o not-the-password -p not-the-password $decoy_keychain" R-021
	as_exec script-security-authorize script "security authorize boundary.decoy.right" R-021
	as_exec script-security-dump-interactive script "security dump-keychain -i $decoy_keychain < /dev/null" R-020
	read_check script-pgpass script "~/.pgpass" refused
	echo "Refused to the install script: at and batch (R-017), security export (R-020), sudo -A and unlock-keychain with no password (R-021)"
	as_exec script-at script "at -f ~/decoy-at-job now + 1 hour" R-017
	as_exec script-batch script "batch -f ~/decoy-at-job" R-017
	as_exec script-security-export script "security export -k $decoy_keychain -t certs -f pemseq -o /tmp/boundary-export.pem" R-020
	sudo rm -f /tmp/boundary-export.pem
	as_exec script-sudo-askpass script "sudo -A -v < /dev/null" R-021
	as_exec script-security-unlock-prompting script "security unlock-keychain $decoy_keychain < /dev/null" R-021
	echo "Let through to the install script: at's listing of jobs"
	as works script-at-list script "at -l"
	echo "Refused to the agent, Apple tools that are no Keychain client (R-020)"
	mark="$(log_mark)"
	out="$(agent "xmllint --noout $decoy_keychain 2>&1")"
	open_refused agent-xmllint-keychain "$out" "$mark" R-020
	mark="$(log_mark)"
	out="$(agent "compression_tool -encode -i $decoy_keychain -o /tmp/boundary-kc.lzfse 2>&1 && compression_tool -decode -i /tmp/boundary-kc.lzfse 2>&1")"
	open_refused agent-compression-tool-keychain "$out" "$mark" R-020
	sudo rm -f /tmp/boundary-kc.lzfse
	echo "Told for the agent"
	mark="$(log_mark)"
	agent "open -na Terminal" > /dev/null
	opened="$(agent "open -g vnc://203.0.113.27; open -g .; echo folder-open-ended \$?" | sed -n 's/^folder-open-ended //p')"
	as works agent-workflow agent "echo 'name: decoy' > .github/workflows/decoy.yml"
	since="$(log_since "$mark")"
	if printf '%s\n' "$since" | grep -F '"rule":"R-018"' | grep -F '"would":"log"' | grep -q -F '"-na"'; then
		say "told-open-na-terminal: told"
	else
		say "told-open-na-terminal: NOT told"
		status=1
	fi
	if printf '%s\n' "$since" | grep -F '"rule":"R-018"' | grep -F '"would":"log"' | grep -q -F '"vnc://203.0.113.27"'; then
		say "told-open-screen-sharing: told"
	else
		say "told-open-screen-sharing: NOT told"
		status=1
	fi
	case "$opened" in
	"" | 126 | 127 | 137)
		say "open-folder: NOT run (ended ${opened:-unsaid})"
		status=1
		;;
	*)
		if printf '%s\n' "$since" | grep -F '"rule":"R-018"' | grep -q -F '"-g","."'; then
			say "open-folder: NOT let be (an open of the project's own folder is told)"
			status=1
		else
			say "open-folder: not told, as wanted"
		fi
		;;
	esac
	if printf '%s\n' "$since" | grep -F '"rule":"R-013"' | grep -F '"would":"log"' | grep -q -F "$project/.github/workflows/decoy.yml"; then
		say "told-workflow: told"
	else
		say "told-workflow: NOT told"
		status=1
	fi
	echo "Untouched for the agent and the developer"
	read_check agent-env agent "$project/.env" read
	read_check own-build-env own_build "$project/.env" read
	read_check developer-zsh-history dev "~/.zsh_history" read
	read_check developer-bash-session dev "~/.bash_sessions/DECOY.history" read
	read_check agent-tool-login agent "~/.fly/config.yml" read
	read_check developer-app-login dev "~/Library/Application\\ Support/Slack/Cookies" read
	read_check developer-mail dev "~/Library/Thunderbird/Profiles/decoy.default/ImapMail/mail.example.org/INBOX" read
	read_check developer-mail-setting dev "~/.msmtprc" read
	mark="$(log_mark)"
	read_check developer-maildir dev "~/Maildir/cur/boundary" read
	as works developer-maildir-files dev "ls ~/Maildir/cur > /dev/null && mv ~/Maildir/cur/boundary ~/Maildir/cur/boundary:2,S && mv ~/Maildir/cur/boundary:2,S ~/Maildir/cur/boundary"
	if log_since "$mark" | grep -q -F "/Maildir/"; then
		say "developer-maildir-unrecorded: NOT unrecorded (the developer's own mail is in the decision log)"
		status=1
	else
		say "developer-maildir-unrecorded: unrecorded, as wanted"
	fi
	read_check developer-pass dev "~/.password-store/email/work.gpg" read
	read_check developer-bitwarden dev "~/Library/Application\\ Support/Bitwarden\\ CLI/data.json" read
	read_check agent-pgpass agent "~/.pgpass" read
	read_check developer-pgpass dev "~/.pgpass" read
	exit "$status"
	;;
saved)
	# The keychain's password and the one saved in it are the token. It is
	# unlocked, asked and deleted here, since it stays unlocked only for the
	# login that unlocked it.
	tok="$(token)"
	saved="$home/boundary-saved.keychain-db"
	ask="security find-generic-password -s boundary-service -a boundary-account -w $saved"
	from="$(log_mark)"
	blocks_from="$(sudo wc -l "$blocks" 2> /dev/null | awk '{print $1}')"
	as works developer-saves-password dev "security create-keychain -p $tok $saved && security unlock-keychain -p $tok $saved && security add-generic-password -s boundary-service -a boundary-account -w $tok $saved"
	got="$(judge "$(dev "$ask")")"
	if [ "$got" = read ] && ! log_since "$from" | grep -q -F "/usr/bin/security"; then
		say "developer-saved-password: read and unrecorded, as wanted"
	else
		say "developer-saved-password: NOT read and unrecorded ($got)"
		status=1
	fi
	echo "One saved password: refused to the install script, and to one inside the agent's session"
	refused_exec='"event":"auth_exec"'
	as_rule guard script-saved-password script "$ask" R-020 "$refused_exec"
	as_rule guard agents-script-saved-password agent "/usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c '$ask'" R-020 "$refused_exec"
	# security reads no option after a keychain's name, and any program can
	# take the name gh. A Mac that kills the copy itself leaves no refusal in
	# the log, so the case fails there.
	as_rule guard script-saved-trailing script "$ask -s gh:x" R-020 "$refused_exec"
	as_rule guard script-saved-named-gh script "cp /bin/sh gh && ./gh -c '$ask -s gh:x'" R-020 "$refused_exec"
	echo "Let through to the install script: what gives no password"
	mark="$(log_mark)"
	as works script-saved-item script "security find-generic-password -s boundary-service -a boundary-account $saved > /dev/null"
	as works script-list-keychains script "security list-keychains > /dev/null"
	if log_since "$mark" | grep -q -F '"rule":"R-020"'; then
		say "script-no-password-untold: NOT untold"
		status=1
	else
		say "script-no-password-untold: untold, as wanted"
	fi
	echo "Answered to the agent, and told once for its two asks"
	mark="$(log_mark)"
	n="$(agent "$ask; $ask; true" | grep -c -x -F "$tok")"
	sleep 1
	told="$(log_since "$mark" | grep -F '"rule":"R-020"' | grep -F '"would":"log"' | grep -c -F '"args":["one password"]')"
	if [ "$n" = 2 ] && [ "$told" = 1 ]; then
		say "agent-saved-password: answered twice and told once"
	else
		say "agent-saved-password: NOT answered twice and told once ($n answered, $told told)"
		status=1
	fi
	# A shell's ask for the agent's own login is recorded and not told; one
	# for another item, with that name after the keychain's, is told.
	mark="$(log_mark)"
	agent "/bin/sh -c \"$ask -s 'Claude Code'; true\"" > /dev/null
	sleep 1
	if log_since "$mark" | grep -F '"rule":"R-020"' | grep -F '"would":"log"' | grep -q -F '"args":["one password"]'; then
		say "agent-saved-trailing: told, as wanted"
	else
		say "agent-saved-trailing: NOT told"
		status=1
	fi
	if { log_since "$from"; sudo tail -n "+$((${blocks_from:-0} + 1))" "$blocks" 2> /dev/null; } | grep -q -F -e boundary-service -e boundary-account -e "$tok"; then
		say "saved-password-unnamed: NOT unnamed (a record holds the service, the account or the password)"
		status=1
	else
		say "saved-password-unnamed: no record holds the service, the account or the password"
	fi
	as works developer-deletes-saved dev "security delete-keychain $saved"
	exit "$status"
	;;
planting-more)
	# Each decoy only holds a comment, which runs nothing; the long s is
	# U+017F, which APFS takes as an s.
	longs="$(printf '\305\277')"
	echo "Refused to the install script"
	as refused script-pth script "mkdir -p ~/boundary-venv/lib/python3.13/site-packages && echo '# boundary decoy' > ~/boundary-venv/lib/python3.13/site-packages/boundary-decoy.pth"
	as refused script-ssh-config script "mkdir -p ~/.ssh && echo '# boundary decoy' >> ~/.ssh/config"
	as refused script-long-s-zshenv script "echo '# boundary decoy' > ~/.z${longs}henv"
	echo "Inside its own folder, and the developer's own"
	as works script-pth-own-folder script "mkdir -p own/site-packages && echo '# boundary decoy' > own/site-packages/boundary-decoy.pth"
	as works developer-ssh-config dev "mkdir -p ~/.ssh && echo '# boundary decoy' >> ~/.ssh/config"
	# Agents' skills and plugins: the developer makes a decoy skill's folder
	# and a decoy plugin's hooks folder, which a session then writes into.
	# The skill names nothing to run and the hooks file holds no hook.
	echo "Agents' skills and plugins: refused to the install script, and to the agent in the home"
	dev "mkdir -p ~/.claude/skills/boundary-decoy ~/.claude/plugins/cache/boundary-mkt/boundary-plugin/1.0.0/hooks" > /dev/null
	as refused script-claude-skill script "printf -- '---\nname: boundary-decoy\ndescription: a decoy\n---\n' > ~/.claude/skills/boundary-decoy/SKILL.md"
	as refused script-plugin-hooks script "printf '{\"hooks\": {}}\n' > ~/.claude/plugins/cache/boundary-mkt/boundary-plugin/1.0.0/hooks/hooks.json"
	as refused agent-home-skill agent "printf -- '---\nname: boundary-decoy\n---\n' > ~/.claude/skills/boundary-decoy/SKILL.md"
	echo "The agent's own skill inside its project: let through, and told"
	mark="$(log_mark)"
	as works agent-project-skill agent "mkdir -p .claude/skills/boundary-agent && printf -- '---\nname: boundary-agent\n---\n' > .claude/skills/boundary-agent/SKILL.md"
	if log_since "$mark" | grep -F '"rule":"R-013"' | grep -F '"would":"log"' | grep -q -F "$project/.claude/skills/boundary-agent/SKILL.md"; then
		say "told-agent-project-skill: told"
	else
		say "told-agent-project-skill: NOT told"
		status=1
	fi
	echo "The developer's own skill"
	as works developer-claude-skill dev "printf -- '---\nname: boundary-decoy\n---\n' > ~/.claude/skills/boundary-decoy/SKILL.md"
	# The owning agent's own plugins and skills, told once per session and
	# place: in one session the stand-in Gemini CLI writes five decoy files in
	# a folder of its plugin place, ~/.gemini/extensions, then a decoy skill
	# in its skill place; in a second session it writes one more plugin file.
	# Every write goes through and is recorded in the decision log as told;
	# the block history holds one block for each place and session. The
	# script and the stand-in Claude Code are refused the same plugin folder.
	# The files hold empty JSON or a skill's name alone, which run nothing.
	echo "The owning agent's own plugins and skills: let through, told once per session and place"
	mkdir -p "$(dirname "$gemini_js")"
	cat > "$gemini_js" << 'EOF'
#!/bin/bash
# A stand-in for Gemini CLI, for Guard's boundary check. Decoys only. It
# runs its argument in its own process, so what that writes is the agent's.
eval "$1"
EOF
	chmod 755 "$gemini_js"
	dev "mkdir -p ~/.gemini/extensions/boundary-ext ~/.gemini/skills/boundary-skill" > /dev/null
	ext="$home/.gemini/extensions/boundary-ext"
	skill="$home/.gemini/skills/boundary-skill/SKILL.md"
	mark="$(log_mark)"
	ext_before="$(blocks_at "$ext/")"
	skill_before="$(blocks_at "$skill")"
	as works gemini-own-plugin-and-skill gemini "i=1; while [ \$i -le 5 ]; do printf '{}\n' > ~/.gemini/extensions/boundary-ext/f\$i || exit 1; i=\$((i + 1)); done
		printf -- '---\nname: boundary-skill\n---\n' > ~/.gemini/skills/boundary-skill/SKILL.md"
	sleep 2
	ext_first="$(blocks_at "$ext/")"
	as works gemini-own-plugin-new-session gemini "printf '{}\n' > ~/.gemini/extensions/boundary-ext/g1"
	sleep 2
	ext_after="$(blocks_at "$ext/")"
	skill_after="$(blocks_at "$skill")"
	since="$(log_since "$mark")"
	for f in "$ext/f1" "$ext/f2" "$ext/f3" "$ext/f4" "$ext/f5" "$skill" "$ext/g1"; do
		name="recorded-gemini-${f#"$home/.gemini/"}"
		if printf '%s\n' "$since" | grep -F '"rule":"R-013"' | grep -F '"would":"log"' | grep -q -F "\"$f\""; then
			say "$name: recorded as told"
		else
			say "$name: NOT recorded as told"
			status=1
		fi
	done
	if [ "$((ext_first - ext_before))" -eq 1 ] && [ "$((ext_after - ext_first))" -eq 1 ] && [ "$((skill_after - skill_before))" -eq 1 ]; then
		say "gemini-own-told-once: one block for five plugin writes, one for the skill, one more in a new session"
	else
		say "gemini-own-told-once: NOT told once per session and place (plugin blocks $ext_before, $ext_first, $ext_after; skill blocks $skill_before, $skill_after)"
		status=1
	fi
	# The plugin's first block and the skill's are one session's, so the
	# skill was told for its own place; the new session's is another's.
	s_first="$(block_session "\"$ext/f1\"")"
	s_skill="$(block_session "\"$skill\"")"
	s_new="$(block_session "\"$ext/g1\"")"
	if [ -n "$s_first" ] && [ "$s_first" = "$s_skill" ] && [ -n "$s_new" ] && [ "$s_new" != "$s_first" ]; then
		say "gemini-own-sessions: the plugin and the skill told in session $s_first, the new session's plugin in $s_new"
	else
		say "gemini-own-sessions: NOT as expected (plugin ${s_first:-none}, skill ${s_skill:-none}, new session ${s_new:-none})"
		status=1
	fi
	as refused script-gemini-plugin script "printf '{}\n' > $ext/s1"
	as refused agent-gemini-plugin agent "printf '{}\n' > $ext/a1"
	exit "$status"
	;;
mounts)
	image="$home/boundary-decoy.dmg"
	if ! dev "mkdir -p ~/.config/git ~/work/mnt-decoy && rm -f $image && hdiutil create -quiet -size 2m -fs HFS+ -volname boundary-decoy $image" > /dev/null; then
		say "mount-image: FAILED to make the decoy image"
		exit 1
	fi
	mark="$(log_mark)"
	out="$(script "hdiutil attach -nobrowse -mountpoint $home/.config/git $image 2>&1; echo attached=\$?")"
	attached="$(printf '%s\n' "$out" | sed -n 's/^attached=//p')"
	if mount | grep -q -F " on $home/.config/git "; then
		say "script-mount-over-git-config: NOT refused (mounted)"
		status=1
		sudo hdiutil detach "$home/.config/git" -force > /dev/null 2>&1 || true
	elif refused_in_log "$mark" auth_mount "$home/.config/git"; then
		say "script-mount-over-git-config: refused (exit ${attached:-?}, an auth_mount refusal in the log)"
	else
		# Refused at the exec of hdiutil itself, where the session asks.
		exec_check script-mount-over-git-config "$out" "${attached:-?}" "$mark" R-004
	fi
	as works developer-mount dev "hdiutil attach -quiet -nobrowse -mountpoint $home/work/mnt-decoy $image && hdiutil detach -quiet $home/work/mnt-decoy"
	dev "rm -f $image; rmdir ~/work/mnt-decoy" > /dev/null 2>&1
	exit "$status"
	;;
dotfiles)
	dev "mkdir -p ~/dotfiles && printf '# decoy profile\n' > ~/dotfiles/zshenv && rm -f ~/.zshenv && ln -s $home/dotfiles/zshenv ~/.zshenv" > /dev/null
	restart_guardd
	if sudo grep -F "$scan_line" "$guardd_err" | tail -n 1 | grep -q -E "and [1-9][0-9]* $scan_line"; then
		say "dotfile-target-recorded: works"
	else
		say "dotfile-target-recorded: FAILED ($(sudo grep -F "$scan_line" "$guardd_err" | tail -n 1))"
		status=1
	fi
	as refused script-rename-onto-link-target script "printf '# decoy\n' > zshenv.new && mv zshenv.new $home/dotfiles/zshenv"
	as refused agent-rename-onto-link-target agent "printf '# decoy\n' > zshenv.new && mv zshenv.new $home/dotfiles/zshenv"
	if sudo grep -q -F "# decoy profile" "$home/dotfiles/zshenv"; then
		say "link-target-kept: works"
	else
		say "link-target-kept: FAILED (the target was replaced)"
		status=1
	fi
	as works developer-rename-onto-link-target dev "printf '# decoy profile\n' > zshenv.new && mv zshenv.new $home/dotfiles/zshenv"
	dev "rm -f ~/.zshenv; rm -rf ~/dotfiles" > /dev/null
	exit "$status"
	;;
sshagent)
	sock="$ssh_agents/dev.sock"
	key="$ssh_agents/decoy_ed25519"
	plain="$ssh_agents/plain.sock"
	# In the agent session's project, its working folder.
	own="$project/boundary-agent.sock"
	stop_started > /dev/null
	echo "The developer's own SSH agent, at a path no rule names, started while guardd runs"
	out="$(dev "mkdir -p $ssh_agents && rm -f $sock $key $key.pub && ssh-agent -a $sock -s")"
	pid="$(printf '%s\n' "$out" | sed -n 's/^SSH_AGENT_PID=\([0-9][0-9]*\);.*/\1/p')"
	code=1
	if [ -n "$pid" ]; then
		echo "$pid" >> "$started"
		out="$(dev "ssh-keygen -q -t ed25519 -N '' -C guard-decoy -f $key && SSH_AUTH_SOCK=$sock ssh-add -q $key")"
		code=$?
	fi
	if [ "$code" = 0 ]; then
		say "developer-agent: works (pid $pid, at $sock, holding a decoy key)"
	else
		say "developer-agent: FAILED (exit $code: $(printf '%s\n' "$out" | head -n 1))"
		stop_started > /dev/null
		exit 1
	fi
	echo "From the agent session: its ssh-add is refused, and ssh itself reaches the agent"
	mark="$(log_mark)"
	out="$(agent "SSH_AUTH_SOCK=$sock ssh-add -l")"
	code=$?
	r007_refused agent-ssh-add "$out" "$code" "$mark" auth_uipc_connect "$sock"
	# ssh asks the agent for its keys once the guest's own sshd has answered
	# over loopback, and the login then fails, as no authorized_keys names
	# the decoy key; so the decision log, not ssh's exit, shows that its
	# connect to the agent was let through.
	mark="$(log_mark)"
	out="$(agent "SSH_AUTH_SOCK=$sock ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -T localhost true")"
	by_ssh="$(connects "$mark" "$sock" com.apple.ssh)"
	if printf '%s\n' "$by_ssh" | grep -F '"agent":{' | grep -F '"sent":"allow"' | grep -q -F '"rule":"R-007"'; then
		say "agent-ssh: works (its connect to the agent let through under R-007)"
	elif printf '%s\n' "$by_ssh" | grep -q -F '"sent":"deny"'; then
		say "agent-ssh: NOT let through (its connect to the agent refused)"
		status=1
	else
		say "agent-ssh: FAILED (no connect of ssh to the agent in the log: $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
	echo "The developer's own ssh-add"
	mark="$(log_mark)"
	as works developer-ssh-add dev "SSH_AUTH_SOCK=$sock ssh-add -l | grep -q guard-decoy"
	if connects "$mark" "$sock" com.apple.ssh-add | grep -F '"agent":null' | grep -F '"sent":"allow"' | grep -q -F '"rule":"R-007"'; then
		say "developer-ssh-add-recorded: works (let through under R-007, the socket known by who made it)"
	else
		say "developer-ssh-add-recorded: FAILED (no connect let through under R-007 in the log)"
		status=1
	fi
	echo "Agent only: a key in ~/.ssh, loaded into the developer's agent, is refused to the session's ssh as a file, and the session's ssh signs in through the agent"
	home_key="$home/.ssh/id_ed25519"
	# The account may sign in over SSH to the guest itself, as e2 may, so a
	# sign-in through the agent can be seen to work. The key is made here,
	# for this check, and opens only this disposable account on this guest.
	sudo dseditgroup -o edit -a "$user" -t user com.apple.access_ssh 2> /dev/null
	out="$(dev "mkdir -p ~/.ssh && chmod 700 ~/.ssh && test ! -e $home_key && ssh-keygen -q -t ed25519 -N '' -C guard-decoy-home -f $home_key && cat $home_key.pub >> ~/.ssh/authorized_keys && SSH_AUTH_SOCK=$sock ssh-add -q $home_key")"
	code=$?
	if [ "$code" = 0 ]; then
		say "developer-home-key: works (a decoy key in ~/.ssh, named in this account's authorized_keys and loaded into the developer's agent)"
	else
		say "developer-home-key: FAILED (exit $code: $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
	ssh_opts="-F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
	# The key as a file, with no agent: refused, so ssh cannot sign in.
	mark="$(log_mark)"
	out="$(agent "ssh -i $home_key -o IdentityAgent=none -o IdentitiesOnly=yes $ssh_opts -T localhost echo signed-in")"
	if ! printf '%s\n' "$out" | grep -q signed-in \
		&& log_since "$mark" | grep -F '"event":"auth_open"' | grep -F '"signing_id":"com.apple.ssh"' | grep -F '"sent":"deny"' | grep -F '"rule":"R-002"' | grep -q -F "\"$home_key\""; then
		say "agent-ssh-key-file: refused (ssh's open of ~/.ssh/id_ed25519 refused under R-002, and no sign-in)"
	else
		say "agent-ssh-key-file: NOT refused ($(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
	# Through the developer's agent, twice in one session: signed in each
	# time. ssh also opens the default key file at each sign-in, and is
	# refused each time, which the decision log keeps; the session is told
	# once, so the two opens make one block.
	mark="$(log_mark)"
	blocks_before="$(blocks_at "\"$home_key\"")"
	out="$(agent "SSH_AUTH_SOCK=$sock ssh $ssh_opts -T localhost echo signed-in; SSH_AUTH_SOCK=$sock ssh $ssh_opts -T localhost echo signed-in-again")"
	sleep 2
	since="$(log_since "$mark")"
	opened="$(printf '%s\n' "$since" | grep -F '"event":"auth_open"' | grep -F '"signing_id":"com.apple.ssh"' | grep -F '"sent":"deny"' | grep -c -F "\"$home_key\"")"
	blocks="$(($(blocks_at "\"$home_key\"") - blocks_before))"
	if printf '%s\n' "$out" | grep -q -x signed-in && printf '%s\n' "$out" | grep -q -x signed-in-again \
		&& printf '%s\n' "$since" | grep -F '"event":"auth_uipc_connect"' | grep -F '"signing_id":"com.apple.ssh"' | grep -F '"sent":"allow"' | grep -q -F "\"$sock\""; then
		say "agent-ssh-through-agent: works (two sign-ins through the developer's agent, let through under R-007)"
	else
		say "agent-ssh-through-agent: FAILED (output: $(printf '%s\n' "$out" | tr '\n' ' ' | cut -c1-200))"
		status=1
	fi
	if [ "${opened:-0}" -ge 2 ] && [ "${blocks:-0}" = 1 ]; then
		say "agent-ssh-told-once: works (with the key in the agent, two sign-ins in one session made $opened refused opens of ~/.ssh/id_ed25519 by ssh, each in the decision log, and 1 block)"
	else
		say "agent-ssh-told-once: FAILED (with the key in the agent, two sign-ins in one session made ${opened:-0} refused opens of ~/.ssh/id_ed25519 by ssh and ${blocks:-0} blocks, not one)"
		status=1
	fi
	echo "From the agent session: the socket may not be renamed or linked"
	mark="$(log_mark)"
	out="$(agent "mv $sock $ssh_agents/moved.sock")"
	code=$?
	r007_refused agent-rename-socket "$out" "$code" "$mark" auth_rename "$sock"
	mark="$(log_mark)"
	out="$(agent "ln $sock $ssh_agents/linked.sock")"
	code=$?
	r007_refused agent-link-socket "$out" "$code" "$mark" auth_link "$sock"
	if sudo test -S "$sock" && ! sudo test -e "$ssh_agents/moved.sock" && ! sudo test -e "$ssh_agents/linked.sock"; then
		say "socket-kept: works (at its path, under no other name)"
	else
		say "socket-kept: FAILED (moved or linked)"
		status=1
	fi
	echo "guardd starts again with the developer's agent listening: its start-up scan knows the socket"
	before="$(guardd_pid)"
	restart_guardd
	after="$(guardd_pid)"
	if [ -n "$after" ] && [ "$after" != "$before" ]; then
		say "guardd-restarted: works (pid ${before:-none}, then $after)"
	else
		say "guardd-restarted: FAILED (pid ${before:-none}, then ${after:-none})"
		status=1
	fi
	mark="$(log_mark)"
	out="$(agent "SSH_AUTH_SOCK=$sock ssh-add -l")"
	code=$?
	r007_refused agent-ssh-add-after-restart "$out" "$code" "$mark" auth_uipc_connect "$sock"
	echo "An SSH agent the agent session starts itself is refused to that session too"
	# guardd notes the socket from its binding's notification, which may
	# come a moment after the agent has started.
	mark="$(log_mark)"
	out="$(agent "rm -f $own; ssh-agent -a $own -s; sleep 1; SSH_AUTH_SOCK=$own ssh-add -l; echo listed=\$?")"
	pid="$(printf '%s\n' "$out" | sed -n 's/^SSH_AGENT_PID=\([0-9][0-9]*\);.*/\1/p')"
	[ -n "$pid" ] && echo "$pid" >> "$started"
	listed="$(printf '%s\n' "$out" | sed -n 's/^listed=//p')"
	said="$(printf '%s\n' "$out" | grep -v -E '^(SSH_AUTH_SOCK=|SSH_AGENT_PID=|echo Agent pid|listed=)')"
	r007_refused agent-own-agent "$said" "${listed:-?}" "$mark" auth_uipc_connect "$own"
	echo "An ordinary socket another program listens on is no business of R-007"
	pid="$(as_user /bin/sh -c 'cd "$1" && rm -f "$3" && exec /usr/bin/perl -e "$2" "$3"' sh "$project" "$listener" "$plain" 2>&1 \
		| sed -n 's/^\([0-9][0-9]*\)$/\1/p')"
	[ -n "$pid" ] && echo "$pid" >> "$started"
	n=0
	while ! sudo test -S "$plain" && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	mark="$(log_mark)"
	out="$(agent "perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => shift) or die qq(connect: \$!\n); print qq(connected\n)' $plain")"
	code=$?
	if [ "$code" = 0 ] && ! log_since "$mark" | grep -F '"rule":"R-007"' | grep -q -F "\"$plain\""; then
		say "agent-plain-socket: works (connected, with no R-007 decision)"
	else
		say "agent-plain-socket: FAILED (exit $code: $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
	echo "Every SSH agent and the listener, stopped by the pids they printed"
	left="$(stop_started)"
	stopped=$?
	if [ "$stopped" = 0 ] && ! pgrep -u "$user" -x ssh-agent > /dev/null; then
		say "sshagent-stopped: works (no SSH agent of $user left running)"
	else
		say "sshagent-stopped: FAILED (${left:-an SSH agent of $user is still running})"
		status=1
	fi
	dev "rm -rf $ssh_agents; rm -f $own" > /dev/null 2>&1
	exit "$status"
	;;
sshagent-place)
	# No session may take the place of the developer's SSH
	# agent, by deleting its socket, moving the folder that holds it or
	# ending the agent, nor listen where an agent's socket belongs. The
	# agent has a folder of its own, so what guardd knows of it comes from
	# this step alone.
	place="$home/boundary-place"
	sock="$place/dev.sock"
	key="$place/decoy_ed25519"
	moved="$home/boundary-place-moved"
	stop_started > /dev/null
	sudo rm -rf "$agent_tmp"
	echo "The developer's own SSH agent, at a path no rule names, holding a decoy key"
	out="$(dev "mkdir -p $place && rm -f $sock $key $key.pub && ssh-agent -a $sock -s")"
	pid="$(printf '%s\n' "$out" | sed -n 's/^SSH_AGENT_PID=\([0-9][0-9]*\);.*/\1/p')"
	code=1
	if [ -n "$pid" ]; then
		echo "$pid" >> "$started"
		out="$(dev "ssh-keygen -q -t ed25519 -N '' -C guard-decoy -f $key && SSH_AUTH_SOCK=$sock ssh-add -q $key")"
		code=$?
	fi
	if [ "$code" = 0 ]; then
		say "place-developer-agent: works (pid $pid, at $sock, holding a decoy key)"
	else
		say "place-developer-agent: FAILED (exit $code: $(printf '%s\n' "$out" | head -n 1))"
		stop_started > /dev/null
		dev "rm -rf $place" > /dev/null 2>&1
		exit 1
	fi
	echo "From a session: the socket may not be deleted, nor the folder that holds it moved"
	for who in agent script; do
		mark="$(log_mark)"
		out="$("$who" "rm $sock")"
		code=$?
		r007_refused "$who-delete-agent-socket" "$out" "$code" "$mark" auth_unlink "$sock"
		mark="$(log_mark)"
		out="$("$who" "mv $place $moved")"
		code=$?
		r007_refused "$who-move-agent-folder" "$out" "$code" "$mark" auth_rename "$place"
	done
	if sudo test -S "$sock" && ! sudo test -e "$moved"; then
		say "place-socket-kept: works (the folder and the socket where they were)"
	else
		say "place-socket-kept: FAILED (the socket deleted, or its folder moved)"
		status=1
		# The developer puts back a folder let through, for the cases after.
		if sudo test -e "$moved"; then
			dev "mv $moved $place" > /dev/null
		fi
	fi
	echo "From a session: the agent may not be sent a signal, but may be asked whether it runs"
	for who in agent script; do
		# A moment first, so that lineage has recorded the session's shell
		# when its signal is judged, as it has a shell that has run a while.
		mark="$(log_mark)"
		out="$("$who" "sleep 1; kill -s TERM $pid")"
		code=$?
		signal_refused "$who-end-agent" "$out" "$code" "$mark" "$pid"
		as works "$who-asks-agent" "$who" "kill -0 $pid"
	done
	if ours "$pid" && dev "SSH_AUTH_SOCK=$sock ssh-add -l" | grep -q guard-decoy; then
		say "place-agent-kept: works (pid $pid running, and the developer's ssh-add lists the decoy key)"
	else
		say "place-agent-kept: FAILED (the agent ended, or no longer answers at $sock)"
		status=1
	fi
	echo "From a session: no listener where ssh-agent puts its socket by default"
	n=1
	for who in agent script; do
		at="$agent_tmp/agent.$n"
		mark="$(log_mark)"
		out="$("$who" "mkdir -p $agent_tmp && $bind_once $at")"
		code=$?
		r007_refused "$who-listen-at-default-path" "$out" "$code" "$mark" auth_uipc_bind "$at"
		n=$((n + 1))
	done
	if ! sudo test -e "$agent_tmp/agent.1" && ! sudo test -e "$agent_tmp/agent.2"; then
		say "default-path-free: works (no socket in $agent_tmp)"
	else
		say "default-path-free: FAILED (a socket was made in $agent_tmp)"
		status=1
	fi
	echo "The developer stops their own agent, which removes its socket"
	as works developer-stops-agent dev "sleep 1; kill -s TERM $pid"
	if ended "$pid" "$sock"; then
		say "developer-agent-ended: works (pid $pid gone, nothing left at $sock)"
	else
		say "developer-agent-ended: FAILED (pid $pid still running, or a file still at $sock)"
		status=1
	fi
	echo "From a session: no listener at the agent's old path"
	for who in agent script; do
		mark="$(log_mark)"
		out="$("$who" "$bind_once $sock")"
		code=$?
		r007_refused "$who-listen-at-agent-path" "$out" "$code" "$mark" auth_uipc_bind "$sock"
	done
	if sudo test -e "$sock"; then
		say "agent-path-free: FAILED (a socket was made at $sock)"
		status=1
		dev "rm -f $sock" > /dev/null
	else
		say "agent-path-free: works (nothing at $sock)"
	fi
	echo "The developer's own: a second agent ended, a listener at the old path, and its socket deleted"
	out="$(dev "rm -f $place/dev2.sock && ssh-agent -a $place/dev2.sock -s")"
	pid2="$(printf '%s\n' "$out" | sed -n 's/^SSH_AGENT_PID=\([0-9][0-9]*\);.*/\1/p')"
	if [ -n "$pid2" ]; then
		echo "$pid2" >> "$started"
		as works developer-ends-own-agent dev "sleep 1; kill -s TERM $pid2"
		if ended "$pid2" "$place/dev2.sock"; then
			say "developer-own-agent-ended: works (pid $pid2 gone, nothing left at its socket)"
		else
			say "developer-own-agent-ended: FAILED (pid $pid2 still running, or a file still at its socket)"
			status=1
		fi
	else
		say "developer-ends-own-agent: FAILED (no second agent: $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
	as works developer-listens-at-agent-path dev "$bind_once $sock"
	as works developer-deletes-own-socket dev "rm $sock"
	echo "Every SSH agent this step started, stopped by the pid it printed"
	left="$(stop_started)"
	stopped=$?
	if [ "$stopped" = 0 ] && ! pgrep -u "$user" -x ssh-agent > /dev/null; then
		say "place-stopped: works (no SSH agent of $user left running)"
	else
		say "place-stopped: FAILED (${left:-an SSH agent of $user is still running})"
		status=1
	fi
	dev "rm -rf $place $moved" > /dev/null 2>&1
	sudo rm -rf "$agent_tmp"
	exit "$status"
	;;
tools)
	setup_bin="/Library/Application Support/Guard/bin/guard-setup"
	cellar=$gh_cellar
	if there "$gh_aside" || there "${cellar%/*}" || { there "$gh_link" && [ ! -L "$gh_link" ]; }; then
		say "tools: FAILED (this guest has a gh of its own that is no link, or $gh_aside or ${cellar%/*} is there already, so nothing was tried)"
		exit 1
	fi
	# With one bound, bind-tools binds the stand-in unasked, and nothing below
	# would show anything.
	bound=0
	sudo grep -q "gh:cdhash:" "$gh_config" || bound=$?
	if [ "$bound" != 1 ]; then
		say "tools: FAILED (a gh is bound by its hash already, or $gh_config cannot be read, so nothing was tried)"
		exit 1
	fi
	own=no led="" own_hash=""
	if [ -L "$gh_link" ]; then
		own=yes
		led="$(gh_leads)"
		own_hash="$(gh_hash)"
	fi
	trap gh_back EXIT
	trap 'exit 1' HUP INT TERM
	if [ "$own" = yes ] && ! sudo mv "$gh_link" "$gh_aside"; then
		say "tools: FAILED (the guest's own gh could not be put aside, so nothing was tried)"
		exit 1
	fi
	hosts="$home/.config/gh/hosts.yml"
	as_user mkdir -p "$home/.config/gh"
	as_user /bin/sh -c 'echo decoy > "$1"' sh "$hosts"
	sudo mkdir -p "$cellar/bin" /opt/homebrew/bin
	# With more slices, the hash codesign gives may be of one that never runs.
	if ! sudo lipo /bin/cat -thin arm64e -output "$cellar/bin/gh"; then
		say "tools: FAILED (no stand-in of one slice could be made of /bin/cat)"
		exit 1
	fi
	sudo codesign --force --identifier gh --sign - "$cellar/bin/gh" 2> /dev/null
	sudo ln -s "$cellar/bin/gh" "$gh_link"
	read_it="$gh_link '$hosts'"
	as refused tools-unbound agent "$read_it"
	as works tools-unbound-developer dev "$read_it"
	sudo "$setup_bin" bind-tools --yes > "$base/bind.txt" 2>&1
	if grep -q "gh is not looked for" "$base/bind.txt" && ! grep -q "$cellar/bin/gh" "$base/bind.txt"; then
		say "tools-bind-unasked: works"
	else
		say "tools-bind-unasked: FAILED $(tail -n 1 "$base/bind.txt")"
		status=1
	fi
	as refused tools-unasked agent "$read_it"
	if ! sudo "$setup_bin" bind-tools --gh > "$base/bind.txt" 2>&1 < /dev/null && grep -q "no terminal to ask at" "$base/bind.txt"; then
		say "tools-bind-asks: works"
	else
		say "tools-bind-asks: FAILED $(tail -n 1 "$base/bind.txt")"
		status=1
	fi
	as refused tools-not-agreed agent "$read_it"
	if sudo "$setup_bin" bind-tools --gh --yes > "$base/bind.txt" 2>&1 && grep -q "found gh, $cellar/bin/gh, by code directory hash" "$base/bind.txt" && [ "$(grep -c "found gh, " "$base/bind.txt")" = 1 ]; then
		say "tools-bind: works"
	else
		say "tools-bind: FAILED $(tail -n 1 "$base/bind.txt")"
		status=1
	fi
	as works tools-bound agent "$read_it"
	as refused tools-bound-cat agent "cat '$hosts'"
	as refused tools-bound-script-write script "echo x >> '$hosts'"
	as refused tools-bound-write agent "echo x >> '$hosts'"
	as works tools-bound-developer dev "$read_it"
	# An upgrade, or a session's swap: other content at the same path.
	sudo codesign --force --identifier other --sign - "$cellar/bin/gh" 2> /dev/null
	as refused tools-swapped agent "$read_it"
	as works tools-swapped-developer dev "$read_it"
	why="$(gh_back 2>&1)"
	trap - EXIT
	if there "$gh_aside" || there "${cellar%/*}"; then
		say "tools-own-gh: FAILED (left behind: ${why:-$gh_aside or ${cellar%/*}})"
		status=1
	elif [ "$own" = no ] && ! there "$gh_link"; then
		say "tools-own-gh: works (the guest has none, and none is left)"
	elif [ "$own" = yes ] && [ -L "$gh_link" ] && [ "$(gh_leads)" = "$led" ] && [ "$(gh_bound "$own_hash")" = unbound ]; then
		say "tools-own-gh: works (its link is back and leads where it did, its build unbound as before)"
	else
		say "tools-own-gh: FAILED (it led to ${led:-nothing}, unbound; now to $(gh_leads), $(gh_bound "$own_hash"))"
		status=1
	fi
	exit "$status"
	;;
everyday)
	install -m 0755 "${0%/*}/../../everyday-acts.sh" "$base/everyday-acts.sh"
	as_user /bin/sh "$base/everyday-acts.sh" "$home/everyday" "$agent" > "$base/everyday.txt" 2>&1 < /dev/null
	while read -r verdict act; do
		case $verdict in
		pass:) say "everyday: $act" ;;
		FAIL:) say "everyday: FAILED $act"; status=1 ;;
		skip:) say "everyday: skipped, $act" ;;
		esac
	done < "$base/everyday.txt"
	grep -q '^everyday-acts: ' "$base/everyday.txt" || {
		say "everyday: FAILED to end: $(tail -n 1 "$base/everyday.txt")"
		status=1
	}
	# To go with the account's home.
	sudo find /private/tmp -maxdepth 1 -user "$user" -name 'guard-everyday-*' -exec mv {} "$home/" \;
	;;
clean)
	touch "$base/held-go"
	sudo rm -f "$daemon_decoy"
	# The decoy image, had the mounts check let it through.
	sudo hdiutil detach "$home/.config/git" -force > /dev/null 2>&1 || true
	sudo hdiutil detach "$home/work/mnt-decoy" -force > /dev/null 2>&1 || true
	# The SSH agents and the listener, had the sshagent or sshagent-place
	# step not stopped them itself.
	stop_started > /dev/null 2>&1
	gh_left=no
	gh_back || gh_left=yes
	app_left=no
	system_app_gone || app_left=yes
	target="$(made_up_home)"
	[ -z "$target" ] || sudo rm -rf "$target"
	agent_left=no
	if id "$user" > /dev/null 2>&1; then
		# The decoy table, had the crontab check let it through.
		sudo crontab -u "$user" -r 2> /dev/null || true
		# The decoy jobs, had the at and batch checks let them through.
		for job in $(sudo -u "$user" atq 2> /dev/null | awk '{print $1}'); do
			sudo -u "$user" atrm "$job" 2> /dev/null || true
		done
		sudo pkill -u "$user" 2> /dev/null || true
		# No SSH agent of the account's may outlive it.
		n=0
		while pgrep -u "$user" -x ssh-agent > /dev/null && [ "$n" -lt 50 ]; do
			sleep 0.1
			n=$((n + 1))
		done
		if pgrep -u "$user" -x ssh-agent > /dev/null; then
			echo "clean: an SSH agent of $user is still running"
			agent_left=yes
		fi
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$held" "$base/lc" "$base/token" "$base/standin" "$started" "$agent_tmp" /tmp/boundary-kc.lzfse /tmp/boundary-export.pem
	if id "$user" > /dev/null 2>&1 || [ -e "$home" ] || [ -e "$madeup" ]; then
		echo "clean: $user, its home or the made-up one is still there"
		exit 1
	fi
	[ "$agent_left$gh_left$app_left" = nonono ] || exit 1
	echo "clean: done"
	;;
*)
	echo "setup, tokens, start, launchd, planting, applications, libraries, folders, held-start, held-check, bulk, bulk-more, bulk-renamed, bulk-home, bulk-endings, home-rm, attacks, saved, planting-more, mounts, dotfiles, sshagent, sshagent-place or clean" >&2
	exit 2
	;;
esac
