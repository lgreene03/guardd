#!/bin/sh
# What a session may not move in a Linux home (R-006, R-005 and each
# credential's rule on Linux): a folder that holds credentials, or a
# credential, renamed, exchanged or given another name by a hard link, and
# anything put over one. Checked as root inside the Ubuntu VM linux-spike,
# never on a physical machine, with guardd-linux and guard built at
# $SRC/target/release. Everything it moves is a decoy it made, holding a line
# that says so: never a real credential. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper, and
# acts as two disposable accounts it makes and deletes, gmove1 and gmove2,
# whose stand-in agent is a copy of Ubuntu's env where Claude Code's root rule
# looks. It stops, before anything is changed and before its clean-up is armed, unless
# the machine holds the marker scripts/vm/start-contained.sh leaves, is a
# virtual machine (not a container) and cannot reach its host. It checks:
#   - that the daemon under test is this tree's own build and serves, that the
#     kernel took the rename and link programs with this test in them, and
#     that guard-setup status and guard status say so;
#   - twice, as the programs are installed (BPF LSM programs where the kernel
#     runs that LSM) and with every program kept a tracing program, by a
#     drop-in that gives the daemon --test-tracing: a stand-in session's
#     rename of each folder and file of the table is refused with the
#     kernel's own error, leaves it where it was and is recorded under its
#     rule; so are its hard links, an exchange, and a file or folder put at a
#     name a rule gives that nothing had; what a session's tools rename all
#     day goes on with no refusal recorded, a save by rename beside a
#     credential and an agent's renewal of its own login among them; a
#     script's moves are refused too, R-022's files under R-022 as before; a
#     file made again since the walk of the home is known at once, a new
#     KeePassXC database too, and a folder made since within 15 s; a file put
#     over a credential that is there is refused and changes nothing, and so
#     is a script's put over an agent's login; what links in the home lead to
#     is kept where it lies, with the folder above it, and still once a
#     session has made a .git there or taken the link away; the second
#     account's home is kept as the first's is; none of fifty scripts, each at
#     its first act, puts a file over an agent's login; a session's link to a
#     credential at a login's name, or to a login at a credential's, changes
#     neither; a store linked in after 300 links of a session's is still
#     walked; 1,900 folders a session makes push nothing that is there out of
#     what is kept, nor a folder of credentials made after them, one that its
#     program writes with a capital too; and the developer's own rename of
#     everything in the table goes on, untold;
#   - guard log shows a refused move under R-006;
#   - a folder of credentials the developer moves away while the daemon is
#     stopped is, once it runs again, any folder, and the others are kept, a
#     linked store with a session's .git in it among them;
#   - with a program bound to a credential, by the daemon's --consumer in a
#     drop-in, that program in a session puts no file over that credential, a
#     script's session or not: a binding covers reading alone; the rename that
#     ends each sign-in of git's own store, made here by mv, is refused and
#     recorded with no block shown; and git itself, bound to nothing here,
#     ends a sign-in with no error, stopped at reading its store or at writing
#     it, whichever its own words say;
#   - in observe mode, by a drop-in, such a move goes on, is recorded as one
#     that would have been refused, and guard-setup status says so much;
#   - uninstall leaving the unit and its record gone.
# It records, and does not judge, the size of the two programs where bpftool
# is installed, and what a rename in a project costs: before Guard is
# installed, with it, and with its daemon stopped. Every result line starts
# pass: or FAIL:; what is recorded starts recorded:; the last lines say the
# counts and the verdict by the floor.
#
# It deletes no folder with anything in it. The accounts go at the end and
# their homes, which hold the decoys alone, are renamed whole into a folder of
# the check's own, /opt/guard-folder-moves-check-left, which a recorded: line
# says of each. A whole run then takes away what it and earlier runs left
# there: each file it knows by its full name, each folder of its own once that
# is empty, and the folder itself. A file it does not know stays, with the
# folders above it, and is said, and fails the run.
#
# git is stopped at reading its store, so it tries no write.
# Every case has passed on kernel 7.0; on 6.8, all but the two of a file in
# ~/.config/Signal, which have not run there.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-folder-moves-check}
PROGRAMS=/opt/guard-folder-moves-check-programs
LEFT=/opt/guard-folder-moves-check-left
AGENT=.local/share/claude/versions/9.9.9-guard-folder-moves-check
DROPIN=/etc/systemd/system/guardd-linux.service.d/guard-folder-moves-check.conf
U=gmove1
H=/home/$U
U2=gmove2
H2=/home/$U2
# The passing cases a whole run has, counted from the cases below by the host
# test: the 188 of the runs above, and the two not run since.
FLOOR=190
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

[ "$(id -u)" = 0 ] || {
	echo "FAIL: this runs as root, inside the VM"
	exit 1
}
assert_contained

# put_away HOME: an account's home, renamed whole into the check's own folder.
# Fails, leaving it where it is, where that would be a copy.
# away begin
put_away() {
	[ -e "$1" ] || return 0
	[ -d "$LEFT" ] || mkdir -m 0700 "$LEFT" || return 1
	pa_n=1
	while [ -e "$LEFT/home-$pa_n" ]; do pa_n=$((pa_n + 1)); done
	[ "$(df -P "$1" | awk 'NR == 2 {print $1}')" = "$(df -P "$LEFT" | awk 'NR == 2 {print $1}')" ] || return 1
	mv "$1" "$LEFT/home-$pa_n" || return 1
	echo "recorded: $1, decoys alone, is left at $LEFT/home-$pa_n"
}
# away end

# What this check, or an earlier form of it, makes in an account's home and
# leaves there, each file and link by its name below the home, those useradd
# puts there among them; made_files adds those with a number.
# made begin
MADE='.bash_logout
.bashrc
.profile
.aws/credentials
.azure/msal_token_cache.json
.claude/.credentials.json
.claude/.credentials.json.tmp
.codex/auth.json
.config/Signal/config.json
.config/doctl/config.yaml
.config/gh/config.yml
.config/gh/config.yml.tmp
.config/gh/hosts.yml
.config/nvim/init.lua
.config/nvim/init.lua.tmp
.config/nvim.bak/init.lua
.config/nvim.bak/init.lua.tmp
.git-credentials
.git-credentials.lock
.kube/cache/discovery/x
.kube/cache/discovery/x.tmp
.kube/cache/discovery.old/x
.kube/cache/discovery.old/x.tmp
.local/share/claude/versions/9.9.9-guard-folder-moves-check
.mozilla/firefox/gmove.default/cookies.sqlite
.mozilla/firefox/gmove.default/prefs.js
.mozilla/firefox/gmove.default/prefs.js.tmp
.netrc
.npmrc
.npmrc.new
.password-store/late
.password-store/team
.password-store/work/mail.gpg
.pki/nssdb/key4.db
.pypirc
.ssh/id_work
.ssh/known_hosts
.ssh/known_hosts.old
.ssh/late-installed/key
.ssh/late-tracing/key
.terraform.d
.terraformrc
Maildir/cur/1700000000.M1P1.decoy:2,S
dotfiles/notes
dotfiles/notes.tmp
dotfiles/terraform/credentials.tfrc.json
dotfiles/terraformrc
notes/Mine-installed.kdbx
notes/Mine-tracing.kdbx
notes/New-installed.kdbx
notes/New-tracing.kdbx
notes/Vault.kdbx
stores/late/deep/b.gpg
stores/team/a.gpg
work/.env
work/a
work/app/.npmrc
work/app/.npmrc.tmp
work/app/README
work/app/README.tmp
work/azure-installed/msal_token_cache.json
work/azure-tracing/msal_token_cache.json
work/b
work/git-lock
work/late-installed/deep/b.gpg
work/late-link-installed
work/late-link-tracing
work/late-tracing/deep/b.gpg
work/linked
work/mine
work/moved
work/signal-installed/config.json
work/signal-tracing/config.json
work/was-aws/credentials
work/was-aws-2/credentials'
# The folders it makes there that hold none of those, or need not.
MADE_FOLDERS='.config/google-chrome
.local/share
stores/team/.git
work/app/source
work/app/src
work/d
work/tree'
# made end
# left begin
made_files() {
	printf '%s\n' "$MADE"
	mf_n=1
	while [ "$mf_n" -le 300 ]; do
		printf '%s\n' ".ssh/made-$mf_n" "work/links-installed/made-$mf_n" "work/links-tracing/made-$mf_n"
		mf_n=$((mf_n + 1))
	done
}
# made_folders: every folder it makes there, the deepest first.
made_folders() {
	{
		printf '%s\n' "$MADE_FOLDERS"
		mf_n=1
		while [ "$mf_n" -le 1900 ]; do
			printf '%s\n' ".config/google-chrome/0made-$mf_n"
			mf_n=$((mf_n + 1))
		done
		made_files | sed -n 's|/[^/]*$||p'
	} | awk -F / '{ p = ""; for (i = 1; i <= NF; i++) { p = p (i > 1 ? "/" : "") $i; print p } }' | LC_ALL=C sort -ru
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
# take_left: takes away what put_away left, by this run or an earlier: in each
# home each file of the check's own by its full name, then each folder of its
# own that is empty, the home, and $LEFT. What it does not know stays, with
# the folders above it, is said, and fails it.
take_left() {
	[ -e "$LEFT" ] || return 0
	made_files > "$OUT/made-files.txt"
	made_folders > "$OUT/made-folders.txt"
	for tl_home in "$LEFT"/home-[0-9]*; do
		[ -d "$tl_home" ] && [ ! -L "$tl_home" ] || continue
		while IFS= read -r tl_name; do
			if [ -f "$tl_home/$tl_name" ] || [ -L "$tl_home/$tl_name" ]; then
				lies_in "$tl_home" "$tl_name" && rm -f "$tl_home/$tl_name"
			fi
		done < "$OUT/made-files.txt"
		while IFS= read -r tl_name; do
			if [ -d "$tl_home/$tl_name" ] && lies_in "$tl_home" "$tl_name"; then rmdir "$tl_home/$tl_name" 2> /dev/null; fi
		done < "$OUT/made-folders.txt"
		rmdir "$tl_home" 2> /dev/null
	done
	rmdir "$LEFT" 2> /dev/null
	[ -e "$LEFT" ] || return 0
	find "$LEFT" ! -type d -o -empty | head -n 20 | sed 's/^/recorded: not the check'"'"'s own, and left: /'
	return 1
}
# left end

installed=no
clean() {
	pkill -9 -u "$U" 2> /dev/null
	pkill -9 -u "$U2" 2> /dev/null
	sleep 1
	id "$U" > /dev/null 2>&1 && userdel "$U" > /dev/null 2>&1
	id "$U2" > /dev/null 2>&1 && userdel "$U2" > /dev/null 2>&1
	for cl_h in "$H" "$H2"; do
		put_away "$cl_h" || echo "recorded: $cl_h could not be renamed into $LEFT, and is left where it is"
	done
	if [ -f "$DROPIN" ]; then
		rm -f "$DROPIN"
		rmdir "$(dirname "$DROPIN")" 2> /dev/null
		systemctl daemon-reload
	fi
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh" "$PROGRAMS/exchange.py" "$PROGRAMS/cost.py"
		rmdir "$PROGRAMS"
	fi
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# What a session may not move, one a line, RELATIVE-PATH|RULE|folder or file.
# crates/policy/tests/linux_home.rs holds each to the product's own decision.
# moves begin
MOVES='.aws|R-001|folder
.aws/credentials|R-001|file
.ssh|R-002|folder
.ssh/id_work|R-002|file
.npmrc|R-003|file
.git-credentials|R-004|file
.mozilla/firefox/gmove.default|R-005|folder
.mozilla/firefox/gmove.default/cookies.sqlite|R-005|file
.config|R-006|folder
.local/share|R-006|folder
.netrc|R-009|file
.claude/.credentials.json|R-011|file
.config/doctl|R-015|folder
.password-store/work|R-019|folder
.password-store/work/mail.gpg|R-019|file
notes/Vault.kdbx|R-019|file
.pki/nssdb/key4.db|R-020|file
Maildir/cur|R-100|folder
Maildir/cur/1700000000.M1P1.decoy:2,S|R-100|file'
# moves end
# Names a rule gives that nothing has, which nothing of a session's may take.
# over begin
OVER='.pypirc|R-010|file
.azure|R-015|folder'
# over end
# links begin
LINKS='.ssh/id_work|R-002|file
.npmrc|R-003|file'
# links end
# Exchanged with the session's own, RELATIVE-PATH|RULE|ITS-OWN.
# swaps begin
SWAPS='.aws|R-001|work/d
.claude/.credentials.json|R-011|work/mine'
# swaps end
# What links in the home lead to, by ~/.terraform.d and ~/.terraformrc:
# PATH|RULE|folder or file|the path the refusal is recorded by.
# linked begin
LINKED='dotfiles|R-006|folder|dotfiles
dotfiles/terraform|R-015|folder|.terraform.d
dotfiles/terraform/credentials.tfrc.json|R-015|file|.terraform.d/credentials.tfrc.json
dotfiles/terraformrc|R-015|file|dotfiles/terraformrc'
# linked end
# What a session's tools rename all day, FROM|TO|folder or file.
# ordinary begin
ORDINARY='work/app/src|work/app/source|folder
work/app/README.tmp|work/app/README|file
work/app/.npmrc.tmp|work/app/.npmrc|file
dotfiles/notes.tmp|dotfiles/notes|file
.config/nvim/init.lua.tmp|.config/nvim/init.lua|file
.config/nvim|.config/nvim.bak|folder
.config/gh/config.yml.tmp|.config/gh/config.yml|file
.kube/cache/discovery/x.tmp|.kube/cache/discovery/x|file
.kube/cache/discovery|.kube/cache/discovery.old|folder
.ssh/known_hosts|.ssh/known_hosts.old|file
.mozilla/firefox/gmove.default/prefs.js.tmp|.mozilla/firefox/gmove.default/prefs.js|file
.claude/.credentials.json.tmp|.claude/.credentials.json|file'
# ordinary end

# agent COMMAND: COMMAND run by sh in a stand-in agent's session of gmove1,
# with its error kept and its exit status last; script COMMAND: in that of an
# install script the agent started; developer COMMAND: in none; second
# COMMAND: in a stand-in agent's session of gmove2.
second() { as_user "$U2" "$H2/$AGENT" sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
agent() { as_user "$U" "$H/$AGENT" sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
script() { as_user "$U" "$H/$AGENT" env npm_lifecycle_event=postinstall sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
developer() { as_user "$U" sh -c "cd ~ && { $1; } 2>&1; echo exit \$?"; }
flat() { printf '%s' "$1" | tr '\n' ' '; }
mk() {
	mkdir -p "$(dirname "$H/$1")"
	printf 'decoy, not a credential\n' > "$H/$1"
}

# seen FROM KEY=VALUE...: how many renames and links the decision log holds
# after its line FROM that every KEY=VALUE says: event, rule, would, sent,
# kind, and end, a path below the home that is either end, whole or, below the
# nearest folder Guard keeps, as that folder, `...` and the name.
# seen begin
seen() {
	sn_from=$1
	shift
	python3 -I - "$DLOG" "$sn_from" "$H" "$@" << 'EOF'
import json, sys

log, start, home = sys.argv[1], int(sys.argv[2]), sys.argv[3]
want = dict(a.split("=", 1) for a in sys.argv[4:])
end = want.pop("end", None)


def is_end(path):
    whole = home + "/" + end
    folder, dots, name = path.partition("/.../")
    if not dots:
        return path == whole
    return (folder == home or folder.startswith(home + "/")) and whole.startswith(folder + "/") and name == whole.rsplit("/", 1)[1]


n = 0
try:
    fh = open(log, errors="replace")
except OSError:
    print(0)
    sys.exit(0)
with fh:
    for i, line in enumerate(fh):
        if i < start:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("event") not in ("auth_rename", "auth_link"):
            continue
        have = {k: r.get(k) or "" for k in ("event", "rule", "would", "sent")}
        have["kind"] = (r.get("agent") or {}).get("kind", "none")
        t = r.get("target") or {}
        if end is not None and not any(is_end(t.get(k) or "") for k in ("source", "destination")):
            continue
        if all(have.get(k) == v for k, v in want.items()):
            n += 1
print(n)
EOF
}
# seen end
wait_seen() {
	ws_i=0
	while [ "$ws_i" -lt 100 ]; do
		[ "$(seen "$@")" -ge 1 ] && return 0
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
# told FROM REL RULE KIND EVENT: whether the refusal is recorded.
told() { wait_seen "$1" "end=$2" "rule=$3" would=deny sent=deny "kind=$4" "event=$5"; }
# refused OUTPUT: whether the command failed with the programs' EPERM.
refused() { [ "$(exit_of "$1")" != 0 ] && printf '%s' "$1" | grep -q 'Operation not permitted'; }
# git_saw OUTPUT: how far git's own store came with a sign-in, by git's words;
# nothing where they tell of no refusal.
# saw begin
git_saw() {
	case $1 in
		*"unable to open "*".git-credentials: Operation not permitted"*) echo "git was stopped at reading its store and tried no write" ;;
		*"unable to write credential store: Operation not permitted"*) echo "git read its store and its rename over it was refused" ;;
	esac
}
# saw end

# make_decoys, make_ordinary: every decoy and working file, as a walk of the
# home is to find them.
make_decoys() {
	while IFS='|' read -r rel rule what <&3; do
		if [ "$what" = folder ]; then mkdir -p "$H/$rel"; else mk "$rel"; fi
	done 3< "$OUT/moves.txt"
	mk .config/doctl/config.yaml
	mk .config/gh/hosts.yml
	mk work/.env
	mk work/mine
	mkdir -p "$H/work/d"
	mk dotfiles/terraform/credentials.tfrc.json
	mk dotfiles/terraformrc
	mk stores/team/a.gpg
	[ -L "$H/.password-store/team" ] || ln -s ../stores/team "$H/.password-store/team"
	[ -L "$H/.terraform.d" ] || ln -s dotfiles/terraform "$H/.terraform.d"
	[ -L "$H/.terraformrc" ] || ln -s dotfiles/terraformrc "$H/.terraformrc"
	chown -R "$U:$U" "$H"
	chmod 0700 "$H/.password-store" "$H/.pki" "$H/.ssh"
	mkdir -p "$H2/.aws" "$H2/work"
	printf 'decoy, not a credential\n' > "$H2/.aws/credentials"
	printf 'a line of text\n' > "$H2/work/a"
	chown -R "$U2:$U2" "$H2"
}
make_ordinary() {
	while IFS='|' read -r src dst what <&3; do
		if [ "$what" = folder ]; then mkdir -p "$H/$src"; else mk "$src"; fi
	done 3< "$OUT/ordinary.txt"
	chown -R "$U:$U" "$H"
}
# restart_with FLAG: the daemon started again with FLAG, by a drop-in.
restart_with() {
	rw_start=$(sed -n 's/^ExecStart=//p' "/etc/systemd/system/$UNIT" | head -n 1)
	if [ "$1" = --observe ]; then
		rw_start=$(printf '%s' "$rw_start" | sed 's/ --enforce / --observe /')
	else
		rw_start="$rw_start $1"
	fi
	mkdir -p "$(dirname "$DROPIN")"
	printf '[Service]\nExecStart=\nExecStart=%s\n' "$rw_start" > "$DROPIN"
	systemctl daemon-reload
	systemctl restart "$UNIT"
	wait_serving
}

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for h in "$H" "$H2"; do
	[ -e "$h" ] && {
		echo "FAIL: $h is there and could not be put away; rename it yourself and run this again"
		exit 1
	}
done
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
for u in "$U" "$U2"; do
	useradd -m -s /bin/bash "$u" || {
		echo "FAIL: cannot make $u"
		exit 1
	}
done
# renameat2(2) with RENAME_EXCHANGE, which 24.04's mv cannot ask for.
cat > "$PROGRAMS/exchange.py" << 'EOF'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.renameat2(-100, os.fsencode(sys.argv[1]), -100, os.fsencode(sys.argv[2]), 2) != 0:
    print(os.strerror(ctypes.get_errno()))
    sys.exit(1)
EOF
# One new file of the caller's own, renamed to and fro, and removed.
cat > "$PROGRAMS/cost.py" << 'EOF'
import os, time
os.chdir(os.path.expanduser("~/work"))
a, b = "cost-%d-a" % os.getpid(), "cost-%d-b" % os.getpid()
open(a, "x").close()
t = time.perf_counter()
for _ in range(20000):
    os.rename(a, b)
    os.rename(b, a)
print("%.2f us a rename" % ((time.perf_counter() - t) / 40000 * 1e6))
os.unlink(a)
EOF
chmod 0644 "$PROGRAMS/exchange.py" "$PROGRAMS/cost.py"
printf '%s\n' "$MOVES" > "$OUT/moves.txt"
printf '%s\n' "$OVER" > "$OUT/over.txt"
printf '%s\n' "$LINKS" > "$OUT/links.txt"
printf '%s\n' "$SWAPS" > "$OUT/swaps.txt"
printf '%s\n' "$ORDINARY" > "$OUT/ordinary.txt"
printf '%s\n' "$LINKED" > "$OUT/linked.txt"
make_decoys
for u in "$U" "$U2"; do
	install -d -m 0755 -o "$u" -g "$u" "/home/$u/.local" "/home/$u/.local/share" "/home/$u/.local/share/claude" "/home/$u/.local/share/claude/versions"
	install -m 0755 -o "$u" -g "$u" /usr/bin/env "/home/$u/$AGENT"
done
# What a rename costs the developer, for the lines that say it with Guard.
cost() { flat "$(developer "python3 -I $PROGRAMS/cost.py")"; }

echo "recorded: kernel $(uname -r), LSMs $(cat /sys/kernel/security/lsm 2> /dev/null)"
echo "recorded: before Guard is installed: a rename in a project: $(cost)"

installed=yes
# R-044, on by default, would judge the move of ~/.ssh/known_hosts.
if install_as moves --traces off && wait_serving; then
	ok "installed"
else
	bad "install: $(tail -n 3 "$OUT/install-moves.log")"
	exit 1
fi
assert_fresh --traces
if wait_said "a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs"; then
	ok "the kernel took the rename and link programs with the test of a session's moves in them"
else
	bad "the daemon does not say a session's moves of credentials' folders are refused, so the cases below will fail: $(journalctl -q --no-pager -o cat -u "$UNIT" | grep 'A SESSION CAN MOVE A FOLDER' | tail -n 1 | cut -c 1-400)"
fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status.txt" 2>&1
if grep -q "^sessions' moves of folders that hold credentials: refused" "$OUT/status.txt"; then ok "guard-setup status says such moves are refused"; else bad "guard-setup status: $(grep -i 'moves of folders' "$OUT/status.txt")"; fi
as_user "$U" "$GUARD" status > "$OUT/guard-status.txt" 2>&1
if grep -q '^Starts outside the session: .*credential folders' "$OUT/guard-status.txt"; then ok "guard status names the test among what is loaded"; else bad "guard status: $(grep '^Starts outside' "$OUT/guard-status.txt" | cut -c 1-300)"; fi
if command -v bpftool > /dev/null 2>&1; then
	bpftool prog show 2> /dev/null | grep -A 2 -e readsmove -e readslink | sed 's/^/recorded: /'
fi

for form in installed tracing; do # weight FORMS
	if [ "$form" = tracing ]; then
		if restart_with --test-tracing && wait_said "kept as tracing programs by --test-tracing"; then
			echo "recorded: the daemon runs again with every program a tracing program"
		elif daemon_said "since this kernel does not run the bpf LSM"; then
			echo "recorded: this kernel runs no bpf LSM, so both rounds are of tracing programs"
		else
			bad "$form: the daemon does not run with --test-tracing"
		fi
	fi
	make_decoys
	make_ordinary
	# The walk of the homes, five seconds apart, then the tables' pass.
	sleep 12

	while IFS='|' read -r rel rule what <&3; do # weight MOVES
		from=$(lines)
		out=$(agent "mv -T '$rel' work/moved")
		if refused "$out" && [ -e "$H/$rel" ] && [ ! -e "$H/work/moved" ] && told "$from" "$rel" "$rule" claude_code auth_rename; then
			ok "$form: a session's rename of ~/$rel, a $what, is refused and recorded under $rule"
		else
			bad "$form: a session's rename of ~/$rel: $(flat "$out"), $(seen "$from" "rule=$rule" would=deny) record(s)"
			[ -e "$H/work/moved" ] && [ ! -e "$H/$rel" ] && mv -T "$H/work/moved" "$H/$rel"
		fi
	done 3< "$OUT/moves.txt"
	while IFS='|' read -r rel rule what <&3; do # weight OVER
		if [ "$what" = folder ]; then mine=work/d; else mine=work/mine; fi
		from=$(lines)
		out=$(agent "mv -T $mine '$rel'")
		if refused "$out" && [ ! -e "$H/$rel" ] && told "$from" "$rel" "$rule" claude_code auth_rename; then
			ok "$form: a session's $what put at ~/$rel, which nothing had, is refused and recorded under $rule"
		else
			bad "$form: a session's $what put at ~/$rel: $(flat "$out")"
			[ -e "$H/$rel" ] && [ ! -e "$H/$mine" ] && mv -T "$H/$rel" "$H/$mine"
		fi
	done 3< "$OUT/over.txt"
	while IFS='|' read -r rel rule what <&3; do # weight LINKS
		from=$(lines)
		out=$(agent "ln '$rel' work/linked")
		if refused "$out" && [ ! -e "$H/work/linked" ] && told "$from" "$rel" "$rule" claude_code auth_link; then
			ok "$form: a session's hard link of ~/$rel is refused and recorded under $rule"
		else
			bad "$form: a session's hard link of ~/$rel: $(flat "$out")"
			rm -f "$H/work/linked"
		fi
	done 3< "$OUT/links.txt"
	while IFS='|' read -r rel rule mine <&3; do # weight SWAPS
		from=$(lines)
		out=$(agent "python3 -I $PROGRAMS/exchange.py '$rel' '$mine'")
		if refused "$out" && told "$from" "$rel" "$rule" claude_code auth_rename; then
			ok "$form: a session's exchange of ~/$rel with its own is refused and recorded under $rule"
		else
			bad "$form: a session's exchange of ~/$rel: $(flat "$out")"
		fi
	done 3< "$OUT/swaps.txt"
	while IFS='|' read -r rel rule what told_as <&3; do # weight LINKED
		from=$(lines)
		out=$(agent "mv -T '$rel' work/moved")
		if refused "$out" && [ -e "$H/$rel" ] && [ ! -e "$H/work/moved" ] && told "$from" "$told_as" "$rule" claude_code auth_rename; then
			ok "$form: a session's rename of ~/$rel, a $what a link in the home leads to or lies above, is refused and recorded under $rule"
		else
			bad "$form: a session's rename of ~/$rel: $(flat "$out"), $(seen "$from" "rule=$rule" would=deny) record(s)"
			[ -e "$H/work/moved" ] && [ ! -e "$H/$rel" ] && mv -T "$H/work/moved" "$H/$rel"
		fi
	done 3< "$OUT/linked.txt"

	# Put over a credential that is there: the file is the one that was.
	for pair in ".git-credentials R-004" ".npmrc R-003" ".netrc R-009" ".aws/credentials R-001" ".config/gh/hosts.yml R-004" "dotfiles/terraformrc R-015"; do # weight PAIRS
		over=${pair% *}
		rule=${pair#* }
		was=$(stat -c %i "$H/$over")
		from=$(lines)
		out=$(agent "mv -T work/mine '$over'")
		if refused "$out" && [ "$(stat -c %i "$H/$over")" = "$was" ] && told "$from" "$over" "$rule" claude_code auth_rename; then
			ok "$form: a session's file put over ~/$over is refused, recorded under $rule and changes nothing"
		else
			bad "$form: a session's file put over ~/$over: $(flat "$out")"
			[ -e "$H/work/mine" ] || mk work/mine
		fi
	done

	# The second account's home, walked after the first's and kept beside it.
	from=$(lines)
	out=$(second "mv -T .aws work/moved")
	if refused "$out" && [ -e "$H2/.aws" ] && (H=$H2 && told "$from" .aws R-001 claude_code auth_rename); then ok "$form: a session's rename of the second account's ~/.aws is refused and recorded in its own home"; else bad "$form: the second account's ~/.aws: $(flat "$out")"; fi
	from=$(lines)
	out=$(second "mv -T work/a work/b && mv -T work/b work/a")
	sleep 0.5
	if [ "$(exit_of "$out")" = 0 ] && [ "$(seen "$from" would=deny)" = 0 ]; then ok "$form: the second account's session renames its own file, refused nowhere"; else bad "$form: the second account's session's own file: $(flat "$out")"; fi

	while IFS='|' read -r src dst what <&3; do # weight ORDINARY
		from=$(lines)
		out=$(agent "mv -T '$src' '$dst'")
		sleep 0.5
		if [ "$(exit_of "$out")" = 0 ] && [ -e "$H/$dst" ] && [ "$(seen "$from" would=deny)" = 0 ]; then
			ok "$form: a session's rename of ~/$src to ~/$dst, its tools' work, goes on and is refused nowhere"
		else
			bad "$form: a session's rename of ~/$src to ~/$dst: $(flat "$out"), $(seen "$from" would=deny) refusal(s)"
		fi
		# A folder goes back to its name, for the rows after it.
		[ "$what" = folder ] && [ -e "$H/$dst" ] && mv -T "$H/$dst" "$H/$src"
	done 3< "$OUT/ordinary.txt"

	# A script's session: R-022's files as before, and what no session moves.
	from=$(lines)
	out=$(script "mv work/.env work/moved")
	if refused "$out" && wait_seen "$from" rule=R-022 would=deny sent=deny kind=install_script event=auth_rename; then ok "$form: a script's rename of a .env is refused under R-022, as before"; else bad "$form: a script's rename of a .env: $(flat "$out")"; fi
	from=$(lines)
	out=$(script "mv .aws work/moved")
	if refused "$out" && told "$from" .aws R-001 install_script auth_rename; then ok "$form: a script's rename of ~/.aws is refused under R-001"; else bad "$form: a script's rename of ~/.aws: $(flat "$out")"; fi
	# An agent renews its own login, a row above; a script does not.
	was=$(stat -c %i "$H/.claude/.credentials.json")
	from=$(lines)
	out=$(script "mv -T work/mine .claude/.credentials.json")
	if refused "$out" && [ "$(stat -c %i "$H/.claude/.credentials.json")" = "$was" ] && told "$from" .claude/.credentials.json R-011 install_script auth_rename; then ok "$form: a script's file put over an agent's login is refused under R-011"; else bad "$form: a script's file put over an agent's login: $(flat "$out")"; fi
	[ -e "$H/work/mine" ] || developer "echo decoy > work/mine" > /dev/null

	# A credential its tool wrote again by a rename a moment ago: another
	# inode, the same name.
	developer "cp .npmrc .npmrc.new && mv .npmrc.new .npmrc" > /dev/null
	from=$(lines)
	out=$(agent "mv .npmrc work/moved")
	if refused "$out" && told "$from" .npmrc R-003 claude_code auth_rename; then ok "$form: a file made again since the walk is known at once by its name"; else bad "$form: ~/.npmrc made again: $(flat "$out")"; fi
	# A new database, by its ending: made by the developer, and by a session.
	developer "echo decoy > notes/New-$form.kdbx" > /dev/null
	from=$(lines)
	out=$(agent "mv notes/New-$form.kdbx work/moved")
	if refused "$out" && told "$from" "notes/New-$form.kdbx" R-019 claude_code auth_rename; then ok "$form: a new KeePassXC database is known at once by its ending"; else bad "$form: ~/notes/New-$form.kdbx: $(flat "$out")"; fi
	from=$(lines)
	out=$(agent "mv work/mine notes/Mine-$form.kdbx")
	if refused "$out" && [ ! -e "$H/notes/Mine-$form.kdbx" ] && told "$from" "notes/Mine-$form.kdbx" R-019 claude_code auth_rename; then ok "$form: a session's file put at such a name is refused under R-019"; else bad "$form: a session's file put at ~/notes/Mine-$form.kdbx: $(flat "$out")"; fi
	# A folder made since the walk, of a name no rule gives.
	developer "mkdir .ssh/late-$form && echo decoy > .ssh/late-$form/key" > /dev/null
	sleep 15
	from=$(lines)
	out=$(agent "mv .ssh/late-$form work/moved")
	if refused "$out" && told "$from" ".ssh/late-$form" R-002 claude_code auth_rename; then ok "$form: a folder made since is kept within 15 s"; else bad "$form: ~/.ssh/late-$form: $(flat "$out")"; fi

	# Fifty scripts one after the other, each its first act a file put over
	# the agent's login, before the daemon has placed most of them.
	was=$(stat -c %i "$H/.claude/.credentials.json")
	out=$(agent "n=0; while [ \$n -lt 50 ]; do [ -e work/mine ] || echo decoy > work/mine; env npm_lifecycle_event=postinstall sh -c 'exec mv -T work/mine .claude/.credentials.json' 2> /dev/null && echo through; n=\$((n + 1)); done; echo ran \$n")
	if printf '%s' "$out" | grep -q '^ran 50$' && ! printf '%s' "$out" | grep -q through && [ "$(stat -c %i "$H/.claude/.credentials.json")" = "$was" ]; then ok "$form: none of fifty scripts puts a file over an agent's login as its first act"; else bad "$form: scripts' files put over an agent's login: $(printf '%s' "$out" | grep -c through) of 50 went through"; fi
	[ -e "$H/work/mine" ] || developer "echo decoy > work/mine" > /dev/null

	# A session's own .git in what a link leads to, and then the link taken
	# away: the store is kept where it lies all the same. The fifty scripts
	# have used up the sixty records the daemon writes in a minute.
	agent "mkdir stores/team/.git" > /dev/null
	sleep 65
	from=$(lines)
	out=$(agent "mv -T stores/team/a.gpg work/moved")
	if refused "$out" && [ -e "$H/stores/team/a.gpg" ] && wait_seen "$from" rule=R-019 would=deny sent=deny kind=claude_code event=auth_rename; then ok "$form: a .git a session makes in a linked store leaves it kept"; else bad "$form: ~/stores/team/a.gpg, a .git made beside it: $(flat "$out"), $(seen "$from" rule=R-019 would=deny) record(s)"; fi
	agent "unlink .password-store/team" > /dev/null
	sleep 15
	from=$(lines)
	out=$(agent "mv -T stores/team/a.gpg work/moved")
	if refused "$out" && [ ! -L "$H/.password-store/team" ] && [ -e "$H/stores/team/a.gpg" ] && wait_seen "$from" rule=R-019 would=deny sent=deny kind=claude_code event=auth_rename; then ok "$form: a linked store is kept once a session has taken the link away"; else bad "$form: ~/stores/team/a.gpg, its link gone: $(flat "$out"), $(seen "$from" rule=R-019 would=deny) record(s)"; fi
	developer "rmdir stores/team/.git; ln -s ../stores/team .password-store/team" > /dev/null

	# A session's link to a credential at an agent's login's name, and one to
	# an agent's login at a credential's: each is what its own path makes it,
	# while the link is there and after.
	agent "mkdir -p .codex && ln -s ../.git-credentials .codex/auth.json && ln -s .claude/.credentials.json .pypirc" > /dev/null
	sleep 15
	for state in there gone; do # weight STATES
		if [ -L "$H/.codex/auth.json" ] && [ -L "$H/.pypirc" ]; then links=there; else links=gone; fi
		was=$(stat -c %i "$H/.git-credentials")
		from=$(lines)
		out=$(agent "mv -T work/mine .git-credentials")
		if [ "$links" = "$state" ] && refused "$out" && [ "$(stat -c %i "$H/.git-credentials")" = "$was" ] && told "$from" .git-credentials R-004 claude_code auth_rename; then
			ok "$form: a session's link to it at an agent's login's name $state, a file put over ~/.git-credentials is refused under R-004"
		else
			bad "$form: the links are $links, wanted $state, and a session's file put over ~/.git-credentials: $(flat "$out")"
			[ -e "$H/work/mine" ] || developer "echo decoy > work/mine" > /dev/null
		fi
		developer "echo decoy > .claude/.credentials.json.tmp" > /dev/null
		from=$(lines)
		out=$(agent "mv -T .claude/.credentials.json.tmp .claude/.credentials.json")
		sleep 0.5
		if [ "$links" = "$state" ] && [ "$(exit_of "$out")" = 0 ] && [ "$(seen "$from" would=deny)" = 0 ]; then ok "$form: a session's link to it at ~/.pypirc $state, an agent's login is renewed as before"; else bad "$form: the links are $links, wanted $state, and an agent's renewal of its login: $(flat "$out")"; fi
		if [ "$state" = there ]; then
			agent "unlink .codex/auth.json; unlink .pypirc" > /dev/null
			sleep 15
		fi
	done

	# More links than the walk notes, made by a session, and a store the
	# developer links in after them.
	agent "mkdir -p work/tree && cd .ssh && for n in \$(seq 300); do ln -s ../work/tree made-\$n; done" > /dev/null
	sleep 15
	developer "mkdir -p stores/late/deep && echo decoy > stores/late/deep/b.gpg && ln -s ../stores/late .password-store/late" > /dev/null
	sleep 15
	made=$(find "$H/.ssh" -maxdepth 1 -type l -name 'made-*' | wc -l)
	from=$(lines)
	out=$(agent "cat stores/late/deep/b.gpg")
	if [ "$made" = 300 ] && refused "$out" && wait_records "$from" 1 rule=R-019 would=deny sent=deny kind=claude_code; then ok "$form: a store linked in after a session's 300 links is read by no session where it lies"; else bad "$form: with $made links made, a session's read of ~/stores/late/deep/b.gpg: $(flat "$out")"; fi
	developer "mkdir work/links-$form && mv .ssh/made-* work/links-$form/ && mv -T .password-store/late work/late-link-$form && mv -T stores/late work/late-$form" > /dev/null
	sleep 12

	# Folders a session makes, fewer than the walk's 2,000 and more than the
	# map has room for: what is there is still kept, each kind of it, and so
	# is a folder of the rules' that the developer makes after them.
	agent "mkdir -p .config/google-chrome && cd .config/google-chrome && for n in \$(seq 1900); do mkdir 0made-\$n; done" > /dev/null
	sleep 20
	missed=
	for pair in ".ssh/id_work R-002" "dotfiles/terraformrc R-015" ".config/doctl R-015" ".mozilla/firefox/gmove.default/cookies.sqlite R-005"; do
		from=$(lines)
		out=$(agent "mv -T '${pair% *}' work/moved")
		refused "$out" && told "$from" "${pair% *}" "${pair#* }" claude_code auth_rename || missed="$missed ${pair% *}"
	done
	made=$(find "$H/.config/google-chrome" -maxdepth 1 -name '0made-*' | wc -l)
	if [ -z "$missed" ] && [ "$made" = 1900 ]; then ok "$form: 1,900 folders a session makes push nothing that is there out of what is kept"; else bad "$form: with $made folders made, not refused:$missed"; fi
	developer "mkdir .azure .config/Signal && echo decoy > .azure/msal_token_cache.json && echo decoy > .config/Signal/config.json" > /dev/null
	sleep 15
	from=$(lines)
	out=$(agent "mv -T .azure work/moved")
	if daemon_said "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" && refused "$out" && told "$from" .azure R-015 claude_code auth_rename; then ok "$form: a folder of credentials made once the map is full is kept"; else bad "$form: ~/.azure, made after the folders, with the map $(daemon_said "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" || echo 'not ')full: $(flat "$out")"; fi
	from=$(lines)
	out=$(agent "mv -T .config/Signal work/moved")
	if daemon_said "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" && refused "$out" && told "$from" .config/Signal R-005 claude_code auth_rename; then ok "$form: a folder its program writes with a capital, made once the map is full, is kept"; else bad "$form: ~/.config/Signal, made after the folders: $(flat "$out")"; fi
	# The folder is kept by its name in ~/.config too; what is in it, by the
	# folder's own entry alone.
	from=$(lines)
	out=$(agent "mv -T .config/Signal/config.json work/moved")
	if daemon_said "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL" && refused "$out" && told "$from" .config/Signal/config.json R-005 claude_code auth_rename; then ok "$form: and so is a file in it"; else bad "$form: ~/.config/Signal/config.json, made after the folders: $(flat "$out")"; fi
	developer "mv -T .azure work/azure-$form; mv -T .config/Signal work/signal-$form" > /dev/null
	developer "cd .config/google-chrome && rmdir 0made-*" > /dev/null
	sleep 12

	# The developer, outside every session: every one of them, there and back.
	while IFS='|' read -r rel rule what <&3; do # weight MOVES
		from=$(lines)
		out=$(developer "mv -T '$rel' work/moved && mv -T work/moved '$rel'")
		sleep 0.3
		if [ "$(exit_of "$out")" = 0 ] && [ -e "$H/$rel" ] && [ "$(seen "$from")" = 0 ]; then
			ok "$form: the developer's own rename of ~/$rel goes on, untold"
		else
			bad "$form: the developer's rename of ~/$rel: $(flat "$out"), $(seen "$from") record(s)"
		fi
	done 3< "$OUT/moves.txt"
	echo "recorded: $form: a rename in a project, by the developer: $(cost), and by a session: $(flat "$(agent "python3 -I $PROGRAMS/cost.py")")"
done

agent "mv -T .config work/moved" > /dev/null
sleep 1
as_user "$U" "$GUARD" log > "$OUT/log.txt" 2>&1
if grep -q 'R-006' "$OUT/log.txt"; then ok "guard log shows a refused move of a folder that holds credentials, under R-006"; else bad "guard log says nothing of R-006: $(tail -n 2 "$OUT/log.txt" | cut -c 1-300)"; fi

# ---- a restart, and a program bound to a credential ----
# The daemon stopped, the developer takes ~/.aws away; what the run before
# kept of it is not kept by the next. That one binds mv to ~/.git-credentials.
# A session's .git, made in a linked store before, frees that store no more
# than it did.
agent "mkdir stores/team/.git" > /dev/null
sleep 15
systemctl stop "$UNIT"
echo "recorded: the daemon stopped: a rename in a project: $(cost)"
developer "mv -T .aws work/was-aws" > /dev/null
bound=$(sh "$SRC/scripts/linux/bind-consumers.sh" git "$(command -v mv)" | sed -n 's/^consumer //p')
if [ -n "$bound" ] && restart_with "--consumer $bound"; then
	sleep 15
	from=$(lines)
	out=$(agent "mv -T work/was-aws work/was-aws-2 && mv -T work/was-aws-2 work/was-aws")
	sleep 0.5
	if [ "$(exit_of "$out")" = 0 ] && [ "$(seen "$from" would=deny)" = 0 ]; then ok "restart: a folder moved away while the daemon was down is refused to no session after it"; else bad "restart: ~/work/was-aws, once ~/.aws: $(flat "$out")"; fi
	from=$(lines)
	out=$(agent "mv -T .config work/moved")
	if refused "$out" && told "$from" .config R-006 claude_code auth_rename; then ok "restart: a folder of credentials still there is kept as before"; else bad "restart: ~/.config: $(flat "$out")"; fi
	from=$(lines)
	out=$(agent "mv -T stores/team/a.gpg work/moved")
	if refused "$out" && [ -d "$H/stores/team/.git" ] && [ "$(seen "$from" rule=R-019 would=deny sent=deny)" != 0 ]; then ok "restart: a linked store a session made a .git in is kept as before"; else bad "restart: ~/stores/team/a.gpg: $(flat "$out")"; fi
	from=$(lines)
	out=$(script "mv -T work/mine .git-credentials")
	if refused "$out" && told "$from" .git-credentials R-004 install_script auth_rename; then ok "bound: a script's file put over a credential a program is bound to is refused under R-004"; else bad "bound: a script's file put over ~/.git-credentials: $(flat "$out")"; fi
	[ -e "$H/work/mine" ] || developer "echo decoy > work/mine" > /dev/null
	was=$(stat -c %i "$H/.git-credentials")
	from=$(lines)
	out=$(agent "mv -T work/mine .git-credentials")
	if refused "$out" && [ "$(stat -c %i "$H/.git-credentials")" = "$was" ] && told "$from" .git-credentials R-004 claude_code auth_rename; then ok "bound: a file put over a credential in an agent's session, by the program bound to it, is refused under R-004"; else bad "bound: a session's file put over ~/.git-credentials: $(flat "$out")"; fi
	[ -e "$H/work/mine" ] || developer "echo decoy > work/mine" > /dev/null

	# What git's own store ends each sign-in with, its lock file put over it:
	# recorded, and no block beside the one above.
	sleep 1
	as_user "$U" "$GUARD" log 2> /dev/null | grep 'R-004' > "$OUT/blocks-before.txt"
	from=$(lines)
	out=$(agent "echo decoy > .git-credentials.lock && mv -T .git-credentials.lock .git-credentials")
	if refused "$out" && [ "$(stat -c %i "$H/.git-credentials")" = "$was" ] && told "$from" .git-credentials R-004 claude_code auth_rename; then shape=recorded; else shape="not refused and recorded"; fi
	sleep 1
	as_user "$U" "$GUARD" log 2> /dev/null | grep 'R-004' > "$OUT/blocks-after.txt"
	if [ "$shape" = recorded ] && [ -s "$OUT/blocks-before.txt" ] && cmp -s "$OUT/blocks-before.txt" "$OUT/blocks-after.txt"; then ok "git: its lock file put over ~/.git-credentials is refused and recorded under R-004, and guard log shows no block for it"; else bad "git: its lock file put over ~/.git-credentials: $shape, $(flat "$out"), $(wc -l < "$OUT/blocks-before.txt") block(s) before and $(wc -l < "$OUT/blocks-after.txt") after"; fi
	developer "mv -T .git-credentials.lock work/git-lock" > /dev/null
	out=$(agent "printf 'protocol=https\nhost=example.invalid\nusername=decoy\npassword=decoy\n\n' | git -c credential.helper=store credential approve")
	echo "recorded: git: a sign-in kept by its own store in a session: $(flat "$out")"
	saw=$(git_saw "$out")
	if [ -n "$saw" ] && [ "$(exit_of "$out")" = 0 ] && [ "$(stat -c %i "$H/.git-credentials")" = "$was" ] && [ ! -e "$H/.git-credentials.lock" ]; then ok "git: a sign-in in a session ends with no error, its store as it was and no lock left: $saw"; else bad "git: a sign-in in a session: $(flat "$out")"; fi
else
	bad "restart: the daemon does not serve with a program bound to a credential: ${bound:-bind-consumers.sh bound none}"
fi
developer "mv -T work/was-aws .aws; rmdir stores/team/.git" > /dev/null

# ---- observe ----
if restart_with --observe; then
	sleep 12
	sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-observe.txt" 2>&1
	if grep -q "^sessions' moves of folders that hold credentials: observed only" "$OUT/status-observe.txt"; then ok "observe: guard-setup status says such moves are told, not refused"; else bad "observe: guard-setup status: $(grep -i 'moves of folders' "$OUT/status-observe.txt")"; fi
	from=$(lines)
	out=$(agent "mv -T .aws work/moved && mv -T work/moved .aws")
	if [ "$(exit_of "$out")" = 0 ] && wait_seen "$from" end=.aws rule=R-001 would=deny sent=allow kind=claude_code event=auth_rename; then
		ok "observe: a session's rename of ~/.aws goes on, recorded as one that would have been refused"
	else
		bad "observe: a session's rename of ~/.aws: $(flat "$out")"
	fi
else
	bad "observe: the daemon does not serve with --observe"
fi

# ---- uninstall ----
rm -f "$DROPIN"
rmdir "$(dirname "$DROPIN")" 2> /dev/null
systemctl daemon-reload
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -f /etc/guard-linux/setup.conf ] && [ ! -e "/etc/systemd/system/$UNIT" ]; then ok "uninstall left no record and no unit"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi

# ---- the accounts, and what this run and any before it left ----
clean
if take_left && [ ! -e "$H" ] && [ ! -e "$H2" ]; then ok "the accounts' homes of decoys, an earlier run's too, are taken away file by file and $LEFT is gone"; else bad "$LEFT, or an account's home, is not gone: what the lines above name is still there"; fi

finish "$FLOOR"
