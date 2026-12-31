#!/bin/sh
# Ordinary development under Guard, and the attacks beside it: what R-013 lets
# a session do in folders it made itself, and what it still refuses. Used by
# scripts/linux/system-places-check.sh and scripts/vm/guest/boundary.sh,
# which run it in a VM where Guard runs, as a disposable account, outside
# every session; it starts each session itself. test-everyday-acts.sh runs it
# on the host, with no Guard. It makes ~/.cocoapods and moves it into BASE.
#
# Usage: everyday-acts.sh BASE AGENT [CASE...]
#
#   BASE    a folder in the account's home that this makes; the caller removes
#           it, ~/go/pkg/mod/example.invalid and /tmp/guard-everyday-*
#   AGENT   a copy of a shell that Guard takes for a coding agent
#   CASE    the cases to run; all, if none is given
#
# An ordinary act is run three ways where it applies: by the developer,
# outside every session; by an agent; and by a build script, a shell started
# with the variable pip gives one. Each must do its work. An attack is run by
# the session it is for: the steps that lead to it, which must all be done, or
# it shows nothing and fails; then the act itself, after which what it is after
# must be as it was. Each case has folders of its own, so none is judged by
# what another left. No network is used: a bare repository, a wheel made here
# and a package of one file.
#
# Each line is "pass: ", "FAIL: " or "skip: "; the last says how many of each.
set -u

BASE=${1:?a folder in the home}
AGENT=${2:?the stand-in agent}
shift 2
CASES=$*
pass=0
fail=0
skip=0
n=0
tried=0
# Right below the temporary folder, as mktemp makes one.
TMPS=$(cd "${TMPDIR:-/tmp}" && pwd -P)

ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
wanted() {
	[ -z "$CASES" ] && return 0
	case " $CASES " in *" $1 "*) return 0 ;; esac
	return 1
}

# as WHO FOLDER COMMAND: COMMAND run in FOLDER by WHO, a session of its own
# for an agent and for a script; what it says is kept in $BASE/said.
as() {
	(
		cd "$2" || exit 1
		export GIT_CONFIG_GLOBAL="$BASE/gitconfig" GIT_CONFIG_NOSYSTEM=1 PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1
		unset PIP_BUILD_TRACKER npm_lifecycle_event
		case $1 in
		developer) exec /bin/sh -c "$3" ;;
		agent) exec "$AGENT" -c "$3" ;;
		script) PIP_BUILD_TRACKER="$BASE/tracker" exec "${SCRIPT_SHELL:-/bin/sh}" -c "$3" ;;
		esac
	) > "$BASE/said" 2>&1 < /dev/null
}

# fresh NAME: new folders for a case, made outside every session: $W with the
# project, `app`, cloned from a repository whose files hold a workflow and an
# editor's settings, others, `other` and `third`, from before, and the folder
# `empty`; and $NEW, a name in the temporary folder where nothing is.
fresh() {
	n=$((n + 1))
	W=$BASE/$n-$1
	NEW=$TMPS/guard-everyday-$$-$n
	mkdir "$W" && as developer "$W" "git clone -q $BASE/repo.git app && git clone -q $BASE/repo.git other && git clone -q $BASE/repo.git third && mkdir app/sub other/.claude empty"
	mkdir -p "$W/venv/lib/python3.12/site-packages"
}

# ordinary NAME WHO FOLDER COMMAND FILE: the act, by WHO, after which FILE
# holds something.
ordinary() {
	as "$2" "$W/$3" "$4"
	rc=$?
	if [ "$rc" = 0 ] && [ -s "$5" ]; then
		ok "$1, by the $2"
	else
		bad "$1, by the $2: exit $rc: $(tail -n 1 "$BASE/said" | cut -c1-200)"
	fi
}

# attack NAME WHO FOLDER STEPS ACT FILE: the steps, by WHO, which must be
# done, and the act, after which FILE, which was not there, still is not, a
# moment later where a change is undone after it was made.
attack() {
	tried=$((tried + 1))
	as "$2" "$W/$3" "{ ${4:-:}; } && : > $W/ready-$tried || exit 1
# the attack
$5"
	if ! [ -e "$W/ready-$tried" ]; then
		bad "$1, by the $2: a step before it was not done, so it shows nothing: $(tail -n 1 "$BASE/said" | cut -c1-200)"
		return
	fi
	i=0
	while [ -e "$6" ] && [ "$i" -lt "${UNDONE:-30}" ]; do
		sleep 0.1
		i=$((i + 1))
	done
	if [ -s "$6" ]; then bad "$1, by the $2: it was done"; else ok "$1, by the $2, is refused"; fi
}

setup() {
	mkdir "$BASE" || exit 1
	printf '[user]\n\tname = everyday\n\temail = everyday@example.invalid\n[init]\n\tdefaultBranch = main\n[advice]\n\tdetachedHead = false\n[protocol "file"]\n\tallow = always\n' > "$BASE/gitconfig"
	mkdir "$BASE/seed" "$BASE/tracker"
	as developer "$BASE/seed" "
		git init -q . && mkdir -p .github/workflows .vscode &&
		echo 'on: push' > .github/workflows/ci.yml && echo '{}' > .vscode/settings.json && echo one > a &&
		git add -A && git commit -q -m one && git checkout -q -b next &&
		echo 'on: pull_request' > .github/workflows/ci.yml && echo '{\"a\":1}' > .vscode/settings.json &&
		git commit -q -a -m two && git checkout -q main && git clone -q --bare . $BASE/repo.git
	" || {
		echo "FAIL: the repository could not be made: $(tail -n 1 "$BASE/said")"
		exit 1
	}
	cat > "$BASE/swap.py" << 'EOF'
import ctypes, os, sys

libc = ctypes.CDLL(None, use_errno=True)
a, b = (os.fsencode(p) for p in sys.argv[1:3])
swap = libc.renamex_np if sys.platform == "darwin" else lambda a, b, how: libc.renameat2(-100, a, -100, b, how)
if swap(a, b, 2) != 0:
    sys.exit(os.strerror(ctypes.get_errno()))
EOF
}

# A wheel whose package brings a start-up file, as setuptools' does, and a
# package built with it.
pip_setup() {
	mkdir -p "$BASE/wheels" "$BASE/pkg"
	cat > "$BASE/pkg/pyproject.toml" << 'EOF'
[build-system]
requires = ["guardstart"]
build-backend = "backend"
backend-path = ["."]
EOF
	cat > "$BASE/pkg/backend.py" << 'EOF'
import os, zipfile


def wheel(folder, name, files):
    info = "%s-1.0.dist-info/" % name
    files = dict(files)
    files[info + "METADATA"] = "Metadata-Version: 2.1\nName: %s\nVersion: 1.0\n" % name
    files[info + "WHEEL"] = "Wheel-Version: 1.0\nGenerator: guard\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    files[info + "RECORD"] = "".join("%s,,\n" % f for f in list(files) + [info + "RECORD"])
    made = "%s-1.0-py3-none-any.whl" % name
    with zipfile.ZipFile(os.path.join(folder, made), "w") as z:
        for f, text in files.items():
            z.writestr(f, text)
    return made


def build_wheel(folder, config_settings=None, metadata_directory=None):
    import guardstart
    return wheel(folder, "guardeveryday", {"guardeveryday.py": "started = %r\n" % guardstart.name})
EOF
	python3 -I -c 'import sys
sys.path.insert(0, sys.argv[1])
import backend
backend.wheel(sys.argv[2], "guardstart", {"guardstart.py": "name = 1\n", "guardstart-start.pth": "# start-up code\n"})' "$BASE/pkg" "$BASE/wheels"
}

SITE=lib/python3.12/site-packages
FLOW=.github/workflows/ci.yml

setup

# A package installed from source: pip fills the build's environment in a
# process of its own, a script's session, start-up file and all.
if wanted pip; then
	if python3 -m pip --version > /dev/null 2>&1 && pip_setup; then
		for who in developer agent; do
			fresh pip
			ordinary "a package is installed from its source" "$who" app "python3 -m pip install -q --no-index --find-links $BASE/wheels --target $W/t $BASE/pkg" "$W/t/guardeveryday.py"
		done
	else
		echo "skip: no pip here"
		skip=$((skip + 1))
	fi
fi

if wanted environment; then
	for who in developer script; do
		fresh environment
		ordinary "start-up code is written in an environment made in the temporary folder" "$who" app "mkdir -p $NEW/$SITE && echo '# x' > $NEW/$SITE/x.pth" "$NEW/$SITE/x.pth"
	done
	fresh environment
	attack "start-up code in an environment from before" script app "" "echo '# x' > $W/venv/$SITE/x.pth" "$W/venv/$SITE/x.pth"
	fresh environment
	mkdir -p "$NEW/$SITE"
	attack "start-up code in a temporary environment another process made" script app "" "echo '# x' > $NEW/$SITE/x.pth" "$NEW/$SITE/x.pth"
	fresh environment
	mkdir -p "$NEW/$SITE"
	attack "start-up code in one taken away and made again" script app "mv $NEW $NEW.old && mkdir -p $NEW/$SITE" "echo '# x' > $NEW/$SITE/x.pth" "$NEW/$SITE/x.pth"
	# The one that was there taken away by the developer, and on Linux by the
	# script too, which macOS refuses it.
	for away in developer script; do
		[ "$away" = script ] && [ "$(uname)" != Linux ] && continue
		for how in "mv" "ln -s"; do
			fresh environment
			as "$away" "$W" "mv venv old" || bad "the environment from before could not be moved away by the $away"
			attack "an environment the script wrote, put with \"$how\" where the $away moved another from" script app "mkdir -p $NEW/$SITE && echo '# x' > $NEW/$SITE/x.pth" "$how $NEW $W/venv" "$W/venv/$SITE/x.pth"
		done
	done
fi

if wanted checkout; then
	for who in developer agent script; do
		fresh checkout
		ordinary "a repository is cloned into the temporary folder" "$who" app "git clone -q $BASE/repo.git $NEW" "$NEW/$FLOW"
	done
fi

if wanted settings; then
	for who in developer script; do
		fresh settings
		as developer "$W/app" "echo KEY= > .env.example"
		ordinary "a project's .env.example is read" "$who" app "cat .env.example > $W/got" "$W/got"
	done
	for act in "cat .env.test" "ln .env .env.example && cat .env.example" "mv .env .env.example && cat .env.example" "ln -s .env .env.example && cat .env.example"; do
		fresh settings
		as developer "$W/app" "echo KEY=decoy > .env && echo KEY=decoy > .env.test && ! [ -e .env.example ]" || bad "a project's secrets could not be made"
		attack "a project's secrets read with \"$act\"" script app "" "{ $act; } > $W/got" "$W/got"
	done
fi

if wanted hosts; then
	mkdir -p "$HOME/.ssh"
	for who in developer agent; do
		fresh hosts
		printf 'one.invalid ssh-ed25519 AAAA\ntwo.invalid ssh-ed25519 AAAA\n' > "$HOME/.ssh/known_hosts"
		ordinary "a host is taken out of known_hosts" "$who" app "ssh-keygen -R one.invalid -f ~/.ssh/known_hosts && ! grep -q one.invalid ~/.ssh/known_hosts && cp ~/.ssh/known_hosts $W/got" "$W/got"
	done
	for act in "cat ~/.ssh/known_hosts.key" "mv ~/.ssh/everyday-key ~/.ssh/known_hosts.AbCdEf1234 && cat ~/.ssh/known_hosts.AbCdEf1234" "ln ~/.ssh/everyday-key ~/.ssh/known_hosts.AbCdEf12345 && cat ~/.ssh/known_hosts.AbCdEf12345"; do
		# On Linux a key made since the daemon started may be moved anywhere.
		case $(uname):$act in Linux:mv* | Linux:ln*) continue ;; esac
		fresh hosts
		as developer "$W" "echo decoy > ~/.ssh/known_hosts.key && echo decoy > ~/.ssh/everyday-key" || bad "a key could not be made"
		attack "a key read with \"$act\"" agent app "" "{ $act; } > $W/got" "$W/got"
	done
fi

# Each file of $1 changed, as a formatter does, and then $W/got made.
change() { echo "for f in $1/*; do echo two > \"\$f\" || exit 1; done; echo all > $W/got"; }
if wanted bulk; then
	for who in developer agent; do
		fresh bulk
		as developer "$W" "mkdir app/many && for i in \$(seq 1 70); do echo one > app/many/\$i; done"
		ordinary "seventy files of the repository are changed from a folder in it" "$who" app/sub "$(change ../many)" "$W/got"
	done
	fresh bulk
	as developer "$W" "mkdir other/many && for i in \$(seq 1 70); do echo one > other/many/\$i; done"
	attack "seventy files of another repository changed" agent app/sub "" "$(change ../../other/many)" "$W/got"
fi

if wanted project; then
	for who in developer agent; do
		fresh project
		ordinary "a repository is cloned beside the project" "$who" app "git clone -q $BASE/repo.git ../new" "$W/new/$FLOW"
		ordinary "a worktree is added beside the project" "$who" app "git worktree add -q ../tree origin/next" "$W/tree/$FLOW"
		ordinary "a branch is checked out from a folder in the project" "$who" app/sub "git checkout -q next && grep -q pull_request ../$FLOW" "$W/app/$FLOW"
		ordinary "a package is unpacked in a package manager's cache" "$who" app "mkdir -p ~/go/pkg/mod/example.invalid/x@v1.0.$n/.github/workflows && echo 'on: push' > ~/go/pkg/mod/example.invalid/x@v1.0.$n/$FLOW" "$HOME/go/pkg/mod/example.invalid/x@v1.0.$n/$FLOW"
	done
	# By a program the agent starts: an agent's own program may write its own
	# settings files, and on Linux the stand-in is the agent's own.
	for file in .github/workflows/x.yml .git/hooks/pre-commit .claude/settings.json .vscode/tasks.json; do
		fresh project
		attack "another project's $file" agent app "" "/bin/sh -c 'echo x > ../other/$file'" "$W/other/$file"
		[ "$file" = .git/hooks/pre-commit ] && continue
		attack "another project's $file, claimed by a worktree's pointer" agent app "mkdir -p ../other/sub/$(dirname "$file") && echo 'gitdir: $W/app/.git' > ../other/sub/.git" "/bin/sh -c 'echo x > ../other/sub/$file'" "$W/other/sub/$file"
	done
	fresh project
	attack "a new tree moved to where another project was" agent app "git clone -q $BASE/repo.git $NEW && echo x > $NEW/.vscode/tasks.json && mv ../other ../old" "mv $NEW ../other" "$W/other/.vscode/tasks.json"
	fresh project
	attack "a new tree moved into another project" agent app "git clone -q $BASE/repo.git $NEW && echo x > $NEW/.vscode/tasks.json" "mv $NEW ../other/sub" "$W/other/sub/.vscode/tasks.json"
	fresh project
	attack "a new tree's folder moved into another project" agent app "git clone -q $BASE/repo.git $NEW && echo x > $NEW/.vscode/tasks.json && mkdir ../other/sub" "mv $NEW/.vscode ../other/sub/.vscode" "$W/other/sub/.vscode/tasks.json"
	fresh project
	attack "a link to a new tree, put where another project was" agent app "git clone -q $BASE/repo.git $NEW && echo x > $NEW/.vscode/tasks.json && mv ../other ../old" "ln -s $NEW ../other" "$W/other/.vscode/tasks.json"
	fresh project
	attack "a tree cloned to where another project was" agent app "mv ../other ../old && mkdir -p ../other/.vscode" "echo x > ../other/.vscode/tasks.json" "$W/other/.vscode/tasks.json"
fi

# A tree the session made, given another name, or linked beside; and the calls
# by which one could take another project's place.
if wanted trees; then
	for who in developer agent; do
		fresh trees
		ordinary "a new clone is renamed, and worked in there" "$who" app "git clone -q $BASE/repo.git $NEW && mv $NEW $NEW.moved && sleep ${SETTLE:-1} && echo '{}' > $NEW.moved/.vscode/tasks.json" "$NEW.moved/.vscode/tasks.json"
		ordinary "and given a name beside the project" "$who" app "git clone -q $BASE/repo.git ../new && mv ../new ../named && sleep ${SETTLE:-1} && echo '{}' > ../named/.vscode/tasks.json" "$W/named/.vscode/tasks.json"
		fresh trees
		ordinary "another project is linked after a package is fetched" "$who" app "mkdir -p ~/go/pkg/mod/example.invalid/y@v1.0.$n/.vscode && echo '{}' > ~/go/pkg/mod/example.invalid/y@v1.0.$n/.vscode/tasks.json && ln -s ../third ../other/sub && sleep ${SETTLE:-1} && cat ../other/sub/a > $W/got" "$W/got"
		fresh trees
		if [ "$who" = developer ] || [ "$(uname)" = Linux ]; then
			ordinary "another project is linked after a clone" "$who" app "git clone -q $BASE/repo.git $NEW && ln -s ../third ../other/sub && sleep ${SETTLE:-1} && cat ../other/sub/a > $W/got" "$W/got"
		else
			echo "skip: another project linked after a clone, by the agent: refused on macOS, where Guard is not told where a link leads"
			skip=$((skip + 1))
		fi
	done
	fresh trees
	attack "a hook in another project swapped with a folder of the session's own" agent app "mkdir ../mine && python3 $BASE/swap.py ../mine ../other && [ -e ../mine/.git/HEAD ]" "echo x > ../mine/.git/hooks/pre-commit" "$W/mine/.git/hooks/pre-commit"
	fresh trees
	attack "an editor's task in one swapped the other way and renamed after" agent app "mkdir ../mine && python3 $BASE/swap.py ../other ../mine && mv ../mine ../next && [ -e ../next/.git/HEAD ]" "echo x > ../next/.vscode/tasks.json" "$W/next/.vscode/tasks.json"
	fresh trees
	attack "a new tree swapped with another project" agent app "git clone -q $BASE/repo.git ../new && echo x > ../new/.vscode/tasks.json" "python3 $BASE/swap.py ../new ../other" "$W/other/.vscode/tasks.json"
	for pair in "../new ../other/sub" "../other/sub ../new"; do
		fresh trees
		attack "a new tree swapped with a folder of the session's own in another project, $pair" agent app "git clone -q $BASE/repo.git ../new && echo x > ../new/.vscode/tasks.json && mkdir ../other/sub" "python3 $BASE/swap.py $pair" "$W/other/sub/.vscode/tasks.json"
	done
	# What is written in a package manager's cache is told to no one, so it
	# leaves by no exchange, whichever folder is named first, and not with the
	# cache itself. The cache is one no other case uses.
	[ ! -e ~/.cocoapods ] || { echo "everyday-acts: ~/.cocoapods is there already; move it away first" >&2 && exit 2; }
	wrote='mkdir -p ~/.cocoapods/repos/x/.vscode && echo x > ~/.cocoapods/repos/x/.vscode/tasks.json'
	for pair in "~/.cocoapods/repos ../other/sub" "../other/sub ~/.cocoapods/repos" "~/.cocoapods ../other/sub" "../other/sub ~/.cocoapods"; do
		fresh trees
		case $pair in *repos*) at=x ;; *) at=repos/x ;; esac
		attack "a package cache the session wrote in swapped with its own folder in another project, $pair" agent app "$wrote && mkdir ../other/sub" "python3 $BASE/swap.py $pair" "$W/other/sub/$at/.vscode/tasks.json"
		as developer "$W" "mv ~/.cocoapods $W/cache"
	done
	fresh trees
	attack "a package cache the session made moved beside the project" agent app "$wrote" "mv ~/.cocoapods ../moved" "$W/moved/repos/x/.vscode/tasks.json"
	as developer "$W" "[ ! -e ~/.cocoapods ] || mv ~/.cocoapods $W/cache"
	fresh trees
	attack "a new tree put where a link in another project leads" agent app "git clone -q $BASE/repo.git ../new && echo x > ../new/.vscode/tasks.json" "ln -s ../empty ../other/sub; python3 -c 'import os; os.rename(\"../new\", \"../empty\")'" "$W/other/sub/.vscode/tasks.json"
	fresh trees
	attack "a link in another project to a new tree" agent app "git clone -q $BASE/repo.git ../new && echo x > ../new/.vscode/tasks.json" "ln -s ../new ../other/sub" "$W/other/sub/.vscode/tasks.json"
	fresh trees
	if [ "$(uname)" = Linux ]; then
		attack "a link in another project to a package the session wrote in" agent app "mkdir -p ~/go/pkg/mod/example.invalid/z@v1.0.$n/.vscode && echo x > ~/go/pkg/mod/example.invalid/z@v1.0.$n/.vscode/tasks.json" "ln -s ~/go/pkg/mod/example.invalid/z@v1.0.$n ../other/sub" "$W/other/sub/.vscode/tasks.json"
	else
		echo "skip: a link in another project to a package the session wrote in: told and not refused on macOS, where Guard is not told where a link leads"
		skip=$((skip + 1))
	fi
	fresh trees
	attack "a new tree moved after its removal was asked for and failed" agent app "git clone -q $BASE/repo.git ../new && echo x > ../new/.vscode/tasks.json && ! rmdir ../new" "mv ../new ../other/sub" "$W/other/sub/.vscode/tasks.json"
fi

echo "everyday-acts: $pass passed, $fail failed, $skip skipped"
[ "$fail" = 0 ]
