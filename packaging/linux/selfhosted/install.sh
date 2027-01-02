#!/bin/sh
# Guard for a self-hosted GitHub Actions runner on Linux: guardd-linux as
# root's systemd service, started at boot before the runner's own, with its
# account socket, so that a runner whose account has no sudo has each step's
# session made through it; the runner's job-started
# and job-completed hooks; and a shell a workflow names without Guard's
# action. Run as root. It downloads nothing and registers no runner.
#
#   install.sh install --programs DIR --work FOLDER [--runner-dir DIR]
#                      [--runner-unit NAME] [--mode enforce|observe]
#                      [--on-block fail|tell] [--secret NAME]...
#   install.sh uninstall [--runner-dir DIR] [--runner-unit NAME]
#
# --programs  the folder holding guardd-linux and guard-session, built
#             with `cargo build --release -p linux-client`, and copied into a
#             folder of root's first: it and every folder above it must be
#             root's and writable by no one else, and so must the two
#             programs, since they are copied into /opt/guard/bin and run as
#             root.
# --work      the runner's work folder, `_work` in its folder unless it was
#             configured otherwise; its `_temp`, the runner's temporary
#             folder, is closed to sessions (R-026) and hidden from each
#             step in enforce mode. The command files' folder is inside it
#             on the runners the harness models (unverified for GitHub's).
# --runner-dir  the runner's folder, its account's: the two hooks are set
#             in its `.env`, one of the two places GitHub's page names for
#             them, which the runner reads only when it starts again; and
#             its registration files, `.env`,
#             `.path`, its programs and its scripts are closed to sessions.
#             `.env` is changed only as the runner's account, never as
#             root, and only if it is a regular file of that account's or
#             root's with one name; neither the folder nor any folder above
#             it may be a link, another account's or writable by others.
#             Its owner, the runner's account, is the one account the
#             account socket answers (--account-allow); with no
#             --runner-dir, the socket answers no account.
# --runner-unit  the runner's systemd unit, as svc.sh installed it, named
#             actions.runner.*.service: a drop-in orders it after
#             guardd-linux and wants it, so the runner starts after
#             Guard, and an upgrade of Guard does not stop the runner.
# --mode      guardd-linux's mode, enforce by default.
# --on-block  fail, the default, fails a step, and the job-completed hook,
#             when anything was refused in enforce mode; tell only tells.
# --secret    a variable's name guard-session removes from each step, as
#             the action's secret-variables input gives; guard-launch's
#             patterns remove the rest.
#
# A workflow names guard-shell as its jobs' shell, `guard-shell {0}`, or
# `guard-shell --allow-agents {0}` to let its steps start a coding agent,
# which guardd-linux otherwise refuses them (R-012).
#
# What it writes: /opt/guard/bin/{guardd-linux,guard-session,guard-shell,
# job-started.sh,job-completed.sh}; /etc/systemd/system/guardd-linux.service;
# the runner's drop-in; the runner's .env lines, as the runner's account;
# and /var/lib/guard-linux, root's alone, which holds guardd-linux's decision
# log. uninstall removes each, and from .env only Guard's own lines.
set -u

BIN=/opt/guard/bin
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
ACCOUNT_SOCKET=/run/guard-linux-account/account.sock
# Where guardd-linux pins its BPF programs.
BPF_PINS=/sys/fs/bpf/guard-linux
# guardd-linux's decision log, root's alone, mode 600 in a folder of root's,
# mode 700 (--decision-log; control::paths::LINUX_DECISION_LOG): this machine
# keeps one job after another, and every account in adm, systemd-journal or
# wheel reads the journal (journalctl(1)), so the records are not put there.
# The action's post reads the file where guardd-linux says it keeps it.
DECISION_DIR=/var/lib/guard-linux
DECISION_LOG=$DECISION_DIR/decisions.jsonl
# Present when install made that folder.
DECISION_MADE=/opt/guard/decision-dir-made
# Present when install found no decision log, so the one there is this
# install's guardd-linux's: uninstall removes the log only then.
DECISION_LOG_MADE=/opt/guard/decision-log-made
# guardd-linux's control socket, the steps it keeps beside it for a
# restart (control::KEPT_FILE), and its account socket, all in /run.
CONTROL_SOCKET=/run/guard-linux/control.sock
# What of a runner's folder is closed to sessions, where it is there: its
# .env and .path, its registration files, its programs' folders, its log
# folder and its scripts. Its work folder is not: the steps work there.
RUNNER_FILES=".env .path .runner .credentials .credentials_rsaparams .service bin externals _diag config.sh run.sh run-helper.sh svc.sh runsvc.sh env.sh safe_sleep.sh"

say() { printf 'guard-install: %s\n' "$*"; }
die() {
	printf 'guard-install: %s\n' "$*" >&2
	exit 2
}

# A path that is one safe word: absolute, of letters, digits, '.', '_',
# '-' and '/', two parts deep or more, with no '.' or '..' part.
safe_path() {
	printf '%s\n' "$1" | grep -Eqx '(/[A-Za-z0-9._-]+){2,}' || return 1
	case "/$1/" in */./* | */../*) return 1 ;; esac
	return 0
}

# Whether a mode, as stat gives it in octal, lets the group or others write.
others_write() { [ $((0$1 & 022)) != 0 ]; }

[ "$(uname -s)" = Linux ] || die "Linux only"
[ "$(id -u)" = 0 ] || die "run as root"

cmd=${1:-}
[ $# -gt 0 ] && shift
programs=""
work=""
runner_dir=""
runner_unit=""
mode=enforce
on_block=fail
secrets=""
while [ $# -gt 0 ]; do
	case $1 in
	--programs | --work | --runner-dir | --runner-unit | --mode | --on-block | --secret)
		[ $# -ge 2 ] || die "$1 needs a value"
		case $1 in
		--programs) programs=$2 ;;
		--work) work=$2 ;;
		--runner-dir) runner_dir=$2 ;;
		--runner-unit) runner_unit=$2 ;;
		--mode) mode=$2 ;;
		--on-block) on_block=$2 ;;
		--secret)
			printf '%s\n' "$2" | grep -Eqx '[A-Za-z_][A-Za-z0-9_]*' || die "--secret $2 is not a variable's name"
			secrets="$secrets $2"
			;;
		esac
		shift 2
		;;
	*) die "unknown argument $1" ;;
	esac
done
case $mode in enforce | observe) ;; *) die "--mode is enforce or observe" ;; esac
case $on_block in fail | tell) ;; *) die "--on-block is fail or tell" ;; esac
if [ -n "$runner_unit" ]; then
	# GitHub's page on running the runner as a service shows its units as
	# ^actions\.runner\..+\.service$; only safe characters are taken here.
	printf '%s\n' "$runner_unit" | grep -Eqx 'actions\.runner\.[A-Za-z0-9._@-]+\.service' || die "--runner-unit $runner_unit is not a runner's unit, actions.runner.*.service"
fi

# The runner's folder: a safe word, its real path, its account's, and with
# every folder above it root's or that account's, none a link and none
# writable by others but a sticky one, so no other account can put anything
# in its place. Sets runner_uid, runner_gid and runner_account.
check_runner_dir() {
	safe_path "$runner_dir" || die "--runner-dir $runner_dir is not a safe absolute path, two parts deep or more"
	[ -d "$runner_dir" ] || die "--runner-dir $runner_dir is not a folder"
	[ "$(realpath -e -- "$runner_dir")" = "$runner_dir" ] || die "--runner-dir $runner_dir is reached through a symbolic link, so its path is not its real path"
	runner_uid=$(stat -c %u "$runner_dir")
	runner_account=$(stat -c %U "$runner_dir")
	[ "$runner_uid" != 0 ] || die "--runner-dir $runner_dir is root's; a runner's folder is its account's"
	runner_gid=$(id -g "$runner_account" 2> /dev/null) || die "the runner folder's owner, uid $runner_uid, has no account"
	printf '%s\n' "$runner_account" | grep -Eqx '[A-Za-z0-9._][A-Za-z0-9._-]{0,63}' || die "the runner's account $runner_account is not a name guardd-linux's --account-allow takes"
	others_write "$(stat -c %a "$runner_dir")" && die "--runner-dir $runner_dir may be written by others than $runner_account"
	p=$runner_dir
	while [ "$p" != / ]; do
		p=$(dirname "$p")
		[ -L "$p" ] && die "$p, above the runner's folder, is a symbolic link"
		o=$(stat -c %u "$p")
		[ "$o" = 0 ] || [ "$o" = "$runner_uid" ] || die "$p, above the runner's folder, is owned by $(stat -c %U "$p"), neither root nor $runner_account"
		m=$(stat -c %a "$p")
		if others_write "$m" && [ $((0$m & 01000)) = 0 ]; then
			die "$p, above the runner's folder, may be written by others"
		fi
	done
	# The runner's folder and each folder above it that its account may
	# rename: one whose folder above is the account's, or a sticky one the
	# account may write while the folder is the account's. A step's session
	# could rename one and put a folder of its own in its place, which the
	# runner would then run, outside every session, at its next start; the
	# covers hold the closed files' names, not their places. Said at install and by the started hook, not refused,
	# since the runner's own layout, its folder in its account's home, is
	# such.
	renameable=""
	x=$runner_dir
	while [ "$x" != / ]; do
		up=$(dirname "$x")
		um=$(stat -c %a "$up")
		if [ "$(stat -c %u "$up")" = "$runner_uid" ] || { [ $((0$um & 01000)) != 0 ] && others_write "$um" && [ "$(stat -c %u "$x")" = "$runner_uid" ]; }; then
			renameable="$renameable $x"
		fi
		x=$up
	done
}

# The warning for a folder the runner's account may rename, `renameable`:
# one line, with no double quote, backslash or dollar, as the started hook
# repeats it inside double quotes.
renameable_warning() {
	echo "warning: $runner_account may rename $1, so a step could put a folder of its own in its place, which the runner would run outside every session at its next start; keep the runner's folder in a folder only root may change"
}

# The runner's .env, judged as root but never changed as root: a regular
# file of the runner's account's or root's, with one name, or not there.
check_env() {
	f=$runner_dir/.env
	if [ -L "$f" ]; then
		die "$f is a symbolic link; install.sh changes no file through a link, so it is left as it is"
	fi
	[ -e "$f" ] || return 0
	[ -f "$f" ] || die "$f is not a regular file, so it is left as it is"
	o=$(stat -c %u "$f")
	[ "$o" = "$runner_uid" ] || [ "$o" = 0 ] || die "$f is owned by $(stat -c %U "$f"), neither $runner_account nor root, so it is left as it is"
	[ "$(stat -c %h "$f")" = 1 ] || die "$f has more than one name, so it is left as it is"
}

# Change the runner's .env as the runner's account alone, with no groups:
# into a new file in the runner's folder, renamed over .env, so a link put
# in its place is replaced, never followed, and nothing is written that the
# account could not write itself. `add` sets Guard's two hooks, saying each
# other hook it replaces; `remove` takes out Guard's own lines alone,
# saying each other hook it leaves.
edit_env() {
	setpriv --reuid="$runner_uid" --regid="$runner_gid" --clear-groups sh -s "$runner_dir" "$1" "$BIN" << 'EDIT'
set -u
dir=$1
how=$2
bin=$3
cd -P -- "$dir" || exit 1
if [ -L .env ]; then
	echo "guard-install: $dir/.env is a symbolic link, so it is left as it is" >&2
	exit 1
fi
if [ ! -e .env ] && [ "$how" = remove ]; then
	exit 0
fi
new=$(mktemp .env.guard.XXXXXX) || exit 1
ours_started="ACTIONS_RUNNER_HOOK_JOB_STARTED=$bin/job-started.sh"
ours_completed="ACTIONS_RUNNER_HOOK_JOB_COMPLETED=$bin/job-completed.sh"
if [ -f .env ]; then
	chmod --reference=.env "$new" 2> /dev/null
	while IFS= read -r line || [ -n "$line" ]; do
		case $line in
		"$ours_started" | "$ours_completed") ;;
		ACTIONS_RUNNER_HOOK_JOB_STARTED=* | ACTIONS_RUNNER_HOOK_JOB_COMPLETED=*)
			if [ "$how" = add ]; then
				echo "guard-install: replaced the hook $line"
			else
				echo "guard-install: left the hook $line, which is not Guard's"
				printf '%s\n' "$line" >> "$new"
			fi
			;;
		*) printf '%s\n' "$line" >> "$new" ;;
		esac
	done < .env
fi
if [ "$how" = add ]; then
	printf '%s\n%s\n' "$ours_started" "$ours_completed" >> "$new"
fi
mv -f -- "$new" .env
EDIT
}

# Take guardd-linux's cgroup hierarchy away once the daemon has stopped, as
# guard-setup.sh's uninstall does (`release_lineage` there, which says why
# the mount is undone a moment after the removals): every process in a
# session's cgroup back to its root, each cgroup removed, the inner first,
# the mount undone, and the hierarchy waited for until the kernel ends it.
LINEAGE=/run/guard-linux-lineage
release_lineage() {
	[ -f "$LINEAGE/name" ] || return 0
	rl_name=$(head -n 1 "$LINEAGE/name")
	printf '%s\n' "$rl_name" | grep -Eqx 'guard-[0-9a-f]{32}' || return 1
	rl_m=$(mktemp -d "$LINEAGE/release.XXXXXX") || return 1
	if ! mount -t cgroup -o "none,name=$rl_name" guard-release "$rl_m" 2> /dev/null; then
		rmdir "$rl_m"
		return 1
	fi
	find "$rl_m" -mindepth 1 -type d | sort -r | while read -r rl_d; do
		while read -r rl_p; do
			printf '%s\n' "$rl_p" > "$rl_m/cgroup.procs" 2> /dev/null
		done < "$rl_d/cgroup.procs"
		rmdir "$rl_d"
	done
	rl_rest=$(find "$rl_m" -mindepth 1 -type d | wc -l)
	sleep 1
	umount "$rl_m"
	rl_i=0
	while grep -q "^[0-9]*:name=$rl_name:" /proc/self/cgroup && [ $rl_i -lt 50 ]; do
		rl_i=$((rl_i + 1))
		if [ $rl_i = 20 ] && mount -t cgroup -o "none,name=$rl_name" guard-release "$rl_m" 2> /dev/null; then
			umount "$rl_m"
		fi
		sleep 0.1
	done
	rmdir "$rl_m"
	[ "$rl_rest" = 0 ] || return 1
	if grep -q "^[0-9]*:name=$rl_name:" /proc/self/cgroup; then
		return 1
	fi
	rm -f "$LINEAGE/name"
	# The sign a daemon that ended itself left for its stand-in, among them.
	rmdir "$LINEAGE/standing-in" "$LINEAGE/mnt" "$LINEAGE" 2> /dev/null
	return 0
}

do_uninstall() {
	systemctl disable --now "$UNIT" 2> /dev/null
	# What guardd-linux made in /run while it ran, once it has stopped: the
	# control socket with the steps and R-032's two records kept beside it,
	# and the account socket; each file by name, no link followed, each
	# folder only once empty.
	if ! systemctl is-active --quiet "$UNIT" 2> /dev/null; then
		for un_f in "$CONTROL_SOCKET" "${CONTROL_SOCKET%/*}/steps" "${CONTROL_SOCKET%/*}/steps.new" \
			"${CONTROL_SOCKET%/*}/located" "${CONTROL_SOCKET%/*}/located.new" \
			"${CONTROL_SOCKET%/*}/refreshed" "${CONTROL_SOCKET%/*}/refreshed.new" "$ACCOUNT_SOCKET"; do
			if { [ -S "$un_f" ] || [ -f "$un_f" ]; } && [ ! -L "$un_f" ]; then
				rm -f -- "$un_f"
			fi
		done
		for un_d in "${CONTROL_SOCKET%/*}" "${ACCOUNT_SOCKET%/*}"; do
			if [ -d "$un_d" ] && [ ! -L "$un_d" ] && ! rmdir -- "$un_d" 2> /dev/null; then
				say "kept $un_d, which still holds: $(ls -A "$un_d" | tr '\n' ' ')"
			fi
		done
		# The pins of Guard's BPF programs, which go on refusing a session's
		# starts outside itself with no daemon: each link and map by its
		# name, then the folder, no link followed.
		if [ -d "$BPF_PINS" ] && [ ! -L "$BPF_PINS" ]; then
			for un_f in "$BPF_PINS"/link-* "$BPF_PINS"/map-*; do
				if [ -e "$un_f" ]; then
					rm -f -- "$un_f"
				fi
			done
			if ! rmdir -- "$BPF_PINS" 2> /dev/null; then
				say "kept $BPF_PINS, which still holds: $(ls -A "$BPF_PINS" | tr '\n' ' ')"
			fi
		fi
	fi
	release_lineage || say "guardd-linux's cgroup hierarchy could not be taken away; it ends at the next boot"
	rm -f "$UNIT_FILE"
	if [ -n "$runner_unit" ]; then
		rm -f "/etc/systemd/system/$runner_unit.d/guard.conf"
		# Left where the administrator has drop-ins of their own in it.
		rmdir -- "/etc/systemd/system/$runner_unit.d" 2> /dev/null
	fi
	if [ -n "$runner_dir" ]; then
		check_runner_dir
		check_env
		edit_env remove || die "the hooks could not be taken out of $runner_dir/.env"
	fi
	made=no
	[ ! -f "$DECISION_MADE" ] || made=yes
	log_made=no
	[ ! -f "$DECISION_LOG_MADE" ] || log_made=yes
	rm -rf /opt/guard
	# The decision log and its rotated files, once guardd-linux has stopped,
	# only where install made it; anything else in its folder is kept, and
	# the folder too unless install made it.
	removed_log=""
	if [ -d "$DECISION_DIR" ] && [ ! -L "$DECISION_DIR" ]; then
		if [ "$log_made" = yes ]; then
			rm -f "$DECISION_LOG" "$DECISION_LOG.1" "$DECISION_LOG.2" "$DECISION_LOG.3" "$DECISION_LOG.4" "$DECISION_LOG.5"
			removed_log=", its decision log"
		elif [ -e "$DECISION_LOG" ]; then
			say "kept $DECISION_LOG, which was there before install"
		fi
		# guardd-linux's record of the files it held under R-013, its
		# --held-file by default, and the probing tripwire's record of the
		# sessions it held beside the decision log, which
		# nothing reads once it is gone.
		for un_f in "$DECISION_DIR/held" "$DECISION_DIR/held.new" "$DECISION_DIR/held.failed" "$DECISION_DIR/tripwire.jsonl" "$DECISION_DIR/tripwire.jsonl.new"; do
			if [ -f "$un_f" ] && [ ! -L "$un_f" ]; then
				rm -f -- "$un_f"
			fi
		done
		if [ "$made" != yes ]; then
			say "kept $DECISION_DIR, which install did not make"
		elif ! rmdir "$DECISION_DIR" 2> /dev/null; then
			say "kept $DECISION_DIR, which still holds: $(ls -A "$DECISION_DIR" | tr '\n' ' ')"
		fi
	fi
	systemctl daemon-reload
	# Each part is made before the line, since an apostrophe in a word of a
	# parameter expansion inside double quotes is read as the start of a
	# quotation by the shell macOS ships as sh.
	removed_unit=""
	[ -z "$runner_unit" ] || removed_unit=", the drop-in for $runner_unit"
	removed_hooks=""
	[ -z "$runner_dir" ] || removed_hooks=" and Guard's hooks in $runner_dir/.env"
	say "removed guardd-linux, its unit, /opt/guard$removed_log$removed_unit$removed_hooks"
}

if [ "$cmd" = uninstall ]; then
	do_uninstall
	exit 0
fi
[ "$cmd" = install ] || die "usage: install.sh install --programs DIR --work FOLDER [...] | install.sh uninstall [...]"

[ "$(cat /proc/1/comm)" = systemd ] || die "the first process is not systemd"
[ "$(stat -f -c %T /sys/fs/cgroup)" = cgroup2fs ] || die "/sys/fs/cgroup is not a cgroup v2 hierarchy alone, which the account socket needs"
[ -n "$programs" ] || die "--programs is needed"
# The programs run as root, so the folder they come from must be root's
# alone, and every folder above it, and so must each program.
[ -d "$programs" ] && [ "$(realpath -e -- "$programs")" = "$programs" ] || die "--programs $programs is not a folder named by its real path"
p=$programs
while :; do
	if [ "$(stat -c %u "$p")" != 0 ] || others_write "$(stat -c %a "$p")"; then
		die "--programs $programs is not in folders root's alone: $p is $(stat -c %U "$p")'s, mode $(stat -c %a "$p")"
	fi
	[ "$p" = / ] && break
	p=$(dirname "$p")
done
for f in guardd-linux guard-session; do
	[ -f "$programs/$f" ] && [ ! -L "$programs/$f" ] && [ -x "$programs/$f" ] || die "no $f in $programs: build it with cargo build --release -p linux-client"
	if [ "$(stat -c %u "$programs/$f")" != 0 ] || others_write "$(stat -c %a "$programs/$f")"; then
		die "$programs/$f is not a file root's alone"
	fi
done
"$programs/guardd-linux" --help 2> /dev/null | grep -q -- '--decision-log' || die "$programs/guardd-linux takes no --decision-log: build it from this tree"
[ -n "$work" ] || die "--work is needed"
safe_path "$work" || die "--work $work is not a safe absolute path, two parts deep or more"
[ -d "$work" ] || die "--work $work is not a folder"
[ "$(realpath -e -- "$work")" = "$work" ] || die "--work $work is reached through a symbolic link, so its path is not its real path"
closed=$work/_temp
runner_closed=""
# Set by check_runner_dir; none without a runner's folder.
renameable=""
if [ -n "$runner_dir" ]; then
	check_runner_dir
	check_env
	[ "$work" != "$runner_dir" ] || die "--work is the runner's folder itself, which is closed to sessions but for its work folder"
fi

# The programs, root's alone, in folders only root may write. A running
# guardd-linux is not stopped first: install replaces each program by a new
# file, and the restart below takes it.
install -d -m 0755 -o root -g root /opt/guard "$BIN" || die "cannot make $BIN"
for f in guardd-linux guard-session; do
	install -m 0755 -o root -g root "$programs/$f" "$BIN/$f" || die "cannot install $f"
done
# The decision log's folder, root's alone, made if missing; guardd-linux
# makes the file, mode 600, and refuses a folder that is not root's alone.
# A folder made here is marked in /opt/guard, so uninstall removes it once
# empty; one found is left, since other parts of Guard may keep files there.
if [ ! -d "$DECISION_DIR" ]; then
	install -d -m 0700 -o root -g root "$DECISION_DIR" || die "cannot make $DECISION_DIR"
	: > "$DECISION_MADE"
fi
# The log too: one found is another's, which uninstall leaves; one this
# install's guardd-linux makes is marked, and so removed. Kept across an
# upgrade, which finds the log this install made.
if [ ! -e "$DECISION_LOG" ] && [ ! -L "$DECISION_LOG" ]; then
	: > "$DECISION_LOG_MADE"
fi

# The runner's .env, as its account, then what of its folder is closed.
if [ -n "$runner_dir" ]; then
	edit_env add || die "the hooks could not be set in $runner_dir/.env"
	check_env
	say "the hooks are set in $runner_dir/.env, as $runner_account; the runner reads it when it starts again"
	for f in $RUNNER_FILES; do
		q=$runner_dir/$f
		if [ -L "$q" ]; then
			say "warning: $q is a symbolic link, so it is not closed to sessions"
		elif [ -e "$q" ]; then
			case "$work/" in "$q"/*) die "--work $work is inside $q, which is closed to sessions" ;; esac
			runner_closed="$runner_closed $q"
		fi
	done
	if sudo -n -l -U "$runner_account" 2> /dev/null | grep -q 'may run the following'; then
		say "warning: $runner_account may use sudo; a self-hosted runner's account should not, and its steps then take the sudo route only where the account socket refuses"
	fi
fi

# guard-shell: each run step that takes the job's default shell as a
# session, as the action's guard-shell does, without the action. In enforce
# mode the runner's temporary folder is hidden but for the step's script,
# and so is each of the runner's own files that is there when the step
# starts. The artifacts list is not kept readable here: whether the runner
# holds to its page's word that a step cannot change GITHUB_ARTIFACTS_LIST
# for later ones is unverified, so a path it names is not trusted.
# In observe mode nothing is hidden, but each of those paths is named with
# --observed, so that guard-session tells an artifact declaration of a file
# there, which in enforce mode it refuses.
args=" --on-block '$on_block'"
for n in $secrets; do args="$args --secret '$n'"; done
if [ "$mode" = enforce ]; then hide=--closed; else hide=--observed; fi
args="$args $hide '$closed'"
runner_list=""
for q in $runner_closed; do runner_list="$runner_list '$q'"; done
cat > "$BIN/guard-shell.new" << EOF
#!/bin/sh
# Guard's shell for this self-hosted runner's run steps, written by
# packaging/linux/selfhosted/install.sh. A workflow names it as its jobs'
# default shell:
#   defaults: { run: { shell: $BIN/guard-shell {0} } }
# guard-session asks guardd-linux, at its account socket, to make each
# step's session as root, run as the runner's account with every measure.
# guardd-linux refuses a step's start of a coding agent unless the workflow
# allows agents, by naming the shell as $BIN/guard-shell --allow-agents {0}.
agents=""
if [ "\$#" -eq 2 ] && [ "\$1" = --allow-agents ]; then
	agents=--allow-agents
	shift
fi
if [ "\$#" -ne 1 ]; then
	echo "guard-shell: give the step's script, as the shell template's {0}, after --allow-agents if the workflow allows agents" >&2
	exit 125
fi
script=\$1
case \$script in
	/*) ;;
	*)
		echo "guard-shell: the step's script is an absolute path, as the runner gives it" >&2
		exit 125
		;;
esac
set --$args
# The runner's own files closed to the step, each that is there.
for p in$runner_list; do
	if [ -e "\$p" ]; then
		set -- "\$@" $hide "\$p"
	fi
done
# shellcheck disable=SC2086
exec $BIN/guard-session "\$@" \$agents --readable "\$script" -- bash --noprofile --norc -eo pipefail "\$script"
EOF
# Each folder the runner's account may rename, said again at every job,
# whatever guardd-linux holds: its BPF place
# programs hold the folders above the closed paths from the scripts and
# agents a step starts, but not from the step's own commands, which a PID
# namespace holds and no cgroup.
hook_warn=""
for x in $renameable; do
	hook_warn="${hook_warn}echo \"guard: $(renameable_warning "$x")\" >&2
"
done
# The job-started hook, with $1 said at every job before anything else.
write_started() {
	cat > "$BIN/job-started.sh.new" << EOF
#!/bin/sh
# Guard's job-started hook, ACTIONS_RUNNER_HOOK_JOB_STARTED, written by
# install.sh. It opens
# this runner's job record in guardd-linux, then makes one session with
# every measure, as the action's pre does, giving it what each step's is
# given, each that is there now: if either fails, the job does not run.
# In enforce mode that session closes those paths, so a path the
# kernel will not cover fails the job here, saying which, rather than every
# step; in observe mode it names them, and nothing is covered, in it or in
# any step.
${1}$BIN/guard-session --job-started || exit 1
set --
for p in '$closed'$runner_list; do
	if [ -e "\$p" ]; then
		set -- "\$@" $hide "\$p"
	fi
done
if ! $BIN/guard-session "\$@" -- true; then
	echo "guard: a session could not be made with every measure, so the job does not run" >&2
	exit 1
fi
EOF
}
write_started "$hook_warn"
cat > "$BIN/job-completed.sh.new" << EOF
#!/bin/sh
# Guard's job-completed hook, ACTIONS_RUNNER_HOOK_JOB_COMPLETED, written by
# install.sh. It ends this runner's job record and tells each refusal as a
# workflow command. It fails when the record is gone, since guardd-
# linux then restarted during the job or never opened it, when the record
# was ended or opened again during the job, and, with on-block fail, when
# anything was refused in enforce mode. Whether the hook's failure fails
# the job is not stated on GitHub's page on such hooks (unverified).
code=0
$BIN/guard-session --job-completed || code=\$?
if [ "\$code" = 1 ] && [ '$on_block' = tell ]; then
	exit 0
fi
exit "\$code"
EOF
for f in guard-shell job-started.sh job-completed.sh; do
	chown root:root "$BIN/$f.new"
	chmod 0755 "$BIN/$f.new"
	mv -f "$BIN/$f.new" "$BIN/$f"
done

# The service, modelled on packaging/linux/guardd-linux.service.
closing=" --closed $closed"
for q in $runner_closed; do closing="$closing --closed $q"; done
# The account socket answers the runner's account alone, the runner folder's
# owner; with no --runner-dir, no account.
allowing=""
answers="no account, as no --runner-dir names the runner's"
if [ -n "$runner_dir" ]; then
	allowing=" --account-allow $runner_account"
	answers="$runner_account alone"
fi
cat > "$UNIT_FILE.new" << EOF
# Guard for this self-hosted runner: guardd-linux as root's service,
# written by packaging/linux/selfhosted/install.sh. The runner's unit
# wants it and starts after it.
# fanotify lets every open still waiting through when its listener ends, so
# systemd starts it again at once, however often it ends.

[Unit]
Description=Guard for a self-hosted runner: guardd-linux (prototype)
After=local-fs.target
# Never give up restarting it.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=$BIN/guardd-linux --$mode --marks filesystem --default-roots --stats-every 60 --decision-log $DECISION_LOG --account-socket $ACCOUNT_SOCKET$allowing$closing
Restart=always
RestartSec=0
# Its own process alone is ended with it: a daemon that ends itself, stuck,
# first starts what refuses a session its files until the next one judges.
KillMode=process
# Each event waiting for its answer holds a descriptor.
LimitNOFILE=1048576
# The last process the kernel ends when memory runs out. A step made
# through the account socket takes the asking process's own instead.
OOMScoreAdjust=-1000
# Its share of the processors while others keep them busy: ten times the usual
# against the system's other services, and a priority over what shares its
# cgroup or, with no cpu controller, its autogroup. Neither weighs it against a
# login's own slice, which has as much as the system's. Set by systemd, so the
# daemon needs no capability for them.
CPUWeight=1000
Nice=-10
StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=0

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT_FILE.new"
mv -f "$UNIT_FILE.new" "$UNIT_FILE"

if [ -n "$runner_unit" ]; then
	mkdir -p "/etc/systemd/system/$runner_unit.d"
	cat > "/etc/systemd/system/$runner_unit.d/guard.conf.new" << EOF
# Written by Guard's install.sh: the runner starts after guardd-linux, and
# wants it. Wants= rather than Requires=, so that stopping or
# restarting guardd-linux, as an upgrade does, does not stop the runner; a
# job that starts while guardd-linux is not running fails at its
# job-started hook instead.
[Unit]
Wants=$UNIT
After=$UNIT
EOF
	chmod 0644 "/etc/systemd/system/$runner_unit.d/guard.conf.new"
	mv -f "/etc/systemd/system/$runner_unit.d/guard.conf.new" "/etc/systemd/system/$runner_unit.d/guard.conf"
	say "the runner's unit $runner_unit now starts after $UNIT and wants it"
fi

systemctl daemon-reload
systemctl enable "$UNIT" > /dev/null 2>&1 || die "cannot enable $UNIT"
if systemctl is-active --quiet "$UNIT"; then
	say "restarting the guardd-linux running now, to upgrade it: a step it makes for an account without sudo, running now, ends"
fi
systemctl restart "$UNIT" || die "cannot start $UNIT"
i=0
while [ $i -lt 100 ]; do
	inv=$(systemctl show -p InvocationID --value "$UNIT")
	if [ -n "$inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2> /dev/null | grep -q 'account socket at'; then
		say "guardd-linux runs in $mode mode with its account socket at $ACCOUNT_SOCKET, answering $answers, closing $closed$runner_closed to sessions"
		# Each folder the runner's account may rename, whatever guardd-linux
		# holds: a step's own commands are held by no cgroup, so its BPF
		# place programs do not keep them from renaming one; the started
		# hook says it at every job too.
		for x in $renameable; do
			say "$(renameable_warning "$x")"
		done
		exit 0
	fi
	sleep 0.1
	i=$((i + 1))
done
journalctl -q --no-pager -o cat -u "$UNIT" | tail -n 20
die "guardd-linux did not start with its account socket"
