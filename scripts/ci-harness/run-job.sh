#!/bin/sh
# Runs one job description of the CI harness in the Ubuntu VM linux-spike,
# as root, never on a physical
# machine. Linux only.
#
# It makes the runner's account, ci-runner, with passwordless sudo, as a
# hosted runner's user has ("(ALL) NOPASSWD: ALL"), in each group a hosted
# runner's user was found in (adm, users, docker, systemd-journal) that exists here. It stages, in a
# folder only root can write: the harness; Guard's action with the programs
# built at $SRC/target/release and their SHA256SUMS, as action/README.md says
# a release would add them; the stand-in actions; and the stand-in
# repository, made of scripts/ci-harness/standin/app, the Linux checks' stand-in
# npm package and the stand-in install script. It runs the job as ci-runner
# with scripts/ci-harness/runner.js, then removes what the job made: Guard's
# unit and /opt/guard, the account's processes, its work folder, the stand-in
# runner's, the stage and the sudo rule, as a hosted runner's virtual machine
# ends with its job. Before that, after the job called ordinary, it runs
# standin/claims.js, which starts runners at once with Guard's action.
# Stand-ins only: every secret is a value made at run time, and nothing is
# downloaded.
#
# A job whose description says "runner": "self-hosted" runs on a stand-in
# self-hosted runner instead: the
# account gets no sudo rule, Guard is installed as a service by
# packaging/linux/selfhosted/install.sh, closing the work folder's _temp,
# with its account socket, and runner.js gets the runner's two hooks in its
# environment, as ACTIONS_RUNNER_HOOK_JOB_STARTED and _COMPLETED. No real
# runner is downloaded or registered. At the end install.sh uninstall
# removes the service, as end_job removes the rest.
#
# Usage, as root:
#   run-job.sh JOB.json [OUT]   run one job; OUT defaults to
#                               /tmp/ci-harness-results/NAME-TIME
#   run-job.sh clean            remove everything above, and the account
# Environment: SRC, the repository, default /home/admin/guard-src.
# The status is runner.js's: 0 when the job showed all its description
# expects, 1 when it did not, 2 when it could not run; and 1 when claims.js
# failed.
set -u

SRC=${SRC:-/home/admin/guard-src}
ACCOUNT=ci-runner
STAGE=/opt/ci-harness
SUDOERS=/etc/sudoers.d/ci-harness
UNIT=guardd-linux-ci.service
UNIT_FILE=/run/systemd/system/$UNIT
GUARD=/opt/guard
JOBPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
INSTALL=$SRC/packaging/linux/selfhosted/install.sh
# The stand-in self-hosted runner's systemd unit, named as svc.sh names a
# runner's; it only sleeps.
RUNNER_UNIT=actions.runner.guard-harness.service
RUNNER_UNIT_FILE=/etc/systemd/system/$RUNNER_UNIT
kind=hosted

say() { printf 'run-job: %s\n' "$*"; }
die() {
	printf 'run-job: %s\n' "$*" >&2
	exit 2
}

[ "$(uname -s)" = Linux ] || die "Linux only: run it in the VM linux-spike"
[ "$(id -u)" = 0 ] || die "run as root"

home_of() { getent passwd "$ACCOUNT" | cut -d: -f6; }

# What a job leaves, removed as the end of a hosted runner's virtual machine
# would remove it.
end_job() {
	if [ "$kind" = self-hosted ]; then
		rd=""
		id "$ACCOUNT" > /dev/null 2>&1 && rd="$(home_of)/work/actions-runner"
		if [ -n "$rd" ] && [ -d "$rd" ]; then
			sh "$INSTALL" uninstall --runner-dir "$rd" --runner-unit "$RUNNER_UNIT"
		else
			sh "$INSTALL" uninstall --runner-unit "$RUNNER_UNIT"
		fi
		systemctl stop "$RUNNER_UNIT" 2> /dev/null
		rm -f "$RUNNER_UNIT_FILE"
	fi
	if systemctl is-active --quiet "$UNIT"; then
		say "guardd-linux was still running after the job; stopping it"
		systemctl stop "$UNIT"
	fi
	rm -f "$UNIT_FILE" "$UNIT_FILE.new" /run/guard-ci-job.json /run/guard-ci-job.json.new /run/guard-ci-job.lock
	systemctl daemon-reload
	# On a hosted runner, what the daemon made at its start and leaves at its
	# stop, which the end of the runner's virtual machine removes: the
	# control socket with the steps and R-032's two records kept beside it,
	# the account socket, and its record of held files, each by name, their
	# folders once empty. A
	# self-hosted runner's are its uninstall's, which install.sh removes, so
	# they are left to it, for the release check to find if it does not.
	if [ "$kind" = hosted ] && ! pgrep -x guardd-linux > /dev/null; then
		rm -f /run/guard-linux/control.sock /run/guard-linux/steps /run/guard-linux/steps.new \
			/run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new \
			/run/guard-linux-account/account.sock \
			/var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed
		rmdir /run/guard-linux /run/guard-linux-account /var/lib/guard-linux 2> /dev/null
	fi
	# The pins of Guard's BPF programs, which a hosted runner's machine
	# takes with it as it ends; a self-hosted runner's uninstall removes its
	# own, so they are left for it there, and the release check's left finds
	# any it did not.
	pins=/sys/fs/bpf/guard-linux
	if [ "$kind" != self-hosted ] && [ -d "$pins" ] && [ ! -L "$pins" ]; then
		for p in "$pins"/link-* "$pins"/map-*; do
			if [ -e "$p" ]; then
				rm -f -- "$p"
			fi
		done
		rmdir -- "$pins" 2> /dev/null || say "kept $pins, which still holds: $(ls -A "$pins" | tr '\n' ' ')"
	fi
	if id "$ACCOUNT" > /dev/null 2>&1; then
		left=$(pgrep -u "$ACCOUNT" -l | tr '\n' ' ')
		if [ -n "$left" ]; then
			say "processes of $ACCOUNT left after the job, now killed: $left"
			pkill -KILL -u "$ACCOUNT"
		fi
		# The work folder, the stand-in runner's folder inside it, only below
		# the account's own home, /home/ci-runner, and never anywhere else.
		h=$(home_of)
		if [ -n "$h" ] && [ "$h" = "/home/$ACCOUNT" ] && [ -d "$h" ]; then
			rm -rf "${h:?}/work"
			# The runner's own folder, which a hosted job has beside it.
			rm -f "$h/actions-runner/externals/node24/bin/node"
			(cd "$h" && rmdir -p actions-runner/externals/node24/bin actions-runner/bin 2> /dev/null)
			[ ! -d "$h/actions-runner" ] || say "kept $h/actions-runner, which holds more than was put there"
		else
			say "the home folder of $ACCOUNT is ${h:-(none)}, not /home/$ACCOUNT, so nothing in it is removed"
		fi
	fi
	rm -rf "$GUARD" "$STAGE"
	rm -f "$SUDOERS"
}

if [ "${1:-}" = clean ]; then
	{ [ -f /etc/systemd/system/guardd-linux.service ] || [ -f "$RUNNER_UNIT_FILE" ]; } && kind=self-hosted
	end_job
	if id "$ACCOUNT" > /dev/null 2>&1; then
		userdel -r "$ACCOUNT" 2> /dev/null
		say "removed the account $ACCOUNT"
	fi
	say "clean"
	exit 0
fi

job=${1:-}
[ -n "$job" ] || die "usage: run-job.sh JOB.json [OUT] | run-job.sh clean"
[ -f "$job" ] || die "no job description at $job"
name=$(basename "$job" .json)
for f in guardd-linux guard-session; do
	[ -x "$SRC/target/release/$f" ] || die "no $SRC/target/release/$f: build it first with cargo build --release -p linux-client"
done
for tool in node npm python3; do
	PATH=$JOBPATH command -v "$tool" > /dev/null || die "no $tool in $JOBPATH, which the jobs need; installing it is a download into the VM"
done
for tool in systemctl sudo visudo runuser sha256sum useradd usermod userdel pgrep pkill getent; do
	command -v "$tool" > /dev/null || die "no $tool"
done
[ "$(cat /proc/1/comm)" = systemd ] || die "the first process is not systemd"
if pgrep -x guardd-linux > /dev/null; then
	die "a guardd-linux is already running, perhaps a check's (daemon-check.sh cleanup stops it); stop it first"
fi
for p in "$GUARD" "$UNIT_FILE" "$STAGE" "$SUDOERS" /etc/systemd/system/guardd-linux.service "$RUNNER_UNIT_FILE"; do
	[ -e "$p" ] && die "$p is already there, from an earlier run or something else; run-job.sh clean removes it"
done
kind=$(PATH=$JOBPATH node -e 'const j = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.stdout.write((j.harness && j.harness.runner) || "hosted")' "$job") || die "cannot read the job description's runner"
case $kind in hosted | self-hosted) ;; *) die "the job's runner is hosted or self-hosted, not $kind" ;; esac
layout=$(PATH=$JOBPATH node -e 'const j = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.stdout.write((j.harness && j.harness.work) || "beside-runner")' "$job") || die "cannot read where the job's work folder is"
case $layout in beside-runner | inside-runner) ;; *) die "the job's work folder is beside-runner or inside-runner, not $layout" ;; esac

# The runner's account.
if ! id "$ACCOUNT" > /dev/null 2>&1; then
	useradd -m -s /bin/bash "$ACCOUNT" || die "could not make the account $ACCOUNT"
	say "made the account $ACCOUNT"
fi
HOMEDIR=$(home_of)
[ "$HOMEDIR" = "/home/$ACCOUNT" ] && [ -d "$HOMEDIR" ] || die "$ACCOUNT's home folder is ${HOMEDIR:-(none)}, not /home/$ACCOUNT, which the harness removes the work folder from"
groups=""
for g in adm users docker systemd-journal; do
	if getent group "$g" > /dev/null; then
		usermod -aG "$g" "$ACCOUNT"
		groups="$groups $g"
	fi
done
say "$ACCOUNT is in the hosted runner's groups found here:${groups:- none}"
getent group docker > /dev/null || say "no docker group in this VM, so none to join"
# A stand-in coding agent, dash, where guardd-linux's default roots name
# Claude Code's native binary in any home: a job's step may start it only
# if its workflow allows agents.
runuser -u "$ACCOUNT" -- mkdir -p "$HOMEDIR/.local/share/claude/versions" || die "could not make the stand-in agent's folder"
install -m 0755 -o "$ACCOUNT" -g "$(id -g "$ACCOUNT")" /bin/dash "$HOMEDIR/.local/share/claude/versions/0.0.0-stand-in" || die "could not place the stand-in agent"
rm -rf "${HOMEDIR:?}/work"
WORK=$HOMEDIR/work

trap end_job EXIT
trap 'exit 130' INT TERM

if [ "$kind" = hosted ]; then
	rule=$(mktemp)
	printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$ACCOUNT" > "$rule"
	if ! visudo -cqf "$rule"; then
		rm -f "$rule"
		die "the sudo rule did not pass visudo"
	fi
	install -m 0440 -o root -g root "$rule" "$SUDOERS"
	rm -f "$rule"
	say "$ACCOUNT may use sudo without a password: $(sudo -l -U "$ACCOUNT" | tail -n 1 | sed 's/^ *//')"
else
	if sudo -n -l -U "$ACCOUNT" 2> /dev/null | grep -q 'may run the following'; then
		die "$ACCOUNT may use sudo, which a self-hosted runner's account here must not"
	fi
	say "$ACCOUNT may not use sudo: $(sudo -n -l -U "$ACCOUNT" 2>&1 | tail -n 1 | sed 's/^ *//')"
	# The stand-in runner's folder, the account's, laid out as GitHub's
	# runner keeps its own: a .env with an
	# administrator's own line, decoy registration files, the programs'
	# folders, and its work folder, empty, for the service to close its _temp
	# before the job makes it. It is inside the harness's work folder, which
	# end_job removes. Its unit, named as svc.sh names a runner's, only
	# sleeps.
	RDIR=$HOMEDIR/work/actions-runner
	WORK=$RDIR/_work
	as_runner() { setpriv --reuid="$(id -u "$ACCOUNT")" --regid="$(id -g "$ACCOUNT")" --clear-groups "$@"; }
	as_runner mkdir -p "$WORK" "$RDIR/bin" "$RDIR/externals" "$RDIR/_diag"
	as_runner sh -c 'for f in .runner .credentials .credentials_rsaparams; do echo "decoy, not a credential" > "$1/$f"; done
		echo /usr/bin:/bin > "$1/.path"
		echo "#!/bin/sh" > "$1/run.sh"
		echo "decoy program" > "$1/bin/Runner.Listener"
		echo LANG=C.UTF-8 > "$1/.env"' sh "$RDIR"
	cat > "$RUNNER_UNIT_FILE" << EOF
[Unit]
Description=A stand-in for a self-hosted runner's unit, for the CI harness

[Service]
User=$ACCOUNT
ExecStart=/bin/sleep infinity
EOF
	systemctl daemon-reload
	systemctl start "$RUNNER_UNIT" || die "the stand-in runner's unit did not start"
fi

# The stage, root's alone.
arch=$(uname -m)
mkdir -p "$STAGE/jobs" "$STAGE/actions/guard/bin/$arch" "$STAGE/server/stand-in/app/probe"
cp -R "$SRC/scripts/ci-harness" "$STAGE/harness"
cp "$job" "$STAGE/jobs/$name.json"
cp "$SRC/action/package.json" "$SRC/action/action.yml" "$SRC/action/pre.js" "$SRC/action/main.js" "$SRC/action/post.js" "$STAGE/actions/guard/"
cp -R "$SRC/action/lib" "$STAGE/actions/guard/lib"
cp "$SRC/target/release/guardd-linux" "$SRC/target/release/guard-session" "$STAGE/actions/guard/bin/$arch/"
(cd "$STAGE/actions/guard/bin" && sha256sum "$arch/guardd-linux" "$arch/guard-session" > SHA256SUMS) || die "could not write SHA256SUMS"
app=$STAGE/server/stand-in/app
cp -R "$SRC/scripts/ci-harness/standin/app/." "$app/"
cp -R "$SRC/scripts/linux/standin/npm" "$app/standin-npm"
cp "$SRC/scripts/ci-harness/standin/reach.py" "$SRC/scripts/ci-harness/standin/hold.py" "$SRC/scripts/ci-harness/standin/writable.py" "$app/probe/"
chmod 0755 "$app/probe/reach.py" "$app/probe/hold.py" "$app/probe/writable.py"
chown -R root:root "$STAGE"
chmod -R u+rwX,go+rX,go-w "$STAGE"
say "staged in $STAGE: Guard's action with $(wc -l < "$STAGE/actions/guard/bin/SHA256SUMS" | tr -d " ") programs for $arch, the stand-in actions and repository"

hooks=""
if [ "$kind" = self-hosted ]; then
	# Guard installed from the programs staged root's alone, as install.sh
	# asks, with the runner's folder and unit.
	sh "$INSTALL" install --programs "$STAGE/actions/guard/bin/$arch" --work "$WORK" --runner-dir "$RDIR" --runner-unit "$RUNNER_UNIT" \
		--mode enforce --on-block fail --secret DEPLOY_TOKEN --secret SERVICE_CONN --secret NODE_AUTH_TOKEN || die "Guard's self-hosted install failed"
	systemctl is-active --quiet "$RUNNER_UNIT" || die "the stand-in runner's unit is not active after the install"
	# The hooks as the runner takes them, from its folder's .env.
	hooks=$(grep -E '^ACTIONS_RUNNER_HOOK_JOB_(STARTED|COMPLETED)=/[A-Za-z0-9._/-]+$' "$RDIR/.env" | tr '\n' ' ')
	[ "$(printf '%s\n' $hooks | grep -c .)" = 2 ] || die "the runner's .env does not name both hooks"
	say "the hooks, read from the runner's .env: $hooks"
fi

OUT=${2:-/tmp/ci-harness-results/$name-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT"
chown "$ACCOUNT" "$OUT"
chmod 0755 "$OUT"

node=$(PATH=$JOBPATH command -v node)
if [ "$kind" = hosted ]; then
	# The runner's own node, the account's, in the runner's externals.
	# Beside the work folder, which runner.js takes only when it is empty.
	RDIR=$HOMEDIR/actions-runner
	if [ "$layout" = inside-runner ]; then
		# As a self-hosted runner has it, in the folder end_job removes.
		RDIR=$HOMEDIR/work/actions-runner
		WORK=$RDIR/_work
	fi
	runuser -u "$ACCOUNT" -- mkdir -p "$RDIR/bin" "$RDIR/externals/node24/bin" || die "could not make the runner's folder"
	install -m 0755 -o "$ACCOUNT" -g "$(id -g "$ACCOUNT")" "$(readlink -f "$node")" "$RDIR/externals/node24/bin/node" || die "could not place the runner's node"
	node=$RDIR/externals/node24/bin/node
fi
say "running $name as $ACCOUNT with $node ($("$node" --version)), npm $(PATH=$JOBPATH npm --version), $(python3 --version)"
# shellcheck disable=SC2086 # $hooks is two words, or none.
runuser -u "$ACCOUNT" -- env -i HOME="$HOMEDIR" USER="$ACCOUNT" LOGNAME="$ACCOUNT" SHELL=/bin/bash \
	PATH="$JOBPATH" LANG=C.UTF-8 $hooks \
	"$node" "$STAGE/harness/runner.js" --job "$STAGE/jobs/$name.json" --work "$WORK" --out "$OUT" \
	--server "$STAGE/server" \
	--action guard="$STAGE/actions/guard" \
	--action stand-in/checkout="$STAGE/harness/actions/checkout" \
	--action stand-in/setup-node="$STAGE/harness/actions/setup-node"
status=$?
say "runner.js ended with status $status; the job's log is $OUT/job.log, its summary $OUT/summary.md"
if [ "$name" = ordinary ]; then
	# With nothing left of the job: one job at a time has Guard's action.
	runuser -u "$ACCOUNT" -- env -i HOME="$HOMEDIR" PATH="$JOBPATH" LANG=C.UTF-8 \
		timeout -k 10 600 "$node" "$STAGE/harness/standin/claims.js" "$STAGE/actions/guard" "$WORK/_claims" || status=1
fi
exit $status
