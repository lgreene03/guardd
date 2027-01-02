#!/bin/sh
# Checks packaging/linux/selfhosted/install.sh in the Ubuntu VM
# linux-spike, as root, never on a physical
# machine, against a stand-in runner: an account with no sudo rule, its
# runner folder with decoy registration files, and a stand-in systemd unit
# named as svc.sh names a runner's, which only sleeps. Nothing is downloaded
# and no runner is registered. It covers links and odd files in the runner's
# folder, the runner's folder closed to sessions, the programs' folder and
# the runner left running across an upgrade. Each case prints "pass:" or "FAIL:"; the last line
# counts the failures. It removes everything it made, the account included.
# Usage, as root: install-check.sh; SRC names the repository, default
# /home/admin/guard-src, with guardd-linux and guard-session built.
set -u
SRC=${SRC:-/home/admin/guard-src}
INSTALL=$SRC/packaging/linux/selfhosted/install.sh
ACCOUNT=guard-runner
RUNNER_UNIT=actions.runner.guard-check.service
RUNNER_UNIT_FILE=/etc/systemd/system/$RUNNER_UNIT
PROGRAMS=/opt/guard-check-programs
TARGET=/etc/guard-check-sr1-target
EXISTING=/etc/guard-check-sr1-existing
fails=0
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
check() {
	label=$1
	shift
	if "$@"; then pass "$label"; else fail "$label"; fi
}
not() { ! "$@"; }
# refused TEXT DESCRIPTION ARGS...: install.sh install ARGS fails, saying TEXT.
refused() {
	text=$1
	desc=$2
	shift 2
	out=$(sh "$INSTALL" install "$@" 2>&1)
	rc=$?
	if [ $rc -ne 0 ] && printf '%s\n' "$out" | grep -q -F -- "$text"; then
		pass "$desc: $(printf '%s\n' "$out" | tail -n 1)"
	else
		fail "$desc: exit $rc: $out"
	fi
}

[ "$(id -u)" = 0 ] || { echo "install-check: run as root"; exit 2; }
if pgrep -x guardd-linux > /dev/null || [ -e /opt/guard ] || [ -e /etc/systemd/system/guardd-linux.service ]; then
	echo "install-check: a guardd-linux, /opt/guard or its unit is already here; remove it first"
	exit 2
fi
for f in guardd-linux guard-session; do
	[ -x "$SRC/target/release/$f" ] || { echo "install-check: build $f first"; exit 2; }
done
# The decision log's folder, which may hold other parts of Guard's files:
# each entry's mode, owner, size and digest, or that it is absent. Uninstall
# must leave it as install found it.
DECISION_DIR=/var/lib/guard-linux
decision_dir() {
	if [ -d "$DECISION_DIR" ]; then
		find "$DECISION_DIR" -printf '%M %u %g %s %p\n' | sort
		find "$DECISION_DIR" -type f -exec sha256sum {} + | sort
	else
		echo "absent"
	fi
}
decision_before=$(decision_dir)

cleanup() {
	sh "$INSTALL" uninstall --runner-dir "${rdir:-/nonexistent}" --runner-unit "$RUNNER_UNIT" > /dev/null 2>&1
	systemctl stop "$RUNNER_UNIT" 2> /dev/null
	rm -f "$RUNNER_UNIT_FILE"
	rm -rf "/etc/systemd/system/$RUNNER_UNIT.d"
	systemctl daemon-reload
	pkill -KILL -u "$ACCOUNT" 2> /dev/null
	userdel -r "$ACCOUNT" > /dev/null 2>&1
	rm -rf "$PROGRAMS" "$TARGET" "$EXISTING"
}
trap cleanup EXIT

# The programs, root's alone, as install.sh now asks.
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$SRC/target/release/guard-session" "$PROGRAMS/"
# The stand-in runner.
userdel -r "$ACCOUNT" > /dev/null 2>&1
useradd -m -s /bin/sh "$ACCOUNT" || exit 2
home=$(getent passwd "$ACCOUNT" | cut -d: -f6)
rdir=$home/actions-runner
work=$rdir/_work
as_runner() { setpriv --reuid="$(id -u "$ACCOUNT")" --regid="$(id -g "$ACCOUNT")" --clear-groups "$@"; }
as_runner mkdir -p "$work" "$rdir/bin" "$rdir/externals" "$rdir/_diag"
for f in .runner .credentials .credentials_rsaparams; do
	as_runner sh -c 'echo "decoy, not a credential" > "$1"' sh "$rdir/$f"
done
as_runner sh -c 'echo /usr/bin:/bin > "$1"; echo "#!/bin/sh" > "$2"; echo "decoy program" > "$3"' sh "$rdir/.path" "$rdir/run.sh" "$rdir/bin/Runner.Listener"
cat > "$RUNNER_UNIT_FILE" << EOF
[Unit]
Description=A stand-in for a self-hosted runner's unit, for install-check.sh

[Service]
User=$ACCOUNT
ExecStart=/bin/sleep infinity
EOF
systemctl daemon-reload
systemctl start "$RUNNER_UNIT"
check "the stand-in runner's unit is active" systemctl is-active --quiet "$RUNNER_UNIT"
check "the runner's account may not use sudo" not sh -c "sudo -n -l -U $ACCOUNT 2> /dev/null | grep -q 'may run the following'"
common="--programs $PROGRAMS --work $work --runner-dir $rdir --runner-unit $RUNNER_UNIT --secret DEPLOY_TOKEN"

echo "== SR-1: links and odd files in the runner's folder"
# .env a link to a file root reads, not there yet: root must not make it.
as_runner ln -s "$TARGET" "$rdir/.env"
# shellcheck disable=SC2086 # $common is the options, word by word.
refused "is a symbolic link" "a .env that is a link to a file not there is refused" $common
check "and the link's target was not made" not test -e "$TARGET"
check "and .env is still the link" test -L "$rdir/.env"
# .env a link to a file of root's that is there: root must not rewrite it.
printf 'root-owned=1\nACTIONS_RUNNER_HOOK_JOB_STARTED=/x\n' > "$EXISTING"
chmod 644 "$EXISTING"
cp "$EXISTING" "$EXISTING.before"
as_runner ln -sf "$EXISTING" "$rdir/.env"
# shellcheck disable=SC2086
refused "is a symbolic link" "a .env that is a link to a file of root's is refused" $common
check "and that file is unchanged" cmp -s "$EXISTING" "$EXISTING.before"
rm -f "$EXISTING.before"
as_runner rm -f "$rdir/.env"
# .env a folder.
as_runner mkdir "$rdir/.env"
# shellcheck disable=SC2086
refused "is not a regular file" "a .env that is a folder is refused" $common
as_runner rmdir "$rdir/.env"
# .env another account's.
echo 'X=1' > "$rdir/.env"
chown nobody "$rdir/.env"
# shellcheck disable=SC2086
refused "is owned by" "a .env owned by another account is refused" $common
rm -f "$rdir/.env"
# The runner's folder reached through a link.
as_runner ln -s "$rdir" "$home/runner-link"
refused "symbolic link" "a runner folder reached through a link is refused" \
	--programs "$PROGRAMS" --work "$work" --runner-dir "$home/runner-link" --runner-unit "$RUNNER_UNIT"
as_runner rm -f "$home/runner-link"

echo "== SR-7: the programs' folder"
as_runner mkdir "$home/programs"
cp "$PROGRAMS/guardd-linux" "$PROGRAMS/guard-session" "$home/programs/"
chown -R "$ACCOUNT" "$home/programs"
refused "root's alone" "programs in a folder the runner's account may write are refused" \
	--programs "$home/programs" --work "$work" --runner-dir "$rdir" --runner-unit "$RUNNER_UNIT"
check "and nothing was installed" not test -e /opt/guard

echo "== An install"
as_runner sh -c 'printf "LANG=C.UTF-8\nACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/admin/own-hook.sh\n" > "$1"' sh "$rdir/.env"
# shellcheck disable=SC2086
out=$(sh "$INSTALL" install $common 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^/  install: /'
check "install.sh installed, exit $rc" [ "$rc" = 0 ]
check ".env is still the runner's account's" [ "$(stat -c %U "$rdir/.env")" = "$ACCOUNT" ]
check "a regular file, not a link" sh -c "[ -f '$rdir/.env' ] && [ ! -L '$rdir/.env' ]"
check "it keeps the administrator's own line" grep -qx 'LANG=C.UTF-8' "$rdir/.env"
check "it names Guard's two hooks" sh -c "grep -qx 'ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/guard/bin/job-started.sh' '$rdir/.env' && grep -qx 'ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/opt/guard/bin/job-completed.sh' '$rdir/.env'"
check "the administrator's own hook it replaced is gone" not grep -q 'own-hook.sh' "$rdir/.env"
check "and install.sh said it replaced it" sh -c "printf '%s\n' \"\$1\" | grep -q 'replaced the hook ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/admin/own-hook.sh'" sh "$out"
dropin="/etc/systemd/system/$RUNNER_UNIT.d/guard.conf"
check "the runner's drop-in orders it after guardd-linux" grep -qx 'After=guardd-linux.service' "$dropin"
check "and wants guardd-linux, rather than requiring it, so an upgrade does not stop the runner" \
	sh -c "grep -qx 'Wants=guardd-linux.service' '$dropin' && ! grep -q '^Requires=' '$dropin'"
check "guardd-linux is active" systemctl is-active --quiet guardd-linux
check "the runner is still active" systemctl is-active --quiet "$RUNNER_UNIT"
execstart=$(systemctl show -p ExecStart --value guardd-linux)
for f in .env .path .runner .credentials .credentials_rsaparams bin externals run.sh _diag; do
	check "SR-3: guardd-linux closes the runner's $f to sessions" sh -c "printf '%s\n' \"\$1\" | grep -q -- '--closed $rdir/$f '" sh "$execstart"
done
check "SR-3: but not the work folder, $work" not sh -c "printf '%s\n' \"\$1\" | grep -q -- '--closed $work '" sh "$execstart"
check "SR-3: guard-shell closes the runner's folder's files to each step" grep -q -- "$rdir/.credentials" /opt/guard/bin/guard-shell
check "and the job-started hook's session closes them and the runner's temporary folder too, so a cover the kernel refuses fails the hook" \
	sh -c "grep -q -- '$rdir/.credentials' /opt/guard/bin/job-started.sh && grep -q -- '$work/_temp' /opt/guard/bin/job-started.sh && grep -q -- 'guard-session \"\$@\" -- true' /opt/guard/bin/job-started.sh"
# The runner's folder is in its account's home, so the
# account may rename it, and a step could put a runner folder of its own in
# its place. guardd-linux's BPF place programs hold the folders above the
# closed paths from the scripts and agents a step starts, but not from the
# step's own commands, which no cgroup holds, so
# install.sh says each folder the account may rename whatever the daemon
# holds, and the started hook at every job; and the start says which it
# holds, or that it holds none. The CI harness's self-hosted job has a
# step's own command and a script it starts each try.
inv=$(systemctl show -p InvocationID --value guardd-linux)
check "install.sh says $ACCOUNT may rename the runner's folder, so a step could take its place" \
	sh -c "printf '%s\n' \"\$1\" | grep -qF 'warning: $ACCOUNT may rename $rdir, so a step could put a folder of its own in its place'" sh "$out"
check "and the job-started hook says it again at every job" grep -qF "echo \"guard: warning: $ACCOUNT may rename $rdir, so a step" /opt/guard/bin/job-started.sh
holds_said() { journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" | grep -qF -e 'though not from a CI step' -e 'THE FOLDERS ABOVE THE PATHS CLOSED TO SESSIONS ARE NOT HELD'; }
check "guardd-linux's start says whether it holds the folders, from the scripts a step starts but not from its own commands" \
	journal_wait holds_said
journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2> /dev/null | grep -F -e 'the folders above the paths closed' -e 'THE FOLDERS ABOVE' | sed 's/^/  recorded: /' | head -n 2
check "but not of the home folder above it, which only root may rename" not sh -c "printf '%s\n' \"\$1\" | grep -qF 'may rename $home,'" sh "$out"
# The account socket answers the runner's account
# alone, named from the runner folder's owner.
check "guardd-linux's account socket answers $ACCOUNT, the runner folder's owner" \
	sh -c "printf '%s\n' \"\$1\" | grep -q -- '--account-allow $ACCOUNT '" sh "$execstart"
check "and no other account" [ "$(printf '%s\n' "$execstart" | grep -o -- '--account-allow' | wc -l)" = 1 ]
# A machine that keeps its jobs keeps the decision log in a file of root's alone, not in the journal.
check "guardd-linux writes its decision log to a file of root's" \
	sh -c "printf '%s\n' \"\$1\" | grep -q -- '--decision-log /var/lib/guard-linux/decisions.jsonl '" sh "$execstart"
# A plain file, empty until a record comes, which stat calls a "regular
# empty file", so its kind is judged by test.
check "the decision log is root's, mode 600, in a folder of root's, mode 700" \
	sh -c "[ \"\$(stat -c '%a %u' /var/lib/guard-linux)\" = '700 0' ] && [ -f /var/lib/guard-linux/decisions.jsonl ] && [ ! -L /var/lib/guard-linux/decisions.jsonl ] && [ \"\$(stat -c '%a %u' /var/lib/guard-linux/decisions.jsonl)\" = '600 0' ]"
check "guard-shell passes --allow-agents on only when the workflow's shell line names it" \
	sh -c "grep -q -- '--allow-agents' /opt/guard/bin/guard-shell && /opt/guard/bin/guard-shell --allow-agents 2> /dev/null; [ \$? = 125 ]"

echo "== SR-16: an upgrade, installing again"
pid_before=$(systemctl show -p MainPID --value "$RUNNER_UNIT")
# shellcheck disable=SC2086
out=$(sh "$INSTALL" install $common 2>&1)
rc=$?
check "install.sh installed again, exit $rc" [ "$rc" = 0 ]
check "the runner is still active after the upgrade" systemctl is-active --quiet "$RUNNER_UNIT"
check "and was not restarted" [ "$(systemctl show -p MainPID --value "$RUNNER_UNIT")" = "$pid_before" ]
check "guardd-linux is active" systemctl is-active --quiet guardd-linux
check "the hooks are named once each" [ "$(grep -c '^ACTIONS_RUNNER_HOOK_JOB_' "$rdir/.env")" = 2 ]

echo "== Uninstall"
out=$(sh "$INSTALL" uninstall --runner-dir "$rdir" --runner-unit "$RUNNER_UNIT" 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^/  uninstall: /'
check "uninstall, exit $rc" [ "$rc" = 0 ]
check ".env keeps the administrator's line" grep -qx 'LANG=C.UTF-8' "$rdir/.env"
check "and names no hook of Guard's" not grep -q '/opt/guard/' "$rdir/.env"
check ".env is still the runner's account's" [ "$(stat -c %U "$rdir/.env")" = "$ACCOUNT" ]
check "the drop-in is gone" not test -e "$dropin"
check "and the folder made for it" not test -e "$(dirname "$dropin")"
check "guardd-linux is gone" sh -c "! systemctl is-active --quiet guardd-linux && [ ! -e /opt/guard ]"
check "and so is its decision log" sh -c "[ ! -e /var/lib/guard-linux/decisions.jsonl ] && [ ! -e /var/lib/guard-linux/decisions.jsonl.1 ]"
check "and the decision log's folder is as install found it, whatever else of Guard's it holds" [ "$(decision_dir)" = "$decision_before" ]
check "the runner is still active" systemctl is-active --quiet "$RUNNER_UNIT"
# Uninstall through a link in .env's place is refused too.
as_runner mv "$rdir/.env" "$rdir/.env.real"
as_runner ln -s "$EXISTING" "$rdir/.env"
cp "$EXISTING" "$EXISTING.before"
out=$(sh "$INSTALL" uninstall --runner-dir "$rdir" 2>&1)
rc=$?
check "uninstall with a .env that is a link refuses to touch it, exit $rc" sh -c "[ $rc != 0 ] && printf '%s\n' \"\$1\" | grep -q 'is a symbolic link'" sh "$out"
check "and the link's target is unchanged" cmp -s "$EXISTING" "$EXISTING.before"
rm -f "$EXISTING.before"

echo "== result: $fails failed"
[ "$fails" = 0 ]
