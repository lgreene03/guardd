#!/bin/sh
# The Linux release check on GitHub's hosted x86_64 Ubuntu 24.04 machine, for
# .github/workflows/linux-x86.yml. Each check is the one release-check.sh runs
# in the virtual machine, by its own list and held to its own floors. This
# shares the checks out among the workflow's jobs, makes the machine as the
# checks need it and sums each job up. It deletes nothing: the machine ends
# with the job.
#
# These only print, anywhere:
#
#   hosted-check.sh jobs          the workflow's jobs, a line each
#   hosted-check.sh checks JOB    the checks JOB runs, in order
#   hosted-check.sh least CHECK   the fewest cases CHECK must pass there
#   hosted-check.sh left-out      each check no job runs, and why
#
# These change the machine, and refuse any that GitHub does not say is its own:
#
#   hosted-check.sh as-shipped    what the image changes of Ubuntu that the
#                                 checks need, put back
#   hosted-check.sh ready         the rest of what the checks' virtual machine
#                                 has: the tools, the account admin with its
#                                 own Rust, the tree at HEAD in its home, and
#                                 the record of the machine for left
#   hosted-check.sh run JOB       JOB's checks, one after another: a failure
#                                 stops none of the others but the build's
#
#   hosted-check.sh watched       whether the stall-breaker watched and ended
#                                 nothing; if not, a failure in the summary
#
# And these keep and print what a job's checks said:
#
#   hosted-check.sh row CHECK pass|FAIL PASSED FAILED SECONDS [NOTE]
#   hosted-check.sh summary JOB   a line for each of JOB's checks; exit 1
#                                 unless every one is there and passed
set -eu

here=$(cd "$(dirname "$0")" && pwd -P)
RELEASE=$here/release-check.sh
SRC=${GUARD_SRC:-/home/admin/guard-src}
OUTS=/var/tmp/guard-release-check
GOUT=$OUTS/out
TMP=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
ROWS=$TMP/guard-rows.tsv

# The jobs and the checks each runs. The workflow's own steps run those of
# tests and package; run does the others', build before them and left after. A
# check named neither here nor in LEFT_OUT is the last job's, rest, so that a
# check added to release-check.sh runs here with nothing more to change.
JOBS="
tests clippy tests
package deb deb-life
daemon bind closed selfprotect lineage sshagent persist reads attackcred attackpersist rootsession
outside outside install session ci-ordinary ci-reach-enforce ci-reach-observe ci-reach-own-shell ci-step-own-observe ci-self-hosted
install devinstall sshagent-install cli busproxy
kinds footholds remote exposed content canaries network tripwire signin netdefault
rest
"

# The checks no job runs, and why.
LEFT_OUT="
volume input credplaces foldermoves programs devices behave agentsfound kernelparts: it runs only in a machine that scripts/vm/start-contained.sh started and marked as contained, which this one is not
"

# Held to a case fewer, and only where OUTSIDE_NO_RESTART says that the
# workflow's control saw it: a user manager that does not come back from a
# restart with no Guard loaded.
fewer() { if [ "$1" = outside ] && [ -n "${OUTSIDE_NO_RESTART:-}" ]; then echo 1; else echo 0; fi; }

# What the checks' virtual machine has and the image may not.
PACKAGES="at bind9-dnsutils cron dbus-bin dbus-user-session gpg-agent libglib2.0-bin libnotify-bin lsof nodejs openssh-server pkexec python3-dbus python3-gi screen strace tmux"

die() {
	echo "hosted-check: $*" >&2
	exit 1
}

only_github() {
	[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "${RUNNER_OS:-}" = Linux ] ||
		die "this changes the machine, so it runs only on GitHub's own, which ends with the job"
}

all_checks() { sed -n '/^CHECKS="$/,/^"$/p' "$RELEASE" | sed -n 's/^\([a-z0-9][a-z0-9-]*\).*/\1/p'; }
job_names() { printf '%s\n' "$JOBS" | sed -n 's/^\([a-z][a-z]*\).*/\1/p'; }
left_out_names() { printf '%s\n' "$LEFT_OUT" | sed -n 's/^\([^:]*\):.*/\1/p'; }

checks_of() {
	job_names | grep -q -x -F -- "$1" || die "no job $1; the jobs are: $(job_names | tr '\n' ' ')"
	if [ "$1" = rest ]; then
		co_placed=" build left $(left_out_names | tr '\n' ' ') $(printf '%s\n' "$JOBS" | sed 's/^[a-z]* *//' | tr '\n' ' ') "
		co_checks=$(for co_n in $(all_checks); do
			case $co_placed in (*" $co_n "*) ;; (*) echo "$co_n" ;; esac
		done)
	else
		co_checks=$(printf '%s\n' "$JOBS" | sed -n "s/^$1 //p" | tr ' ' '\n')
	fi
	case $1 in
	tests | package) printf '%s\n' "$co_checks" ;;
	*) printf 'build\n%s\nleft\n' "$co_checks" | sed '/^$/d' ;;
	esac
}

least_of() {
	lo_n=$(sed -n "s/^$1:\([0-9]*\)\$/\1/p" "$RELEASE")
	echo $((${lo_n:-1} - $(fewer "$1")))
}

left_out() {
	printf '%s\n' "$LEFT_OUT" | sed -n 's/^\([^:]*\): \(.*\)/\1|\2/p' | while IFS='|' read -r lf_names lf_why; do
		for lf_n in $lf_names; do echo "$lf_n: $lf_why"; done
	done
}

# quietly LOG COMMAND...: its output to LOG, shown only when it fails.
quietly() {
	qu_log=$1
	shift
	"$@" > "$qu_log" 2>&1 || {
		tail -n 40 "$qu_log" | cut -c1-300
		die "$* failed"
	}
}
apt_install() { quietly "$TMP/apt.log" sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"; }

# as_admin COMMAND...: as the checks' own account, with nothing of this job's
# environment, nor its ignored SIGPIPE, which a shell cannot undo. ENDED, where
# set, is a command that ends one that hangs.
ENDED=""
SIGPIPE=--default-signal=PIPE
env "$SIGPIPE" true 2> /dev/null || SIGPIPE=""
as_admin() {
	# shellcheck disable=SC2086 # each is a command's words, or none.
	(cd / && sudo $ENDED runuser -u admin -- env -i $SIGPIPE HOME=/home/admin USER=admin LOGNAME=admin SHELL=/bin/bash LANG=C.UTF-8 \
		PATH=/home/admin/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@")
}

# The image leaves /opt, and on some versions /usr/local/bin, writable by every
# account, where the installer keeps programs root runs, and where Guard would
# not take a stand-in agent for the real one's program. It has
# systemd-coredump in apport's place, so --bind-tools would change nothing.
# Its git is a later one, from the git-core PPA, where the cases read git's own
# words, bind its program and install it again; the pin keeps apt from it.
# lintian is the package's own check.
as_shipped() {
	for as_d in /opt /usr/local /usr/local/bin; do
		as_before=$(stat -c %a "$as_d")
		sudo chmod go-w "$as_d"
		echo "$as_d: mode $as_before, now $(stat -c %a "$as_d")"
	done
	# A folder's default access list takes the place of the umask, so that what
	# the checks make in it, a private key too, could be read by others.
	quietly "$TMP/apt.log" sudo apt-get update
	apt_install acl
	for as_d in / /home /opt /usr /usr/local /usr/local/bin /etc /var /var/lib /tmp; do
		as_acl=$(getfacl -cdp "$as_d" 2> /dev/null | tr '\n' ' ')
		[ -n "${as_acl% }" ] || continue
		sudo setfacl -k "$as_d"
		echo "$as_d: its default access list, $as_acl, taken off"
	done
	printf 'Package: git git-man\nPin: release o=LP-PPA-git-core\nPin-Priority: -1\n' | sudo tee /etc/apt/preferences.d/git-of-ubuntu
	# The image's names its own account's runtime folder to every account, whose
	# session bus is then looked for there. This is Ubuntu's.
	grep -E '^(XDG_|DBUS_)' /etc/environment || echo "/etc/environment: no account's folder in it"
	echo 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"' | sudo tee /etc/environment
	apt_install lintian apport apport-core-dump-handler systemd-coredump-
	sudo systemctl restart apport.service
	echo "apport.service: $(systemctl is-enabled apport.service), $(systemctl is-active apport.service)"
	cat /proc/sys/kernel/core_pattern
	grep -q '^|/usr/share/apport/apport' /proc/sys/kernel/core_pattern || die "apport does not take the core dumps"
	as_git=$(apt-cache madison git | grep -v ppa | awk '{ print $3; exit }')
	[ -n "$as_git" ] || die "apt has no git of Ubuntu's own"
	apt_install --no-remove --allow-downgrades "git=$as_git" "git-man=$as_git"
	dpkg-query -W -f='${Package} ${Version}\n' git git-man
	case "$(dpkg-query -W -f='${Version} ' git git-man) $(apt-cache policy git | sed -n 's/^ *Candidate: //p')" in
	*ppa*) die "git is the PPA's, or apt would put the PPA's back" ;;
	esac
}

ready() {
	# shellcheck disable=SC2086 # a list of names.
	apt_install $PACKAGES
	# The image's own limit, 65,536 open files for an account, is fewer than a
	# check opens; this is Ubuntu's.
	echo "an account's open files: $(sudo runuser -u nobody -- sh -c 'ulimit -Hn'), of Ubuntu's 524288"
	printf '* hard nofile 524288\n' | sudo tee /etc/security/limits.d/zz-ubuntu-nofile.conf
	# Ubuntu's server runs OpenSSH's, whose folder sshd -t asks for.
	sudo systemctl start ssh.service
	# What the image puts in every new account's home, rustup's own folder
	# among it, moved aside: each check's disposable account would be given it.
	cp -L "$(command -v rustup)" "$TMP/rustup"
	sudo install -d -m 0700 /root/skel-of-the-image
	sudo find /etc/skel -mindepth 1 -maxdepth 1 ! -name .bashrc ! -name .profile ! -name .bash_logout \
		-exec mv -t /root/skel-of-the-image -- {} +

	! id admin > /dev/null 2>&1 || die "there is an account admin here already"
	if getent group admin > /dev/null; then
		sudo useradd -m -s /bin/bash -g admin admin
	else
		sudo useradd -m -s /bin/bash admin
	fi
	sudo chmod 0750 /home/admin
	echo 'admin ALL=(ALL) NOPASSWD: ALL' > "$TMP/admin-rule"
	/usr/sbin/visudo -cqf "$TMP/admin-rule" || die "the account's sudo rule did not pass visudo"
	sudo install -m 0440 -o root -g root "$TMP/admin-rule" /etc/sudoers.d/admin
	as_admin sudo -n true || die "admin cannot use sudo without a password"

	# The current stable release, which rust-toolchain.toml names.
	as_admin mkdir -p /home/admin/.cargo/bin
	sudo install -m 0755 -o admin -g "$(id -gn admin)" "$TMP/rustup" /home/admin/.cargo/bin/rustup
	for rd_p in cargo rustc; do as_admin ln -s rustup "/home/admin/.cargo/bin/$rd_p"; done
	as_admin rustup toolchain install stable --profile minimal --no-self-update
	as_admin rustup default stable
	as_admin cargo --version

	# The tree as git archive gives it, its commit beside it, and the folder
	# the checks keep what they make in, as release-check.sh lays them out.
	git archive --format=tar -o "$TMP/tree.tar" HEAD
	as_admin mkdir "$SRC"
	as_admin tar -xmf - -C "$SRC" < "$TMP/tree.tar"
	git rev-parse HEAD | as_admin tee "$SRC/.tree-commit"
	git log -1 --format=%ct HEAD | as_admin tee "$SRC/.tree-time"
	quietly "$TMP/fetch.log" as_admin cargo fetch --locked --manifest-path "$SRC/Cargo.toml"
	sudo install -d -o root -g root -m 0755 "$OUTS"
	sudo install -d -o admin -g "$(id -gn admin)" -m 0755 "$GOUT"
	as_admin env GUARD_SRC="$SRC" GUARD_OUT="$GOUT" sh "$SRC/scripts/linux/release-check.sh" record
}

row() {
	printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "${6:-}" >> "$ROWS"
}

# watched: whether the stall-breaker watched all the while and had nothing to
# end. Where not, that is a failure of its own in the job's summary.
watched() {
	sudo bash "$here/stall-breaker.sh" status > "$TMP/stall-breaker.log" 2>&1 || true
	if grep -q ' watch: ' "$TMP/stall-breaker.log" && ! grep -q ' STALLED: ' "$TMP/stall-breaker.log"; then return 0; fi
	tail -n 80 "$TMP/stall-breaker.log" | cut -c1-300
	row stall-breaker FAIL - - - "a daemon stopped answering, or nothing watched for it"
	return 1
}

run_job() {
	rj_checks=$(checks_of "$1")
	rj_failed=0
	rj_built=yes
	# A dead man's switch, as in the virtual machine: if a daemon that a check
	# starts stops answering, this kills it, and the job fails.
	sudo bash "$SRC/scripts/linux/stall-breaker.sh" start --for 7200
	ENDED="timeout --kill-after=60 1800"
	for rj_n in $rj_checks; do
		if [ "$rj_built" = no ] && [ "$rj_n" != left ]; then
			row "$rj_n" FAIL - - 0 "not run: the build failed"
			continue
		fi
		rj_log=$TMP/guard-$rj_n.log
		rj_began=$(date +%s)
		rj_rc=0
		as_admin GUARD_SRC="$SRC" GUARD_OUT="$GOUT" GUARD_LEAST="$(least_of "$rj_n")" OUTSIDE_NO_RESTART="${OUTSIDE_NO_RESTART:-}" \
			sh "$SRC/scripts/linux/release-check.sh" guest "$rj_n" > "$rj_log" 2>&1 || rj_rc=$?
		rj_took=$(($(date +%s) - rj_began))
		rj_last=$(tail -n 1 "$rj_log")
		rj_verdict=FAIL
		case $rj_rc:$rj_last in "0:result: pass $rj_n: "*) rj_verdict=pass ;; esac
		case $rj_last in
		"result: "*" $rj_n: "*) rj_note=${rj_last#"result: "*" $rj_n: "} ;;
		*) rj_note="no result line, exit $rj_rc; its last line: $rj_last" ;;
		esac
		rj_counts=$(printf '%s\n' "$rj_note" | sed -n 's/^\([0-9]*\) passed, \([0-9]*\) failed.*/\1 \2/p')
		[ -n "$rj_counts" ] || rj_counts="- -"
		row "$rj_n" "$rj_verdict" "${rj_counts% *}" "${rj_counts#* }" "$rj_took" "$rj_note"
		echo "::group::$rj_n: $rj_verdict in $rj_took s"
		cut -c1-2000 "$rj_log"
		echo "::endgroup::"
		echo "$rj_n: $rj_verdict in $rj_took s: $rj_note" | cut -c1-2000
		if [ "$rj_verdict" = FAIL ]; then
			rj_failed=1
			[ "$rj_n" != build ] || rj_built=no
			grep -A 15 '^FAIL' "$rj_log" | cut -c1-2000 | head -n 200 || true
		fi
	done
	watched || rj_failed=1
	[ "$rj_failed" = 0 ]
}

summary() {
	su_checks=$(checks_of "$1")
	[ -f "$ROWS" ] || : > "$ROWS"
	su_cpu=$(sed -n 's/^model name[^:]*: *//p' "${GUARD_CPUINFO:-/proc/cpuinfo}" 2> /dev/null | head -n 1)
	su_out=$TMP/guard-summary.md
	su_bad=0
	{
		echo "### $1"
		echo
		echo "$(uname -s) $(uname -r) $(uname -m), ${su_cpu:-processor not known}, $(getconf _NPROCESSORS_ONLN) of them."
		echo
		echo "| Check | Result | Passed | Failed | Seconds | What it said |"
		echo "|---|---|---|---|---|---|"
	} > "$su_out"
	for su_n in $su_checks stall-breaker; do
		su_row=$(awk -F '\t' -v n="$su_n" '$1 == n { r = $0 } END { print r }' "$ROWS")
		if [ -z "$su_row" ]; then
			[ "$su_n" != stall-breaker ] || continue
			su_row=$(printf '%s\tFAIL\t-\t-\t-\tdid not run' "$su_n")
		fi
		[ "$(printf '%s\n' "$su_row" | cut -f2)" = pass ] || su_bad=1
		printf '%s\n' "$su_row" | tr '|`<' "/' " |
			awk -F '\t' '{ printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, substr($6, 1, 300) }' >> "$su_out"
	done
	{
		echo
		if [ "$1" = outside ] && [ -n "${OUTSIDE_NO_RESTART:-}" ]; then
			echo "Held to a case fewer than in the virtual machine: outside, whose restart of a user manager is left out, since one does not come back here with no Guard loaded either."
			echo
		fi
		echo "Not run here by any job, so a green run is not the whole release check:"
		echo
		left_out | sed 's/^/- /'
		echo "- left, after deb-life: it runs after every other job's checks, and not after the package's"
	} >> "$su_out"
	cat "$su_out"
	[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$su_out" >> "$GITHUB_STEP_SUMMARY"
	[ "$su_bad" = 0 ]
}

usage() {
	sed -n 's/^#   \(hosted-check[.]sh .*\)/\1/p' "$0" >&2
	exit 2
}

case ${1:-}:$# in
as-shipped:1 | ready:1 | run:2 | watched:1) only_github ;;
esac
case ${1:-}:$# in
jobs:1) job_names ;;
checks:2) checks_of "$2" ;;
least:2) least_of "$2" ;;
left-out:1) left_out ;;
as-shipped:1) as_shipped ;;
ready:1) ready ;;
run:2) run_job "$2" ;;
watched:1) watched ;;
row:6 | row:7)
	shift
	row "$@"
	;;
summary:2) summary "$2" ;;
*) usage ;;
esac
