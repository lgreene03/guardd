#!/bin/sh
# Host test of scripts/linux/release-check.sh. Runs on the host, with
# no VM and no root, and changes nothing outside a folder of its own: a
# stand-in tart answers the driver, and the guest's own code runs on the
# host against a stand-in tree whose check scripts only print their counts.
# The checks that need Linux itself (build, clippy, tests, deb, deb-life
# and left) are answered by the stand-in tart with a canned result line,
# but for cases that run tests with a stand-in cargo and one that runs
# left on the host, where it only looks, so
# what is tested is the driver and the guest's judging: each check run
# alone, a failure stopping none of the others, a result line needed and an
# exit status of 0, the fewest cases each must count, a skip said, the
# tiers, and the summary's lines and verdict.
#
# Usage: sh scripts/linux/test-release-check.sh
# GUEST_SH names the shell the guest's code runs under, default dash where
# there is one, as Ubuntu's sh is.
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
script=$here/release-check.sh
if [ -z "${GUEST_SH:-}" ]; then
	if command -v dash > /dev/null; then GUEST_SH=dash; else GUEST_SH=sh; fi
fi
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-release-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-release-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
# The folder as the system names it, with no link or doubled slash in its path:
# the removal of a target folder compares paths as `pwd -P` gives them, so a
# folder named otherwise would be refused for that and not for the guard a case
# means to reach.
T=$(cd "$T" && pwd -P) || exit 1
# Everything below is made in T; removed by name at the end.
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ ! -f "$script" ]; then
	fail "release-check.sh is not beside this test, at $script"
	echo "test-release-check: $passes passed, $fails failed"
	exit 1
fi

# The stand-in repository the driver is run from: a copy of the script,
# committed, so that git archive has a HEAD.
mkdir -p "$T/repo/scripts/linux"
cp "$script" "$T/repo/scripts/linux/release-check.sh"
git -C "$T/repo" init -q
git -C "$T/repo" -c user.name=test -c user.email=test@test.invalid add .
git -C "$T/repo" -c user.name=test -c user.email=test@test.invalid commit -q -m stand-in

# The stand-in guest tree: the same script, and check scripts that print as
# many passing and failing cases as their environment says.
G=$T/tree
mkdir -p "$G/scripts/linux" "$G/scripts/ci-harness/jobs" "$G/target/release"
cp "$script" "$G/scripts/linux/release-check.sh"
for j in ordinary reach-enforce reach-observe reach-own-shell step-own-observe self-hosted; do
	: > "$G/scripts/ci-harness/jobs/$j.json"
done
# lines WORD N: N lines starting WORD.
cat > "$T/lines.sh" << 'EOF'
lines() {
	l_i=0
	while [ "$l_i" -lt "$2" ]; do
		printf '%s stand-in case %s\n' "$1" "$l_i"
		l_i=$((l_i + 1))
	done
}
EOF
{
	cat "$T/lines.sh"
	cat << 'EOF'
case $1 in
setup) echo "setup: stand-in"; exit "${FAKE_SETUP_RC:-0}" ;;
cleanup) echo "cleanup: stand-in"; exit "${FAKE_CLEANUP_RC:-0}" ;;
bind) lines PASS "${FAKE_BIND_PASS:-102}"; lines FAIL "${FAKE_BIND_FAIL:-0}" ;;
closed) lines PASS "${FAKE_CLOSED_PASS:-93}"; lines FAIL "${FAKE_CLOSED_FAIL:-0}" ;;
selfprotect) lines PASS "${FAKE_SELFPROTECT_PASS:-76}"; lines FAIL "${FAKE_SELFPROTECT_FAIL:-0}" ;;
lineage) lines PASS "${FAKE_LINEAGE_PASS:-29}"; lines FAIL "${FAKE_LINEAGE_FAIL:-0}" ;;
sshagent) lines PASS "${FAKE_SSHAGENT_PASS:-46}"; lines FAIL "${FAKE_SSHAGENT_FAIL:-0}" ;;
persist) lines PASS "${FAKE_PERSIST_PASS:-181}"; lines FAIL "${FAKE_PERSIST_FAIL:-0}" ;;
reads) lines PASS "${FAKE_READS_PASS:-66}"; lines FAIL "${FAKE_READS_FAIL:-0}" ;;
attackcred) lines PASS "${FAKE_ATTACKCRED_PASS:-85}"; lines FAIL "${FAKE_ATTACKCRED_FAIL:-0}" ;;
attackpersist) lines PASS "${FAKE_ATTACKPERSIST_PASS:-44}"; lines FAIL "${FAKE_ATTACKPERSIST_FAIL:-0}" ;;
rootsession) lines PASS "${FAKE_ROOTSESSION_PASS:-127}"; lines FAIL "${FAKE_ROOTSESSION_FAIL:-0}" ;;
release) echo "release: stand-in"; exit "${FAKE_RELEASE_RC:-0}" ;;
*) echo "stand-in daemon-check: no step $1"; exit 2 ;;
esac
echo "$1: stand-in done"
EOF
} > "$G/scripts/linux/daemon-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
lines pass: "${FAKE_INSTALL_PASS:-61}"
lines FAIL: "${FAKE_INSTALL_FAIL:-0}"
[ -z "${FAKE_INSTALL_MAKES:-}" ] || mkdir -p "$FAKE_INSTALL_MAKES"
exit "${FAKE_INSTALL_RC:-0}"
EOF
} > "$G/scripts/linux/install-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ "$1" = "${SRC:?}/target/release/guard-session" ] || { echo "stand-in session-check: given $1"; exit 2; }
lines pass: "${FAKE_SESSION_PASS:-252}"
exit 0
EOF
} > "$G/scripts/linux/session-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
if [ "$1" = clean ]; then
	echo "run-job: clean"
	exit "${FAKE_CLEAN_RC:-0}"
fi
case $(basename "$1" .json) in
ordinary) n=37 ;;
reach-enforce)
	n=37
	lines "not shown:" "${FAKE_REACH_UNSHOWN:-0}"
	;;
reach-observe) n=24 ;;
reach-own-shell) n=29 ;;
step-own-observe) n=16 ;;
self-hosted) n=${FAKE_SELFHOSTED_PASS:-51} ;;
*) echo "stand-in run-job: no job $1"; exit 2 ;;
esac
lines pass: "$n"
EOF
} > "$G/scripts/ci-harness/run-job.sh"
devinstall_stub() {
	{
		cat "$T/lines.sh"
		echo 'lines pass: "${FAKE_DEVINSTALL_PASS:-302}"'
	} > "$G/scripts/linux/devinstall-check.sh"
}
devinstall_stub
{
	cat "$T/lines.sh"
	echo 'lines pass: "${FAKE_SSHINSTALL_PASS:-53}"'
} > "$G/scripts/linux/sshagent-install-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in outside-check: no SRC given"; exit 2; }
lines pass: "${FAKE_OUTSIDE_PASS:-444}"
echo "stand-in outside-check: no restart \"${OUTSIDE_NO_RESTART:-}\""
lines FAIL: "${FAKE_OUTSIDE_FAIL:-0}"
EOF
} > "$G/scripts/linux/outside-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in cli-check: no OUT given"; exit 2; }
lines pass: "${FAKE_CLI_PASS:-309}"
EOF
} > "$G/scripts/linux/cli-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in busproxy-check: no OUT given"; exit 2; }
lines pass: "${FAKE_BUSPROXY_PASS:-107}"
EOF
} > "$G/scripts/linux/busproxy-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in footholds-check: no OUT given"; exit 2; }
lines pass: "${FAKE_FOOTHOLDS_PASS:-69}"
EOF
} > "$G/scripts/linux/footholds-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in remote-check: no OUT given"; exit 2; }
lines pass: "${FAKE_REMOTE_PASS:-67}"
EOF
} > "$G/scripts/linux/remote-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in exposed-check: no OUT given"; exit 2; }
lines pass: "${FAKE_EXPOSED_PASS:-59}"
EOF
} > "$G/scripts/linux/exposed-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in content-check: no OUT given"; exit 2; }
lines pass: "${FAKE_CONTENT_PASS:-65}"
EOF
} > "$G/scripts/linux/content-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in network-check: no OUT given"; exit 2; }
lines pass: "${FAKE_NETWORK_PASS:-252}"
EOF
} > "$G/scripts/linux/network-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in tripwire-check: no OUT given"; exit 2; }
lines pass: "${FAKE_TRIPWIRE_PASS:-48}"
EOF
} > "$G/scripts/linux/tripwire-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in canary-check: no OUT given"; exit 2; }
lines pass: "${FAKE_CANARIES_PASS:-23}"
EOF
} > "$G/scripts/linux/canary-check.sh"
# The checks after tripwire: signin, netdefault and guardfiles are given SRC
# alone, and the rest SRC and OUT, as release-check.sh runs them.
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in signin-check: no SRC given"; exit 2; }
lines pass: "${FAKE_SIGNIN_PASS:-39}"
lines FAIL: "${FAKE_SIGNIN_FAIL:-0}"
echo "signin-check: stand-in done"
EOF
} > "$G/scripts/linux/signin-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in netdefault-check: no SRC given"; exit 2; }
lines pass: "${FAKE_NETDEFAULT_PASS:-35}"
lines FAIL: "${FAKE_NETDEFAULT_FAIL:-0}"
echo "netdefault-check: stand-in done"
EOF
} > "$G/scripts/linux/netdefault-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in volume-check: no OUT given"; exit 2; }
lines pass: "${FAKE_VOLUME_PASS:-36}"
lines FAIL: "${FAKE_VOLUME_FAIL:-0}"
echo "volume-check: stand-in done"
EOF
} > "$G/scripts/linux/volume-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in input-check: no OUT given"; exit 2; }
lines pass: "${FAKE_INPUT_PASS:-51}"
lines FAIL: "${FAKE_INPUT_FAIL:-0}"
echo "input-check: stand-in done"
EOF
} > "$G/scripts/linux/input-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in rootsock-check: no OUT given"; exit 2; }
lines pass: "${FAKE_ROOTSOCK_PASS:-56}"
lines FAIL: "${FAKE_ROOTSOCK_FAIL:-0}"
echo "rootsock-check: stand-in done"
EOF
} > "$G/scripts/linux/rootsock-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in guardfiles-check: no SRC given"; exit 2; }
lines pass: "${FAKE_GUARDFILES_PASS:-134}"
lines FAIL: "${FAKE_GUARDFILES_FAIL:-0}"
echo "guardfiles-check: stand-in done"
EOF
} > "$G/scripts/linux/guardfiles-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in phrase-check: no OUT given"; exit 2; }
lines pass: "${FAKE_PHRASE_PASS:-87}"
lines FAIL: "${FAKE_PHRASE_FAIL:-0}"
echo "phrase-check: stand-in done"
EOF
} > "$G/scripts/linux/phrase-check.sh"
# The Linux checks written after phrase: traces, disguise, credplaces, foldermoves, programs,
# devices, behave, agentsfound and kernelparts are given SRC and OUT, and sysplaces, evasion and traceprogs
# SRC alone, as release-check.sh runs them.
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in traces-check: no OUT given"; exit 2; }
lines pass: "${FAKE_TRACES_PASS:-50}"
lines FAIL: "${FAKE_TRACES_FAIL:-0}"
echo "traces-check: stand-in done"
EOF
} > "$G/scripts/linux/traces-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in disguise-check: no OUT given"; exit 2; }
lines pass: "${FAKE_DISGUISE_PASS:-40}"
lines FAIL: "${FAKE_DISGUISE_FAIL:-0}"
echo "disguise-check: stand-in done"
EOF
} > "$G/scripts/linux/disguise-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in credential-places-check: no OUT given"; exit 2; }
lines pass: "${FAKE_CREDPLACES_PASS:-85}"
lines FAIL: "${FAKE_CREDPLACES_FAIL:-0}"
echo "credential-places-check: stand-in done"
EOF
} > "$G/scripts/linux/credential-places-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in folder-moves-check: no OUT given"; exit 2; }
lines pass: "${FAKE_FOLDERMOVES_PASS:-190}"
lines FAIL: "${FAKE_FOLDERMOVES_FAIL:-0}"
echo "folder-moves-check: stand-in done"
EOF
} > "$G/scripts/linux/folder-moves-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in system-places-check: no SRC given"; exit 2; }
lines pass: "${FAKE_SYSPLACES_PASS:-182}"
lines FAIL: "${FAKE_SYSPLACES_FAIL:-0}"
echo "system-places-check: stand-in done"
EOF
} > "$G/scripts/linux/system-places-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in evasion-check: no SRC given"; exit 2; }
lines pass: "${FAKE_EVASION_PASS:-56}"
lines FAIL: "${FAKE_EVASION_FAIL:-0}"
echo "evasion-check: stand-in done"
EOF
} > "$G/scripts/linux/evasion-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${SRC:-}" ] || { echo "stand-in trace-programs-check: no SRC given"; exit 2; }
lines pass: "${FAKE_TRACEPROGS_PASS:-45}"
lines FAIL: "${FAKE_TRACEPROGS_FAIL:-0}"
echo "trace-programs-check: stand-in done"
EOF
} > "$G/scripts/linux/trace-programs-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in programs-check: no OUT given"; exit 2; }
lines pass: "${FAKE_PROGRAMS_PASS:-117}"
lines FAIL: "${FAKE_PROGRAMS_FAIL:-0}"
echo "programs-check: stand-in done"
EOF
} > "$G/scripts/linux/programs-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in devices-check: no OUT given"; exit 2; }
lines pass: "${FAKE_DEVICES_PASS:-60}"
lines FAIL: "${FAKE_DEVICES_FAIL:-0}"
echo "devices-check: stand-in done"
EOF
} > "$G/scripts/linux/devices-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in behave-check: no OUT given"; exit 2; }
lines pass: "${FAKE_BEHAVE_PASS:-50}"
lines FAIL: "${FAKE_BEHAVE_FAIL:-0}"
echo "behave-check: stand-in done"
EOF
} > "$G/scripts/linux/behave-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in agents-found-check: no OUT given"; exit 2; }
lines pass: "${FAKE_AGENTSFOUND_PASS:-110}"
lines FAIL: "${FAKE_AGENTSFOUND_FAIL:-0}"
echo "agents-found-check: stand-in done"
EOF
} > "$G/scripts/linux/agents-found-check.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
[ -n "${OUT:-}" ] || { echo "stand-in kernel-parts-check: no OUT given"; exit 2; }
lines pass: "${FAKE_KERNELPARTS_PASS:-50}"
lines FAIL: "${FAKE_KERNELPARTS_FAIL:-0}"
echo "kernel-parts-check: stand-in done"
EOF
} > "$G/scripts/linux/kernel-parts-check.sh"
# A stand-in cargo, first on the guest's PATH through HOME, for the cases
# that run build, clippy and tests on the host: it records its arguments
# and exits as its environment says. clean removes the programs build makes
# in the target folder it is given; build makes guardd-linux, guard-session,
# guard, guard-ssh-agent, guard-bus-proxy, guard-dns, guard-analyse and
# git-credential-guard there, but
# for guard when FAKE_NO_GUARD is set, guard-ssh-agent when FAKE_NO_AGENT is,
# guard-bus-proxy when FAKE_NO_BUSPROXY is and git-credential-guard when
# FAKE_NO_HELPER is, and names each
# as cargo's JSON output does; anything else prints one result line of as
# many passing tests as its environment says. And a stand-in realpath, as
# GNU's takes -m, for packaging/linux/build-env.sh.
mkdir -p "$T/home/.cargo/bin"
cat > "$T/home/.cargo/bin/cargo" << 'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$STUB/cargo-calls"
td=""
verb=$1
while [ $# -gt 0 ]; do
	[ "$1" = --target-dir ] && td=$2
	shift
done
case $verb in
clean)
	if [ -n "$td" ] && [ -d "$td" ]; then
		# As cargo does: a folder with no cache tag is not cleaned.
		grep -q -F 'Signature: 8a477f597d28d172789f06886806bc55' "$td/CACHEDIR.TAG" 2> /dev/null || {
			echo "error: cannot clean $td: missing or invalid CACHEDIR.TAG file; cleaning has been aborted to prevent accidental deletion of unrelated files"
			exit 101
		}
		rm -f "$td/release/guardd-linux" "$td/release/guard-session" "$td/release/guard" "$td/release/guard-ssh-agent" "$td/release/guard-bus-proxy" "$td/release/guard-dns" "$td/release/guard-analyse" "$td/release/git-credential-guard" "$td/CACHEDIR.TAG"
		rmdir "$td/release" 2> /dev/null
		rmdir "$td" 2> /dev/null
	fi
	exit 0
	;;
build)
	# As cargo does: the tag is written into a folder it makes, and not into
	# one that was there.
	if [ ! -d "$td" ]; then
		mkdir -p "$td"
		printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n' > "$td/CACHEDIR.TAG"
	fi
	mkdir -p "$td/release"
	for n in guardd-linux guard-session guard guard-ssh-agent guard-bus-proxy guard-dns guard-analyse git-credential-guard; do
		[ "$n" = guard ] && [ -n "${FAKE_NO_GUARD:-}" ] && continue
		[ "$n" = guard-ssh-agent ] && [ -n "${FAKE_NO_AGENT:-}" ] && continue
		[ "$n" = guard-bus-proxy ] && [ -n "${FAKE_NO_BUSPROXY:-}" ] && continue
		[ "$n" = git-credential-guard ] && [ -n "${FAKE_NO_HELPER:-}" ] && continue
		: > "$td/release/$n"
		chmod 755 "$td/release/$n"
		printf '{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"%s"},"executable":"%s","fresh":false}\n' "$n" "$td/release/$n"
	done
	exit "${FAKE_CARGO_RC:-0}"
	;;
esac
echo "test result: ok. ${FAKE_TESTS_PASS:-4700} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s"
exit "${FAKE_CARGO_RC:-0}"
EOF
chmod 755 "$T/home/.cargo/bin/cargo"
cat > "$T/home/.cargo/bin/realpath" << 'EOF'
#!/bin/sh
[ "$1" = -m ] && shift
[ "$1" = -- ] && shift
exec python3 -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
EOF
chmod 755 "$T/home/.cargo/bin/realpath"
# The stand-in toolchain rust-toolchain.toml pins, in the stand-in rustup
# home, as build-env.sh finds it: its cargo records that it was the one run,
# and the RUSTC it was given, before the stand-in cargo's own record.
case $(uname -m) in arm64 | aarch64) tc_arch=aarch64 ;; *) tc_arch=$(uname -m) ;; esac
tc=$T/home/.rustup/toolchains/stable-$tc_arch-unknown-linux-gnu/bin
mkdir -p "$tc"
cat > "$tc/cargo" << 'EOF'
#!/bin/sh
printf 'toolchain, RUSTC %s: ' "${RUSTC:-}" >> "$STUB/cargo-calls"
printf '%s\n' "$PATH" >> "$STUB/cargo-path"
exec "$STUB/home/.cargo/bin/cargo" "$@"
EOF
printf '#!/bin/sh\necho "rustc 0.0.0 (stand-in)"\n' > "$tc/rustc"
chmod 755 "$tc/cargo" "$tc/rustc"

# The stand-in tart: records each call; answers a check from a canned
# answer when the test gave one, and otherwise runs the guest's own code on
# the host, in the stand-in tree; anything else it answers with a line of
# its own, and runs nothing.
mkdir -p "$T/bin" "$T/canned"
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$STUB/calls"
[ "$1" = exec ] || { echo "stand-in tart: only exec" >&2; exit 2; }
shift
if [ "$1" = -i ]; then
	shift
	cat > /dev/null
	[ ! -f "$STUB/sync-fails" ] || exit 1
	exit 0
fi
shift
# A guest has none of the host's environment: what the host wants it to have it
# puts in the words of the call, as env NAME=VALUE.
unset GUARD_SRC GUARD_OUT
if [ "$1" = env ]; then
	shift
	while [ $# -gt 0 ]; do
		case $1 in
		[A-Z]*=*) export "$1"; shift ;;
		*) break ;;
		esac
	done
fi
case "$1 $2" in
"sh "*/release-check.sh)
	printf '%s %s %s\n' "$3" "${GUARD_SRC:-unset}" "${GUARD_OUT:-unset}" >> "$STUB/guest-env"
	if [ "$3" = record ]; then
		# The guest's own record, of the host, which left run on the host
		# then compares with.
		echo "stand-in tart: recording the machine"
		GUARD_SRC=$STUB/tree GUARD_OUT=$STUB/gout exec "$GUEST_SH" "$STUB/tree/scripts/linux/release-check.sh" record
	fi
	[ "$3" = guest ] || { echo "stand-in tart: guest or record expected" >&2; exit 2; }
	if [ -f "$STUB/canned/$4" ]; then
		cat "$STUB/canned/$4"
		exit "$(cat "$STUB/canned/$4.rc" 2> /dev/null || echo 0)"
	fi
	HOME=$STUB/home RUSTUP_HOME=$STUB/home/.rustup GUARD_SRC=$STUB/tree GUARD_OUT=$STUB/gout RC_SUDO=env exec "$GUEST_SH" "$STUB/tree/scripts/linux/release-check.sh" guest "$4"
	;;
esac
case "$*" in
*tar*-cf*) mkdir -p "$STUB/empty"; exec tar -cf - -C "$STUB/empty" . ;;
*os-release*) echo "Guest: Stand-in Linux, Linux 0.0 stand-in, checks run as tester" ;;
*"stall-breaker/log"*"tail -n"*) [ ! -f "$STUB/fake-stall" ] || echo "12 STALLED: probe 3 gave no answer in 30s" ;;
*"stall-breaker/log"*"wc -l"*) echo 0 ;;
*"stall-breaker.sh start"*) echo "stall-breaker: watching, pid 1, log /dev/shm/stall-breaker/log" ;;
*) echo "stand-in tart: ran nothing for: $*" ;;
esac
exit 0
EOF
chmod 755 "$T/bin/tart"

# canned NAME RC LINE: the stand-in tart answers the check NAME with LINE.
canned() {
	printf 'stand-in output of %s\n%s\n' "$1" "$3" > "$T/canned/$1"
	echo "$2" > "$T/canned/$1.rc"
}
# built_programs: what a build of the stand-in tree leaves where the checks
# run the programs from: the tree's commit, the seven programs, and the record
# the build makes of the commit and each program's hash, which every check
# that runs them reads back.
built_programs() {
	printf 'stand-in-commit\n' > "$G/.tree-commit"
	rm -rf "${G:?}/target"
	mkdir -p "$G/target/release"
	bp_empty=$(printf '' | shasum -a 256 | cut -d' ' -f1)
	{
		printf 'commit stand-in-commit\n'
		for bp_p in guardd-linux guard-session guard guard-ssh-agent guard-bus-proxy guard-dns git-credential-guard; do
			: > "$G/target/release/$bp_p"
			chmod 755 "$G/target/release/$bp_p"
			printf '%s %s\n' "$bp_empty" "$bp_p"
		done
	} > "$G/target/.guard-built-from"
}
canned_linux() {
	rm -f "$T/canned/"*
	built_programs
	canned build 0 "result: pass build: stand-in"
	canned clippy 0 "result: pass clippy: stand-in"
	canned tests 0 "result: pass tests: 1303 passed, 0 failed, at least 1303 expected"
	canned deb 0 "result: pass deb: stand-in"
	canned deb-life 0 "result: pass deb-life: stand-in"
	canned left 0 "result: pass left: stand-in"
}

# run TAG [ENV=VALUE...] -- [CHECK...]: the driver, run from the stand-in
# repository with the stand-in tart first on the PATH; sets rc and out.
run() {
	r_tag=$1
	shift
	out=$T/out-$r_tag
	: > "$T/calls"
	rm -f "$T/guest-env"
	rm -rf "${T:?}/gout"
	(
		cd "$T/repo" || exit 99
		while [ $# -gt 0 ] && [ "$1" != -- ]; do
			export "${1?}"
			shift
		done
		[ $# -gt 0 ] && shift
		PATH=$T/bin:$PATH STUB=$T GUEST_SH=$GUEST_SH sh scripts/linux/release-check.sh stand-in-vm "$out" "$@"
	) > "$T/driver-$r_tag.txt" 2>&1
	rc=$?
}
# line NAME VERDICT: the summary has NAME's line with VERDICT.
has_line() { grep -E -q "^$1 +$2 +[0-9]+s  " "$out/summary.txt" 2> /dev/null; }
said() { grep -F -q -- "$1" "$out/summary.txt" 2> /dev/null; }

all="build clippy tests bind closed selfprotect lineage sshagent persist reads attackcred attackpersist rootsession outside install session ci-ordinary ci-reach-enforce ci-reach-observe ci-reach-own-shell ci-step-own-observe ci-self-hosted devinstall sshagent-install cli busproxy footholds remote exposed content canaries network tripwire signin netdefault volume input rootsock guardfiles phrase traces disguise credplaces foldermoves sysplaces evasion traceprogs programs devices behave agentsfound kernelparts deb deb-life left"

# No arguments, and a check with no such name: a usage, exit 2, nothing run.
canned_linux
: > "$T/calls"
(cd "$T/repo" && PATH=$T/bin:$PATH STUB=$T sh scripts/linux/release-check.sh stand-in-vm) > "$T/driver-usage.txt" 2>&1
rc=$?
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && grep -q "^usage: " "$T/driver-usage.txt" && pass "no OUT: a usage, exit 2, nothing run" || fail "no OUT: exit $rc, calls: $(cat "$T/calls"): $(cat "$T/driver-usage.txt")"
# Its list of checks is every check, in the order they run, the new ones after
# tripwire and before deb.
grep -F -x -q "checks: $all " "$T/driver-usage.txt" && pass "the usage names every check, signin to kernelparts between tripwire and deb" || fail "the usage's checks: $(grep '^checks:' "$T/driver-usage.txt")"
run unknown -- tests no-such-check
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && grep -q "no-such-check" "$T/driver-unknown.txt" && pass "an unknown check: exit 2, named, nothing synced" || fail "an unknown check: exit $rc: $(cat "$T/driver-unknown.txt")"

# The guest folders the host removes in are taken from its environment only
# under the admin account's home, and with no quote, space or .. in them.
for bad in "GUARD_SRC=/home/admin" "GUARD_SRC=/etc" "GUARD_SRC=/home/admin/x'y" "GUARD_OUT=/tmp/guard-release-check" \
	"GUARD_OUT=/home/admin/guard-release-check" "GUARD_OUT=/var/tmp/guard-release-check" "GUARD_OUT=/var/tmp/guard-release-check/../x" \
	"GUARD_OUT=/var/tmp/guard-release-check/a b" "GUARD_OUT=/var/tmp/guard-release-check/a/b" "GUARD_OUT=/var/tmp/guard-release-check/.."; do
	run envbad "$bad" --
	[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && pass "$bad: refused, exit 2, nothing run" || fail "$bad: exit $rc, calls: $(cat "$T/calls")"
done

# Every check, every one passing.
canned_linux
run all --
ok=yes
for c in $all; do
	has_line "$c" pass || ok=no
done
[ "$rc" = 0 ] && [ "$ok" = yes ] && pass "every check run, each passing: exit 0" || fail "every check: exit $rc, ok $ok: $(cat "$out/summary.txt" 2> /dev/null)"
said "Release check in stand-in-vm: every check passed." && pass "the verdict says every check passed" || fail "verdict: $(tail -n 1 "$out/summary.txt")"
# The guest is given the folders the host works in, as it has none of the host's
# environment: with its own default tree, a check would tie the programs of
# another tree to its own record.
[ -s "$T/guest-env" ] && [ "$(awk '{print $2, $3}' "$T/guest-env" | sort -u)" = "/home/admin/guard-src /var/tmp/guard-release-check/out" ] && grep -q "^record " "$T/guest-env" && grep -q "^guest " "$T/guest-env" && pass "the guest is given the host's default folders, for the record of the machine and every check" || fail "the guest's folders: $(sort -u "$T/guest-env" | tr '\n' '|')"
canned_linux
run folders GUARD_SRC=/home/admin/other-tree GUARD_OUT=/var/tmp/guard-release-check/other-out -- tests
[ -s "$T/guest-env" ] && [ "$(awk '{print $2, $3}' "$T/guest-env" | sort -u)" = "/home/admin/other-tree /var/tmp/guard-release-check/other-out" ] && pass "a tree and a checks' folder of the host's own are the guest's too" || fail "the guest's folders, not the default: $(sort -u "$T/guest-env" | tr '\n' '|')"
canned_linux
run all --
grep -q -- "--exclude=\*.deb" "$T/calls" && pass "what the guest kept is fetched without the package files" || fail "fetch call: $(grep -e '-cf' "$T/calls")"
# The machine recorded once the tree is in, before the first check, for left
# to compare with.
rec_at=$(grep -n "release-check.sh record$" "$T/calls" | head -n 1 | cut -d: -f1)
sync_at=$(grep -n "^exec -i stand-in-vm tar " "$T/calls" | head -n 1 | cut -d: -f1)
first_at=$(grep -n "release-check.sh guest build$" "$T/calls" | head -n 1 | cut -d: -f1)
[ -n "$rec_at" ] && [ -n "$sync_at" ] && [ -n "$first_at" ] && [ "$sync_at" -lt "$rec_at" ] && [ "$rec_at" -lt "$first_at" ] && pass "the machine is recorded after the sync and before the first check" || fail "record call at ${rec_at:-none}, sync ${sync_at:-none}, build ${first_at:-none}"
# What the checks keep is below a folder root makes and checks, mode 755,
# not in an account's home, so that the CI runner's and the notifier's
# stand-in accounts reach their folders in it (no other account
# can write there).
grep -q "/var/tmp/guard-release-check/out" "$T/calls" && ! grep -q "/home/admin/guard-release-check" "$T/calls" &&
	grep "/var/tmp/guard-release-check" "$T/calls" | grep -q "install -d -o root -g root -m 0755" &&
	grep "/var/tmp/guard-release-check" "$T/calls" | grep -q "0 755" &&
	pass "what the checks keep is below /var/tmp/guard-release-check, made and checked by root, mode 755" || fail "GOUT: $(grep -e 'guard-release-check' "$T/calls" | head -n 2)"
grep -F "! -name target" "$T/calls" | grep -q "crates/linux-client" && pass "the clear refuses a folder that is neither empty nor a Guard tree" || fail "clear: $(grep -F '! -name target' "$T/calls")"
grep -q "\.tree-time" "$T/calls" && pass "the commit's time is put beside the tree, for the package's file times" || fail "no .tree-time in: $(cat "$T/calls")"
order_of() { sed -E -n 's/^([a-z-]+) +(pass|FAIL|skip) +[0-9]+s  .*/\1/p' "$out/summary.txt" | tr '\n' ' '; }
order=$(order_of)
[ "$order" = "$all " ] && pass "every check in the list's order" || fail "order: $order"
head -n 1 "$out/summary.txt" | grep -q "^Release check (Linux), .*, stand-in-vm$" && pass "the summary's first line names the VM" || fail "first line: $(head -n 1 "$out/summary.txt")"
said "Tree: $(git -C "$T/repo" rev-parse HEAD), as git archive gives HEAD" && pass "the summary names the tree's commit" || fail "tree line: $(sed -n 2p "$out/summary.txt")"
said "Guest: Stand-in Linux" && pass "the summary names the guest" || fail "guest line missing"
grep -q '^exec -i stand-in-vm tar -xmf - -C /home/admin/guard-src$' "$T/calls" && pass "the tree is copied in with tar -m, so each file is newer than any earlier build" || fail "sync call: $(grep -- '-i' "$T/calls")"
grep -F "! -name target" "$T/calls" | grep -q "find \. -mindepth 1 -maxdepth 1" && pass "the guest's tree is cleared of all but target first" || fail "no clear: $(cat "$T/calls")"
grep -E -q "^bind +pass +[0-9]+s  102 passed, 0 failed, at least 102 expected$" "$out/summary.txt" && pass "a check's line gives its counts" || fail "bind's note: $(grep '^bind' "$out/summary.txt")"
[ -f "$out/bind.log" ] && grep -q "^PASS stand-in case 39$" "$out/bind.log" && grep -q "setup: stand-in" "$out/bind.log" && grep -q "cleanup: stand-in" "$out/bind.log" && pass "bind's log holds setup, bind and cleanup" || fail "bind log"

# selfprotect: daemon-check.sh's setup, selfprotect and cleanup, as bind
# and closed are run, counted against its 69 cases.
canned_linux
run selfprotect -- selfprotect
grep -E -q "^selfprotect +pass +[0-9]+s  76 passed, 0 failed, at least 76 expected$" "$out/summary.txt" &&
	grep -q "^PASS stand-in case 75$" "$out/selfprotect.log" && grep -q "setup: stand-in" "$out/selfprotect.log" && grep -q "cleanup: stand-in" "$out/selfprotect.log" &&
	pass "selfprotect runs between setup and cleanup, at least 76 expected" || fail "selfprotect: $(cat "$out/summary.txt" 2> /dev/null)"
run selfprotect-fewer FAKE_SELFPROTECT_PASS=75 -- selfprotect
has_line selfprotect FAIL && [ "$rc" = 1 ] && pass "75 of selfprotect's 76 cases: selfprotect fails, exit 1" || fail "selfprotect fewer: exit $rc: $(grep '^selfprotect' "$out/summary.txt")"

# lineage: daemon-check.sh's setup, lineage and cleanup, the sessions
# held by Guard's cgroup hierarchy, counted against
# its 26 cases.
canned_linux
run lineage -- lineage
grep -E -q "^lineage +pass +[0-9]+s  29 passed, 0 failed, at least 29 expected$" "$out/summary.txt" &&
	grep -q "^PASS stand-in case 28$" "$out/lineage.log" && grep -q "setup: stand-in" "$out/lineage.log" && grep -q "cleanup: stand-in" "$out/lineage.log" &&
	pass "lineage runs between setup and cleanup, at least 29 expected" || fail "lineage: $(cat "$out/summary.txt" 2> /dev/null)"
run lineage-fewer FAKE_LINEAGE_PASS=28 -- lineage
has_line lineage FAIL && [ "$rc" = 1 ] && pass "28 of lineage's 29 cases: lineage fails, exit 1" || fail "lineage fewer: exit $rc: $(grep '^lineage' "$out/summary.txt")"

# sshagent: daemon-check.sh's setup, sshagent and cleanup, Guard's SSH
# agent behind its proxy, counted against its 37
# and the CLONE_PARENT case, which counts once the cgroup lineage is in;
# and sshagent-install-check.sh, the installer's agent, against its 53.
canned_linux
run sshagent -- sshagent
grep -E -q "^sshagent +pass +[0-9]+s  46 passed, 0 failed, at least 46 expected$" "$out/summary.txt" &&
	grep -q "^PASS stand-in case 45$" "$out/sshagent.log" && grep -q "setup: stand-in" "$out/sshagent.log" && grep -q "cleanup: stand-in" "$out/sshagent.log" &&
	pass "sshagent runs between setup and cleanup, at least 46 expected" || fail "sshagent: $(cat "$out/summary.txt" 2> /dev/null)"
run sshagent-fewer FAKE_SSHAGENT_PASS=45 -- sshagent
has_line sshagent FAIL && [ "$rc" = 1 ] && pass "45 of sshagent's 46 cases: sshagent fails, exit 1" || fail "sshagent fewer: exit $rc: $(grep '^sshagent ' "$out/summary.txt")"
# persist: daemon-check.sh's setup, persist and cleanup, R-013 with
# Linux's places, counted against the 181: the 159 a
# VM run passed, the four of plain
# reads under load, and the eighteen of a failed record's reads and writes at
# places, its loud words and a key login to a stand-in sshd by a key in each
# of two files, before, during and after it, with the refusals' records, and
# a session's new authorized_keys2 refused.
run persist -- persist
grep -E -q "^persist +pass +[0-9]+s  181 passed, 0 failed, at least 181 expected$" "$out/summary.txt" &&
	grep -q "^PASS stand-in case 180$" "$out/persist.log" && grep -q "setup: stand-in" "$out/persist.log" && grep -q "cleanup: stand-in" "$out/persist.log" &&
	pass "persist runs between setup and cleanup, at least 181 expected" || fail "persist: $(cat "$out/summary.txt" 2> /dev/null)"
run persist-fewer FAKE_PERSIST_PASS=180 -- persist
has_line persist FAIL && [ "$rc" = 1 ] && pass "180 of persist's 181 cases: persist fails, exit 1" || fail "persist fewer: exit $rc: $(grep '^persist ' "$out/summary.txt")"
# reads: daemon-check.sh's setup, reads and cleanup, what install and
# build scripts read (R-022) by Linux's places, counted against its 66.
run reads -- reads
grep -E -q "^reads +pass +[0-9]+s  66 passed, 0 failed, at least 66 expected$" "$out/summary.txt" &&
	grep -q "^PASS stand-in case 65$" "$out/reads.log" && grep -q "setup: stand-in" "$out/reads.log" && grep -q "cleanup: stand-in" "$out/reads.log" &&
	pass "reads runs between setup and cleanup, at least 66 expected" || fail "reads: $(cat "$out/summary.txt" 2> /dev/null)"
run reads-fewer FAKE_READS_PASS=65 -- reads
has_line reads FAIL && [ "$rc" = 1 ] && pass "65 of reads' 66 cases: reads fails, exit 1" || fail "reads fewer: exit $rc: $(grep '^reads ' "$out/summary.txt")"
# attackcred, attackpersist and rootsession: daemon-check.sh's setup,
# each step and cleanup, the ATT&CK waves' rows, each counted against its
# cases.
for spec in attackcred:85:ATTACKCRED attackpersist:44:ATTACKPERSIST rootsession:127:ROOTSESSION; do
	step=${spec%%:*}
	least=${spec#*:}
	least=${least%%:*}
	run "$step" -- "$step"
	grep -E -q "^$step +pass +[0-9]+s  $least passed, 0 failed, at least $least expected$" "$out/summary.txt" &&
		grep -q "^PASS stand-in case $((least - 1))$" "$out/$step.log" && grep -q "setup: stand-in" "$out/$step.log" && grep -q "cleanup: stand-in" "$out/$step.log" &&
		pass "$step runs between setup and cleanup, at least $least expected" || fail "$step: $(cat "$out/summary.txt" 2> /dev/null)"
	run "$step-fewer" "FAKE_${spec##*:}_PASS=$((least - 1))" -- "$step"
	has_line "$step" FAIL && [ "$rc" = 1 ] && pass "$((least - 1)) of $step's $least cases: $step fails, exit 1" || fail "$step fewer: exit $rc: $(grep "^$step " "$out/summary.txt")"
done
# outside: outside-check.sh, Guard's own BPF programs with the real daemon
# and sessions, counted against its 444, every case it judges on 7.0; where
# the bpf LSM does not run, as on 6.8 by default, one of them is not judged.
# Its count has grown with each layer since its first passing run's 152; Neovim's and Flatpak's bus proxy's cases, and a
# user namespace's where the account can make none, are notes, not counted.
run outside -- outside
grep -E -q "^outside +pass +[0-9]+s  444 passed, 0 failed, at least 444 expected$" "$out/summary.txt" && pass "outside runs outside-check.sh, at least 444 expected" || fail "outside: $(cat "$out/summary.txt" 2> /dev/null)"
run outside-fewer FAKE_OUTSIDE_PASS=443 -- outside
has_line outside FAIL && [ "$rc" = 1 ] && pass "443 of outside-check.sh's 444 cases: outside fails, exit 1" || fail "outside fewer: exit $rc: $(grep '^outside' "$out/summary.txt")"
run outside-failing FAKE_OUTSIDE_FAIL=1 -- outside
has_line outside FAIL && [ "$rc" = 1 ] && pass "a failing case of outside-check.sh's: outside fails, exit 1" || fail "outside failing: exit $rc: $(grep '^outside' "$out/summary.txt")"
run sshinstall -- sshagent-install
grep -E -q "^sshagent-install +pass +[0-9]+s  53 passed, 0 failed, at least 53 expected$" "$out/summary.txt" && pass "sshagent-install runs sshagent-install-check.sh, at least 53 expected" || fail "sshagent-install: $(cat "$out/summary.txt" 2> /dev/null)"
run sshinstall-fewer FAKE_SSHINSTALL_PASS=52 -- sshagent-install
has_line sshagent-install FAIL && [ "$rc" = 1 ] && pass "52 of sshagent-install-check.sh's 53 cases: sshagent-install fails, exit 1" || fail "sshagent-install fewer: exit $rc: $(grep '^sshagent-install' "$out/summary.txt")"

# tests, run on the host with the stand-in cargo: the Linux crates' tests,
# guard's and control's among them, counted against at least 4700.
canned_linux
rm -f "$T/canned/tests" "$T/canned/tests.rc"
: > "$T/cargo-calls"
run tests -- tests
grep -E -q "^tests +pass +[0-9]+s  4700 passed, 0 failed, at least 4700 expected; 0 ignored$" "$out/summary.txt" && pass "tests: 4700 passed, at least 4700 expected" || fail "tests: $(grep '^tests' "$out/summary.txt" 2> /dev/null)"
grep -F -q -- "test --locked --offline --no-fail-fast -p linux-client -p policy -p lineage -p model -p guard -p control -p git-credential-guard -p dlog --target-dir " "$T/cargo-calls" && pass "tests runs the Linux crates' tests, guard and control among them, offline and locked, in the one target folder" || fail "tests' cargo: $(cat "$T/cargo-calls")"
run tests-fewer FAKE_TESTS_PASS=4699 -- tests
has_line tests FAIL && [ "$rc" = 1 ] && pass "4699 of the crates' 4700 tests: tests fails, exit 1" || fail "tests fewer: exit $rc: $(grep '^tests' "$out/summary.txt")"

# clippy and build, run on the host with the stand-in cargo: clippy on the
# Linux crates, guard and control among them; build makes guard as well as
# guardd-linux and guard-session, and fails without it.
canned_linux
rm -f "$T/canned/clippy" "$T/canned/clippy.rc"
: > "$T/cargo-calls"
run clippy -- clippy
grep -q -- "^clippy --locked --offline -p linux-client -p policy -p lineage -p model -p guard -p control -p git-credential-guard --all-targets --target-dir .* -- -D warnings$" "$T/cargo-calls" && pass "clippy runs on the Linux crates, guard and control among them" || fail "clippy: $(cat "$T/cargo-calls"): $(grep '^clippy' "$out/summary.txt")"
run clippy-fails FAKE_CARGO_RC=1 -- clippy
has_line clippy FAIL && pass "clippy finding anything fails" || fail "clippy fails: $(grep '^clippy' "$out/summary.txt")"
# build, by the tree's own packaging/linux/build-env.sh, as the package is.
mkdir -p "$G/packaging/linux"
cp "$here/../../packaging/linux/build-env.sh" "$G/packaging/linux/build-env.sh"
printf '[toolchain]\nchannel = "stable"\n' > "$G/rust-toolchain.toml"
canned_linux
rm -f "$T/canned/build" "$T/canned/build.rc"
: > "$T/cargo-calls"
run build-noguard FAKE_NO_GUARD=1 -- tests
has_line build FAIL && grep -q "cargo's output names guard at" "$out/build.log" && pass "build with no guard in cargo's output: build fails, naming it" || fail "build without guard: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
grep -F -q -- "toolchain, RUSTC $tc/rustc: build --locked --offline --release -p linux-client -p guard -p git-credential-guard -p analyse --target-dir " "$T/cargo-calls" && pass "build builds linux-client, guard, git-credential-guard and analyse, offline and locked, in the one target folder, with the pinned toolchain's cargo and rustc by their paths" || fail "build's cargo: $(cat "$T/cargo-calls")"
# Refused before cargo builds anything: a Cargo configuration file in the
# tree, however it is written, or in the Cargo home; RUSTUP_TOOLCHAIN; a
# rustup override for a folder above the tree; no pinned toolchain.
build_refused() {
	br_what=$1 br_said=$2
	shift 2
	: > "$T/cargo-calls"
	run build-refused "$@" -- build
	has_line build FAIL && grep -q -- "$br_said" "$out/build.log" && ! grep -q "^toolchain" "$T/cargo-calls" && pass "build with $br_what: refused, nothing built" || fail "build with $br_what: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log"): $(cat "$T/cargo-calls")"
}
mkdir -p "$G/.cargo"
printf '[source.crates-io]\nreplace-with = "vendored"\n[source.vendored]\ndirectory = "/nonexistent"\n' > "$G/.cargo/config.toml"
build_refused "a source replaced in the tree's Cargo configuration" "Cargo would read .*/tree/.cargo/config.toml"
rm -r "$G/.cargo"
mkdir -p "$T/chome"
printf 'include = [{ path = "more.toml" }]\n' > "$T/chome/config.toml"
build_refused "an include in the Cargo home's configuration" "Cargo would read $(cd "$T/chome" && pwd -P)/config.toml" "CARGO_HOME=$T/chome"
rm -r "$T/chome"
build_refused "RUSTUP_TOOLCHAIN set" "RUSTUP_TOOLCHAIN is set" RUSTUP_TOOLCHAIN=stable
printf '[overrides]\n"%s" = "nightly"\n' "$(cd "$T" && pwd -P)" > "$T/home/.rustup/settings.toml"
build_refused "a rustup override for a folder above the tree" "rustup overrides the toolchain for"
rm "$T/home/.rustup/settings.toml"
printf '[toolchain]\nchannel = "beta"\n' > "$G/rust-toolchain.toml"
build_refused "no toolchain where rust-toolchain.toml's pin would be" "the toolchain .* pins, beta, is not at"
printf '[toolchain]\nchannel = "stable"\n' > "$G/rust-toolchain.toml"
run build-noagent FAKE_NO_AGENT=1 -- tests
has_line build FAIL && grep -q "cargo's output names guard-ssh-agent at" "$out/build.log" && pass "build with no guard-ssh-agent in cargo's output: build fails, naming it" || fail "build without guard-ssh-agent: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
run build-nobusproxy FAKE_NO_BUSPROXY=1 -- tests
has_line build FAIL && grep -q "cargo's output names guard-bus-proxy at" "$out/build.log" && pass "build with no guard-bus-proxy in cargo's output: build fails, naming it" || fail "build without guard-bus-proxy: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
run build-nohelper FAKE_NO_HELPER=1 -- tests
has_line build FAIL && grep -q "cargo's output names git-credential-guard at" "$out/build.log" && pass "build with no git-credential-guard in cargo's output: build fails, naming it" || fail "build without git-credential-guard: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
# A target folder that is not new and empty is refused before cargo runs, and
# one that is, an empty folder or none, is made and built into.
mkdir -p "$T/stale-target/release/deps"
: > "$T/stale-target/release/deps/libz.so.1"
mkdir -p "$T/empty-target"
target_case() {
	tc_dir=$1
	: > "$T/cargo-calls"
	(
		cd "$G" || exit 99
		HOME=$T/home
		PATH=$T/home/.cargo/bin:$PATH
		STUB=$T
		export HOME PATH STUB
		. packaging/linux/build-env.sh
		guard_release_build "$tc_dir"
	) > "$T/target-case.log" 2>&1
	tc_rc=$?
}
target_case "$T/stale-target"
[ "$tc_rc" != 0 ] && grep -q "not new and empty" "$T/target-case.log" && [ ! -s "$T/cargo-calls" ] && [ -e "$T/stale-target/release/deps/libz.so.1" ] && pass "build into a target folder holding a file: refused, cargo not run, the file left" || fail "a stale target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log"): $(cat "$T/cargo-calls")"
target_case "$T/empty-target"
[ "$tc_rc" = 0 ] && [ -s "$T/cargo-calls" ] && pass "build into an empty target folder: built" || fail "an empty target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log")"
target_case "$T/fresh-target/made-by-the-build"
[ "$tc_rc" = 0 ] && [ -d "$T/fresh-target/made-by-the-build/release" ] && pass "build into a target folder that does not exist: made, and built into" || fail "a new target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log")"
# The folder the build script makes, or finds empty, carries the cache tag
# cargo writes only into a folder it makes itself and asks for before its
# clean removes one, whatever the folder was before.
[ -f "$T/fresh-target/made-by-the-build/CACHEDIR.TAG" ] && grep -q -F "Signature: 8a477f597d28d172789f06886806bc55" "$T/fresh-target/made-by-the-build/CACHEDIR.TAG" && pass "build into a target folder that does not exist: made with the cache tag its clean asks for" || fail "a new target folder has no cache tag: $(ls -A "$T/fresh-target/made-by-the-build" | tr '\n' ' ')"
[ -f "$T/empty-target/CACHEDIR.TAG" ] && pass "build into an empty folder that was there: given the cache tag too" || fail "an empty target folder was given no tag"
# A target folder named through a symbolic link is refused, though its
# destination is empty: realpath follows a link, so only the name as given
# shows one.
mkdir -p "$T/link-destination"
ln -s "$T/link-destination" "$T/link-target"
target_case "$T/link-target"
[ "$tc_rc" != 0 ] && grep -q "is a symbolic link" "$T/target-case.log" && [ ! -s "$T/cargo-calls" ] && pass "build into a target folder named through a symbolic link: refused, cargo not run" || fail "a linked target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log"): $(cat "$T/cargo-calls")"
target_case "$T/link-target/"
[ "$tc_rc" != 0 ] && grep -q "is a symbolic link" "$T/target-case.log" && pass "build into a symbolic link named with a trailing slash: refused" || fail "a linked target folder with a slash: exit $tc_rc: $(tail -n 3 "$T/target-case.log")"
# A file put in the target folder between the check and its making is not
# built into: the folder is made by mkdir, which fails where anything is,
# and an empty one is removed first, which fails if it is no longer empty.
# mkdir here puts a file in the folder just before it makes it, as another
# process that can write the folder above would.
raced_case() {
	rc_dir=$1 rc_empty=$2
	: > "$T/cargo-calls"
	(
		cd "$G" || exit 99
		HOME=$T/home
		PATH=$T/home/.cargo/bin:$PATH
		STUB=$T
		export HOME PATH STUB
		mkdir() {
			for rc_a; do rc_last=$rc_a; done
			case $rc_last in
			*/raced-target)
				command mkdir -p -- "$rc_last"
				: > "$rc_last/libz.so.1"
				;;
			esac
			command mkdir "$@"
		}
		rmdir() {
			for rc_a; do rc_last=$rc_a; done
			if [ "$rc_empty" = yes ]; then : > "$rc_last/libz.so.1"; fi
			command rmdir "$@"
		}
		. packaging/linux/build-env.sh
		guard_release_build "$rc_dir"
	) > "$T/target-case.log" 2>&1
	tc_rc=$?
}
raced_case "$T/raced-target" no
[ "$tc_rc" != 0 ] && grep -q "made by something else first" "$T/target-case.log" && [ ! -s "$T/cargo-calls" ] && pass "a file put in a new target folder as it is made: refused, cargo not run" || fail "a raced new target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log"): $(cat "$T/cargo-calls")"
rm -rf "$T/raced-target"
mkdir -p "$T/raced-target"
raced_case "$T/raced-target" yes
[ "$tc_rc" != 0 ] && grep -q "not new and empty now" "$T/target-case.log" && [ ! -s "$T/cargo-calls" ] && [ -e "$T/raced-target/libz.so.1" ] && pass "a file put in an empty target folder as it is removed: refused, cargo not run, the file left" || fail "a raced empty target folder: exit $tc_rc: $(tail -n 3 "$T/target-case.log"): $(cat "$T/cargo-calls")"
: > "$T/cargo-path"
# What an earlier run left in the folder, whoever made it and whether or not it
# has a cache tag, is gone after the build, whole.
: > "$G/target/stale-from-an-earlier-run"
mkdir -p "$G/target/release/deps"
: > "$G/target/release/deps/libz.so.1"
run build-all -- tests
[ ! -e "$G/target/stale-from-an-earlier-run" ] && [ ! -e "$G/target/release/deps/libz.so.1" ] && pass "build removes the target folder an earlier run left, whole, tag or none" || fail "build left what an earlier run made: $(ls -A "$G/target" | tr '\n' ' ')"
has_line build pass && grep '^build ' "$out/summary.txt" | grep -q "guardd-linux, guard-session, guard, guard-ssh-agent, guard-bus-proxy, guard-dns and git-credential-guard where cargo's own output names them" && pass "build with all seven: build passes, naming them" || fail "build: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
# The pinned cargo gets PATH as its own folder, then the system's, not the
# caller's, whose first folder here is the stand-in cargo's and realpath's.
[ "$(head -n 1 "$T/cargo-path")" = "$tc:/usr/bin:/bin" ] && pass "build runs the pinned cargo with PATH its own folder, /usr/bin and /bin, not the caller's" || fail "build's PATH for cargo: $(cat "$T/cargo-path")"
# A second run in a row starts from the folder the first made, and passes
# again.
run build-again -- build
has_line build pass && pass "build twice in a row: the second run starts from the first's folder and passes" || fail "build again: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
# A target folder that is a link is not the check's own to remove: it is not,
# nothing behind it is touched, and the check fails there.
rm -r "$G/target"
mkdir -p "$T/elsewhere/release"
: > "$T/elsewhere/release/keep"
ln -s "$T/elsewhere" "$G/target"
run build-link -- build
has_line build FAIL && grep -q "could not be removed" "$out/build.log" && [ -e "$T/elsewhere/release/keep" ] && pass "build with a link as its target folder: not removed, nothing behind it touched, the check fails" || fail "build with a link: $(grep '^build' "$out/summary.txt"): $(tail -n 3 "$out/build.log")"
rm "$G/target"

# Only the source tree's own target folder is ever removed: a folder, no link,
# and exactly SRC/target for an absolute SRC that is not / and not empty.
rot() { (eval "$(sed -n '/^remove_own_target() {$/,/^}$/p' "$script")"; SRC=$1; remove_own_target "$2"); }
mkdir -p "$T/rot/src/target/deep" "$T/rot/other/target" "$T/rot/behind"
: > "$T/rot/src/target/deep/f"
: > "$T/rot/other/target/f"
: > "$T/rot/behind/f"
rot_src=$(cd "$T/rot/src" && pwd -P)
rot "$rot_src" "$T/rot/other/target"
r1=$?
rot "" "$rot_src/target"
r2=$?
rot "/" "//target"
r3=$?
# An empty source folder reads as the folder the check is in, so what it names
# there is the folder's own target: refused all the same.
(cd "$rot_src" && rot "" "$rot_src/target")
r7=$?
rot "$rot_src" ""
r4=$?
ln -s "$T/rot/behind" "$T/rot/linksrc"
mkdir -p "$T/rot/linksrc2"
ln -s "$T/rot/behind" "$T/rot/linksrc2/target"
rot "$T/rot/linksrc2" "$(cd "$T/rot/linksrc2" && pwd -P)/target"
r5=$?
: > "$T/rot/filesrc"
mkdir -p "$T/rot/filedir"
: > "$T/rot/filedir/target"
rot "$T/rot/filedir" "$(cd "$T/rot/filedir" && pwd -P)/target"
r6=$?
[ "$r1" != 0 ] && [ "$r2" != 0 ] && [ "$r3" != 0 ] && [ "$r4" != 0 ] && [ "$r5" != 0 ] && [ "$r6" != 0 ] && [ "$r7" != 0 ] && [ -e "$T/rot/src/target/deep/f" ] && [ -e "$T/rot/other/target/f" ] && [ -e "$T/rot/behind/f" ] && [ -e "$T/rot/filedir/target" ] && pass "removing a target folder: another path, an empty or / source folder, an empty path, a link and a file are refused, and nothing is removed" || fail "unsafe removals: $r1 $r2 $r3 $r4 $r5 $r6 $r7"
# A source folder whose name ends in a newline reads back without it from a
# command substitution, so its target folder, named as the check names it, is its
# sibling's: refused, and neither is removed.
rot_nl='
'
mkdir -p "$T/rot/nl$rot_nl/target" "$T/rot/nl/target"
: > "$T/rot/nl/target/f"
: > "$T/rot/nl$rot_nl/target/f"
rot "$T/rot/nl$rot_nl" "$(cd "$T/rot/nl$rot_nl" && pwd -P)/target"
r8=$?
# And named whole, newline and all, which no substitution has dropped: refused too.
rot "$T/rot/nl$rot_nl" "$T/rot/nl$rot_nl/target"
r9=$?
[ "$r8" != 0 ] && [ "$r9" != 0 ] && [ -e "$T/rot/nl/target/f" ] && [ -e "$T/rot/nl$rot_nl/target/f" ] && pass "removing a target folder: a source folder with a newline at the end of its name is refused, named as the check names it or whole, and nothing is removed" || fail "a newline in the source folder: $r8 $r9"
# No target folder is nothing to remove, and a success: a build on a tree that
# has none must not fail for it.
mkdir -p "$T/rot/bare"
rot "$T/rot/bare" "$(cd "$T/rot/bare" && pwd -P)/target"
[ "$?" = 0 ] && [ -z "$(ls -A "$T/rot/bare")" ] && pass "removing a target folder: none there is a success, and nothing is made or removed" || fail "removing a target folder that is not there: $?"
rot "$rot_src" "$rot_src/target"
[ "$?" = 0 ] && [ ! -e "$T/rot/src/target" ] && [ -d "$T/rot/src" ] && pass "removing a target folder: SRC/target alone is removed, whole, its source folder left" || fail "the source tree's own target folder was not removed alone"

# A build that fails stops the checks after it, left but: none is run, each is
# a failure saying so, and the stand-in outside check is not run at all, so no
# check is of the programs an earlier build left.
canned_linux
rm -f "$T/canned/build" "$T/canned/build.rc"
run build-stops FAKE_CARGO_RC=1 -- outside cli
has_line build FAIL && has_line outside FAIL && has_line cli FAIL && has_line left pass && grep -q "^outside .*not run: the build failed" "$out/summary.txt" && grep -q "^cli .*not run: the build failed" "$out/summary.txt" && [ ! -e "$out/outside.log" ] && [ ! -e "$out/cli.log" ] && [ "$rc" = 1 ] && pass "a failed build stops the run: the checks after it are not run and fail, and left still runs, exit 1" || fail "build stops: exit $rc: $(cat "$out/summary.txt")"
canned_linux
rm -f "$T/canned/build" "$T/canned/build.rc"
run build-stops-named FAKE_CARGO_RC=1 -- outside
has_line outside FAIL && grep -q "^outside .*not run: the build failed" "$out/summary.txt" && [ "$rc" = 1 ] && pass "a failed build stops a run of one named check too" || fail "build stops, named: exit $rc: $(cat "$out/summary.txt")"

# A check that runs the release programs runs only the ones this tree's build
# made: the log's head names the commit they were built from and guardd-linux's
# hash, and the check fails where the commit is not the tree's, a program is
# not the one hashed, or there is no record; the checks that run none are not
# held to it.
guest_run() {
	gr_name=$1
	(
		cd "$T" || exit 99
		HOME=$T/home RUSTUP_HOME=$T/home/.rustup GUARD_SRC=$G GUARD_OUT=$T/gout-direct RC_SUDO=env STUB=$T "$GUEST_SH" "$G/scripts/linux/release-check.sh" guest "$gr_name"
	) > "$T/guest-$gr_name.txt" 2>&1
	grc=$?
}
canned_linux
empty_hash=$(printf '' | shasum -a 256 | cut -d' ' -f1)
guest_run outside
grep -q "^== programs under test: built from stand-in-commit, the tree is stand-in-commit; guardd-linux $empty_hash\$" "$T/guest-outside.txt" && [ "$grc" = 0 ] && tail -n 1 "$T/guest-outside.txt" | grep -q "^result: pass outside: " && pass "a check that runs the programs: its log's head names the commit and guardd-linux's hash, and it passes where they are this tree's" || fail "programs current: exit $grc: $(head -n 3 "$T/guest-outside.txt"): $(tail -n 1 "$T/guest-outside.txt")"
# A lower least, given where a machine cannot run a named case.
gl_list=$(sed -n 's/^outside:\([0-9]*\)$/\1/p' "$script")
gl_lower=$((gl_list - 4))
export FAKE_OUTSIDE_PASS="$gl_lower" GUARD_LEAST="$gl_lower" OUTSIDE_NO_RESTART=1
guest_run outside
[ "$grc" = 0 ] && [ "$(tail -n 1 "$T/guest-outside.txt")" = "result: pass outside: $gl_lower passed, 0 failed, at least $gl_lower expected, $gl_list in the virtual machine" ] && grep -q 'no restart "1"' "$T/guest-outside.txt" && pass "a lower least holds the check to that many, and its line says both; outside-check.sh is told of the restart" || fail "a lower least: exit $grc: $(tail -n 1 "$T/guest-outside.txt")"
GUARD_LEAST=$((gl_lower + 1))
guest_run outside
[ "$grc" = 1 ] && pass "one case fewer than the lower least fails" || fail "fewer than the lower least: exit $grc: $(tail -n 1 "$T/guest-outside.txt")"
unset GUARD_LEAST OUTSIDE_NO_RESTART
guest_run outside
[ "$grc" = 1 ] && grep -q 'no restart ""' "$T/guest-outside.txt" && pass "with no lower least given, the list's own holds" || fail "no lower least: exit $grc: $(tail -n 1 "$T/guest-outside.txt")"
unset FAKE_OUTSIDE_PASS
export GUARD_LEAST=$((gl_list + 1))
guest_run outside
unset GUARD_LEAST
[ "$grc" = 0 ] && tail -n 1 "$T/guest-outside.txt" | grep -q "at least $gl_list expected$" && pass "a least above the list's own changes nothing" || fail "a higher least: exit $grc: $(tail -n 1 "$T/guest-outside.txt")"
printf 'a-later-commit\n' > "$G/.tree-commit"
guest_run outside
[ "$grc" = 1 ] && grep -q "^result: FAIL outside: the programs in .*/target/release were built from stand-in-commit, not from this tree, a-later-commit; run the build check\$" "$T/guest-outside.txt" && ! grep -q "stand-in outside-check" "$T/guest-outside.txt" && pass "programs built from another commit than the tree's: the check fails, naming both, and does not run" || fail "stale commit: exit $grc: $(cat "$T/guest-outside.txt")"
printf 'stand-in-commit\n' > "$G/.tree-commit"
printf 'a program an earlier build left\n' > "$G/target/release/guardd-linux"
guest_run outside
[ "$grc" = 1 ] && grep -q "^result: FAIL outside: not the programs the build check made from this tree, whose record has their hashes: guardd-linux\$" "$T/guest-outside.txt" && grep -q "^== guardd-linux: the record has $empty_hash, the file gave [0-9a-f]\{64\}, and asked again [0-9a-f]\{64\}\$" "$T/guest-outside.txt" && pass "a program that is not the one the build hashed: the check fails, naming it, and its log holds both hashes" || fail "changed program: exit $grc: $(tail -n 2 "$T/guest-outside.txt")"
canned_linux

# A busy machine can give no hash for a file that is there: only that is asked
# again, three times in all. A stand-in sha256sum gives none the first
# HASH_NONE times it is asked, then HASH_SAID; hashed prints what sha256_of
# answers and how often it asked.
mkdir -p "$T/hash"
cat > "$T/hash/sha256sum" << 'EOF'
#!/bin/sh
echo "$1" >> "$STUB/hash/asked"
[ "$(wc -l < "$STUB/hash/asked")" -gt "${HASH_NONE:-0}" ] || exit 1
printf '%s  %s\n' "$HASH_SAID" "$1"
EOF
printf '#!/bin/sh\n' > "$T/hash/sleep"
chmod 755 "$T/hash/sha256sum" "$T/hash/sleep"
{
	sed -n -e '/^hash_once() {$/,/^}$/p' -e '/^sha256_of() {$/,/^}$/p' "$script"
	echo 'sha256_of "$1"'
} > "$T/hash/of.sh"
hashed() {
	: > "$T/hash/asked"
	hd_got=$(PATH=$T/hash:$PATH STUB=$T HASH_NONE=$1 HASH_SAID=said "$GUEST_SH" "$T/hash/of.sh" "$2" 2> /dev/null)
	echo "${hd_got:-none} $(wc -l < "$T/hash/asked" | tr -d ' ')"
}
hash_file=$G/target/release/guard
hd="$(hashed 0 "$hash_file"), $(hashed 1 "$hash_file"), $(hashed 2 "$hash_file"), $(hashed 9 "$hash_file")"
[ "$hd" = "said 1, said 2, said 3, none 3" ] && pass "no hash for a file that is there: asked again, three times in all, and never once there is one" || fail "a hash asked again: $hd"
: > "$T/hash/unreadable"
chmod 000 "$T/hash/unreadable"
hd="$(hashed 9 "$T/hash/not-there"), $(hashed 9 "$G/target/release"), $(hashed 9 "$T/hash/unreadable")"
[ "$hd" = "none 1, none 1, none 1" ] && pass "a file that is not there, a folder and a file that cannot be read: no hash, and not asked again" || fail "no file to hash: $hd"
: > "$T/hash/asked"
(PATH=$T/hash:$PATH HASH_NONE=1 HASH_SAID=$empty_hash; export PATH HASH_NONE HASH_SAID; guest_run outside; exit "$grc")
grc=$?
[ "$grc" = 0 ] && grep -q "^== $G/target/release/guardd-linux is there and gave no hash; asked again, 2 of 3\$" "$T/guest-outside.txt" && pass "one hash that did not come back: the check goes on, and its log says it was asked again" || fail "a hash that did not come back once: exit $grc: $(head -n 4 "$T/guest-outside.txt"): $(tail -n 1 "$T/guest-outside.txt")"
: > "$T/hash/asked"
(PATH=$T/hash:$PATH HASH_NONE=999 HASH_SAID=$empty_hash; export PATH HASH_NONE HASH_SAID; guest_run outside; exit "$grc")
grc=$?
[ "$grc" = 1 ] && grep -q "^result: FAIL outside: not the programs the build check made" "$T/guest-outside.txt" && grep -q "^== guardd-linux: the record has $empty_hash, the file gave none, and asked again \$" "$T/guest-outside.txt" && pass "a hash that never comes back: the check still fails" || fail "a hash that never comes back: exit $grc: $(tail -n 2 "$T/guest-outside.txt")"
rm -f "$G/target/.guard-built-from"
for gc in outside cli; do
	guest_run "$gc"
	[ "$grc" = 1 ] && grep -q "^result: FAIL $gc: no record that the programs in .*/target/release were built from this tree" "$T/guest-$gc.txt" && pass "no record of a build: $gc fails, saying so" || fail "no record, $gc: exit $grc: $(tail -n 2 "$T/guest-$gc.txt")"
done
guest_run clippy
[ "$grc" = 0 ] && ! grep -q "programs under test" "$T/guest-clippy.txt" && pass "a check that runs none of the release programs, clippy, is not held to the record" || fail "clippy: exit $grc: $(tail -n 2 "$T/guest-clippy.txt")"

# outside-check.sh: its daemon's start is judged, and its helpers hold.
oc=$here/outside-check.sh
sh -n "$oc" && pass "sh -n outside-check.sh" || fail "sh -n outside-check.sh"
if command -v dash > /dev/null; then dash -n "$oc" && pass "dash -n outside-check.sh" || fail "dash -n outside-check.sh"; fi
mkdir -p "$T/oc/W" "$T/oc/T"
cat > "$T/oc/dead" << 'EOF'
#!/bin/sh
echo "guardd-linux: unknown argument \"--attach\"" >&2
exit 2
EOF
cat > "$T/oc/alive" << 'EOF'
#!/bin/sh
echo "guardd-linux: started in 1 ms: stand-in" >&2
exec sleep 30
EOF
cat > "$T/oc/flaky" << 'EOF'
#!/bin/sh
echo "guardd-linux: started in 1 ms: stand-in" >&2
echo "guardd-linux: a fault of its own" >&2
exit 3
EOF
chmod 755 "$T/oc/dead" "$T/oc/alive" "$T/oc/flaky"
oc_start() {
	(
		set -u
		eval "$(sed -n '/^start_guardd() {$/,/^}$/p;/^wait_started() {$/,/^}$/p;/^guardd_up() {$/,/^}$/p;/^guardd_failed() {$/,/^}$/p;/^count() {$/,/^}$/p;/^fail() {$/,/^}$/p' "$oc")"
		GUARDD=$1
		W=$T/oc/W
		T=$T/oc/T
		AGENT=/bin/sh
		fails=0
		gpid=""
		: > "$W/guardd.log"
		start_guardd --attach told
		kill "$gpid" 2> /dev/null
		echo "started"
	)
}
oc_dead=$(oc_start "$T/oc/dead" 2>&1)
oc_rc=$?
[ "$oc_rc" = 1 ] && printf '%s' "$oc_dead" | grep -q "^FAIL: guardd-linux did not start and stay running (--attach told gave no start line): .*unknown argument" && ! printf '%s' "$oc_dead" | grep -q "^started" && pass "outside-check.sh: a daemon that ends at its start ends the check with the daemon's own words, not every case run against none" || fail "a dead daemon: exit $oc_rc: $oc_dead"
oc_flaky=$(oc_start "$T/oc/flaky" 2>&1)
oc_rc=$?
[ "$oc_rc" = 1 ] && printf '%s' "$oc_flaky" | grep -q "^FAIL: guardd-linux did not start and stay running (--attach told: it ended): .*a fault of its own" && pass "outside-check.sh: a daemon that says it started and then ends is found ended, with its words" || fail "a flaky daemon: exit $oc_rc: $oc_flaky"
oc_alive=$(oc_start "$T/oc/alive" 2>&1)
oc_rc=$?
[ "$oc_rc" = 0 ] && [ "$oc_alive" = started ] && pass "outside-check.sh: a daemon that starts and stays running goes on" || fail "a live daemon: exit $oc_rc: $oc_alive"
# start_sigtarget is called with one word, and set -u is on.
sed -n '/^start_sigtarget() {$/,/^}$/p' "$oc" > "$T/oc/sigtarget-fn"
grep -q '\${2:-}' "$T/oc/sigtarget-fn" && ! grep -q '[^{]\$2' "$T/oc/sigtarget-fn" && pass "outside-check.sh: start_sigtarget reads its optional word as \${2:-}, so one word under set -u does not end the check" || fail "start_sigtarget: $(grep -n '\$2' "$T/oc/sigtarget-fn")"
# attach.py: it compiles, and attaches as its own child's parent, ending the
# child however it ends, with the reading of the child's memory put by a stub
# where the host has no /proc.
sed -n "/^cat > \"\$D\/attach.py\" << 'EOF'\$/,/^EOF\$/p" "$oc" | sed '1d;$d' > "$T/oc/attach.py"
python3 -m py_compile "$T/oc/attach.py" 2> "$T/oc/pyc.txt" && pass "outside-check.sh: attach.py compiles" || fail "attach.py: $(cat "$T/oc/pyc.txt")"
cat > "$T/oc/patch.py" << 'EOF'
import sys
t = open(sys.argv[1]).read()
maps = 'with open("/proc/%d/maps" % pid) as m:\n    start = int(m.readline().split("-")[0], 16)'
mem = '        fd = os.open("/proc/%d/mem" % pid, os.O_RDONLY)\n        os.pread(fd, 8, start)'
if maps not in t or mem not in t:
    sys.exit("attach.py's reads are not where the stub expects them")
t = t.replace(maps, "start = 0")
t = t.replace(mem, '        print("child", pid)\n        if os.environ.get("ATTACH_STUB_REFUSE"):\n            raise OSError(13, "Permission denied")\n        os.kill(pid, 0)')
open(sys.argv[2], "w").write(t)
EOF
python3 -I "$T/oc/patch.py" "$T/oc/attach.py" "$T/oc/attach-stub.py" 2> "$T/oc/patch.txt" || fail "attach.py stub: $(cat "$T/oc/patch.txt")"
for am in own own-script; do
	# Its output to a file, since a pipe held open by a child left running would
	# keep the reading shell waiting until the child ended by itself.
	python3 -I "$T/oc/attach-stub.py" "$am" mem > "$T/oc/ao.txt" 2>&1
	ar=$?
	ao=$(cat "$T/oc/ao.txt")
	ac=$(printf '%s\n' "$ao" | sed -n 's/^child //p')
	[ "$ar" = 0 ] && printf '%s\n' "$ao" | grep -q "^reached\$" && [ -n "$ac" ] && ! kill -0 "$ac" 2> /dev/null && pass "attach.py $am mem: it starts its own child, attaches to it and ends it, reached" || fail "attach.py $am: exit $ar: $ao"
	ATTACH_STUB_REFUSE=1 python3 -I "$T/oc/attach-stub.py" "$am" mem > "$T/oc/ao.txt" 2>&1
	ar=$?
	ao=$(cat "$T/oc/ao.txt")
	ac=$(printf '%s\n' "$ao" | sed -n 's/^child //p')
	[ "$ar" = 1 ] && printf '%s\n' "$ao" | grep -q "^refused: Permission denied\$" && [ -n "$ac" ] && ! kill -0 "$ac" 2> /dev/null && pass "attach.py $am mem: a refused attach is said, exit 1, and the child is ended" || fail "attach.py $am refused: exit $ar: $ao"
done

# proglen.py reads a loaded program's length back from the kernel: it compiles,
# and goes by the system call's own numbers, the bpf call's number by machine,
# and the two programs' floors are named where the cases read them.
sed -n "/^cat > \"\$D\/proglen.py\" << 'EOF'\$/,/^EOF\$/p" "$oc" | sed '1d;$d' > "$T/oc/proglen.py"
python3 -m py_compile "$T/oc/proglen.py" 2> "$T/oc/pyc2.txt" && grep -q '"aarch64": 280, "x86_64": 321' "$T/oc/proglen.py" && grep -q 'bpf(7, attr)' "$T/oc/proglen.py" && grep -q 'bpf(13, attr)' "$T/oc/proglen.py" && grep -q 'bpf(15, attr)' "$T/oc/proglen.py" && grep -q '\[20:24\]' "$T/oc/proglen.py" && pass "outside-check.sh: proglen.py compiles and reads xlated_prog_len of the program a pinned link holds" || fail "proglen.py: $(cat "$T/oc/pyc2.txt")"
[ "$(grep -c 'kernel keeps it whole, at least \$SIGDUMP_MIN' "$oc")" = 1 ] && [ "$(grep -c -F '[ "${out:-0}" -ge "$SIGDUMP_MIN" ] 2> /dev/null' "$oc")" = 1 ] && [ "$(grep -c -F '[ "${out:-0}" -ge "$ATTACH_MIN" ] 2> /dev/null' "$oc")" = 1 ] && [ "$(grep -c 'kernel keeps it whole, at least \$ATTACH_MIN' "$oc")" = 1 ] && [ "$(grep -c '^SIGDUMP_MIN=400$' "$oc")" = 1 ] && [ "$(grep -c '^ATTACH_MIN=400$' "$oc")" = 1 ] && pass "outside-check.sh: each of R-033's two programs is checked for being kept whole, against a floor of its own" || fail "program length cases: $(grep -n 'MIN' "$oc" | cut -c 1-100 | tr '\n' '|')"

# What Guard's attach program is asked, by Yama's scope and the form the
# programs run in, and how a refused attach reads: the cases that expect a line
# of Guard's expect it only where the program is asked.
oc_sees() {
	(
		eval "$(sed -n '/^yama_ok() {/p;/^sees() {$/,/^}$/p' "$oc")"
		lsm_on=$1
		scope=$2
		if sees "$3"; then echo yes; else echo no; fi
	)
}
oc_table=""
for oc_l in yes no; do
	for oc_s in 0 1 2 3; do
		for oc_k in any userns plain; do
			oc_table="$oc_table $oc_l$oc_s$oc_k=$(oc_sees $oc_l $oc_s $oc_k)"
		done
	done
done
oc_want=" yes0any=yes yes0userns=yes yes0plain=yes yes1any=yes yes1userns=yes yes1plain=no yes2any=no yes2userns=yes yes2plain=no yes3any=no yes3userns=no yes3plain=no no0any=yes no0userns=yes no0plain=yes no1any=yes no1userns=yes no1plain=yes no2any=yes no2userns=yes no2plain=yes no3any=yes no3userns=yes no3plain=yes"
[ "$oc_table" = "$oc_want" ] && pass "outside-check.sh: Guard's attach program is expected to be asked after Yama's allowing, at scope 0 and 1 for the target that named any tracer, at 0, 1 and 2 for the one in the account's own user namespace, at 0 for the others, and always as tracing programs" || fail "sees: $oc_table"
oc_refused() {
	(
		eval "$(sed -n '/^refused_by() {$/,/^}$/p;/^has() {/p' "$oc")"
		out=$2
		if refused_by "$1"; then echo yes; else echo no; fi
	)
}
oc_got="$(oc_refused mem "refused: Permission denied") $(oc_refused vmread "refused: Permission denied") $(oc_refused mem "refused: Operation not permitted") $(oc_refused vmread "refused: Operation not permitted") $(oc_refused mem reached) $(oc_refused seize reached)"
[ "$oc_got" = "yes no yes yes no no" ] && pass "outside-check.sh: a refused open of /proc/PID/mem reads Permission denied or Operation not permitted, the other attaches Operation not permitted, and a reached attach is no refusal" || fail "refused_by: $oc_got"

# An io_uring open of /proc/PID/mem refused by a module ends uring-open.py with 2
# and Permission denied, or with 1 and Operation not permitted, and nothing else
# is a refusal: not the other code, not a missing completion, not an open.
oc_uring() {
	(
		eval "$(sed -n '/^uring_refused() {$/,/^}$/p;/^has() {/p' "$oc")"
		out=$2
		if uring_refused "$1"; then echo yes; else echo no; fi
	)
}
oc_got="$(oc_uring 2 "refused through io_uring: /proc/9/mem: Permission denied") $(oc_uring 1 "refused through io_uring: /proc/9/mem: Operation not permitted") $(oc_uring 1 "refused through io_uring: /proc/9/mem: Permission denied") $(oc_uring 2 "refused through io_uring: /proc/9/mem: Operation not permitted") $(oc_uring 2 "no completion") $(oc_uring 0 "opened /proc/9/mem through io_uring") $(oc_uring 3 "io_uring could not be set up: Permission denied")"
[ "$oc_got" = "yes yes no no no no no" ] && pass "outside-check.sh: a refused io_uring open of /proc/PID/mem is told by uring-open.py's code and the kernel's words together" || fail "uring_refused: $oc_got"
# Each observe start waits for a start line of its own: with one already in the
# log from an earlier daemon, a daemon that ends at its start is still found out.
cat > "$T/oc/observed" << 'EOF'
#!/bin/sh
echo "guardd-linux: started in 1 ms: observe run $*" >> "$OC_LOG"
exec sleep 30
EOF
chmod 755 "$T/oc/observed"
oc_observed() {
	(
		set -u
		eval "$(sed -n '/^start_observed() {$/,/^}$/p;/^wait_started() {$/,/^}$/p;/^guardd_up() {$/,/^}$/p;/^guardd_failed() {$/,/^}$/p;/^count() {$/,/^}$/p;/^fail() {$/,/^}$/p' "$oc")"
		GUARDD=$1
		W=$T/oc/W
		T=$T/oc/T
		AGENT=/bin/sh
		OC_LOG=$W/guardd.log
		export OC_LOG
		fails=0
		gpid=""
		echo "guardd-linux: started in 1 ms: an earlier run, outside-check-observe-attach" > "$W/guardd.log"
		start_observed outside-check-observe --attach refused
		kill "$gpid" 2> /dev/null
		echo "started"
	)
}
oc_dead=$(oc_observed "$T/oc/dead" 2>&1)
oc_rc=$?
[ "$oc_rc" = 1 ] && printf '%s' "$oc_dead" | grep -q "^FAIL: guardd-linux did not start and stay running (the observe start outside-check-observe gave no start line)" && ! printf '%s' "$oc_dead" | grep -q "^started" && pass "outside-check.sh: an observe daemon that ends at its start is found out though an earlier start line is in the log" || fail "a dead observe daemon: exit $oc_rc: $oc_dead"
oc_alive=$(oc_observed "$T/oc/observed" 2>&1)
oc_rc=$?
[ "$oc_rc" = 0 ] && [ "$oc_alive" = started ] && pass "outside-check.sh: an observe daemon that writes its own start line goes on" || fail "a live observe daemon: exit $oc_rc: $oc_alive"
[ "$(grep -c '^start_observed outside-check-observe' "$oc")" = 3 ] && ! grep -q 'grep -q "run outside-check-observe' "$oc" && pass "outside-check.sh: the three observe starts go through start_observed, and none waits on a grep of the whole log for its run's name" || fail "the observe starts: $(grep -n 'outside-check-observe' "$oc" | cut -c 1-120 | tr '\n' ' ')"
# The session's attach to its own child and to its own script's process is judged
# by Yama's scope, since Yama refuses it where the scope allows no attach.
[ "$(grep -c "attach to its own child is refused, by Yama" "$oc")" = 2 ] && [ "$(grep -c "attach to its own script's process is refused, by Yama" "$oc")" = 1 ] && pass "outside-check.sh: the own-child and own-script cases are judged as refused by Yama where the scope allows no attach" || fail "own child cases: $(grep -c 'is refused, by Yama' "$oc")"

rm -f "$G/packaging/linux/build-env.sh" "$G/rust-toolchain.toml"
rmdir "$G/packaging/linux" "$G/packaging"
mkdir -p "$G/target/release"

# cli: cli-check.sh, the guard command and its notifier, counted against
# its 309 cases, given a folder to keep what it makes in.
canned_linux
run cli -- cli
grep -E -q "^cli +pass +[0-9]+s  309 passed, 0 failed, at least 309 expected$" "$out/summary.txt" && pass "cli runs cli-check.sh, at least 309 expected" || fail "cli: $(cat "$out/summary.txt" 2> /dev/null)"
run cli-fewer FAKE_CLI_PASS=258 -- cli
has_line cli FAIL && [ "$rc" = 1 ] && pass "258 of cli-check.sh's 309 cases: cli fails, exit 1" || fail "cli fewer: exit $rc: $(grep '^cli' "$out/summary.txt")"

# busproxy: busproxy-check.sh, Guard's filtering proxy for the session bus,
# counted against its 107 cases, the 103 it had and the four of the phrase's
# mark on a session's notification, given a folder to keep what it makes in.
canned_linux
run busproxy -- busproxy
grep -E -q "^busproxy +pass +[0-9]+s  107 passed, 0 failed, at least 107 expected$" "$out/summary.txt" && pass "busproxy runs busproxy-check.sh, at least 107 expected" || fail "busproxy: $(cat "$out/summary.txt" 2> /dev/null)"
run busproxy-fewer FAKE_BUSPROXY_PASS=106 -- busproxy
has_line busproxy FAIL && [ "$rc" = 1 ] && pass "106 of busproxy-check.sh's 107 cases: busproxy fails, exit 1" || fail "busproxy fewer: exit $rc: $(grep '^busproxy' "$out/summary.txt")"

# footholds: footholds-check.sh, what footholds from outside on Linux only
# tell, counted against its 69 cases, given a folder to keep what it makes
# in.
canned_linux
run footholds -- footholds
grep -E -q "^footholds +pass +[0-9]+s  69 passed, 0 failed, at least 69 expected$" "$out/summary.txt" && pass "footholds runs footholds-check.sh, at least 69 expected" || fail "footholds: $(cat "$out/summary.txt" 2> /dev/null)"
run footholds-fewer FAKE_FOOTHOLDS_PASS=68 -- footholds
has_line footholds FAIL && [ "$rc" = 1 ] && pass "68 of footholds-check.sh's 69 cases: footholds fails, exit 1" || fail "footholds fewer: exit $rc: $(grep '^footholds' "$out/summary.txt")"

# remote: remote-check.sh, the remote kind behind its switch, counted against
# its 67 cases, given a folder to keep what it makes in.
canned_linux
run remote -- remote
grep -E -q "^remote +pass +[0-9]+s  67 passed, 0 failed, at least 67 expected$" "$out/summary.txt" && pass "remote runs remote-check.sh, at least 67 expected" || fail "remote: $(cat "$out/summary.txt" 2> /dev/null)"
run remote-fewer FAKE_REMOTE_PASS=66 -- remote
has_line remote FAIL && [ "$rc" = 1 ] && pass "66 of remote-check.sh's 67 cases: remote fails, exit 1" || fail "remote fewer: exit $rc: $(grep '^remote' "$out/summary.txt")"
# exposed: exposed-check.sh, the exposed kind behind its switch, counted
# against its 59 cases, given a folder to keep what it makes in.
run exposed -- exposed
grep -E -q "^exposed +pass +[0-9]+s  59 passed, 0 failed, at least 59 expected$" "$out/summary.txt" && pass "exposed runs exposed-check.sh, at least 59 expected" || fail "exposed: $(cat "$out/summary.txt" 2> /dev/null)"
run exposed-fewer FAKE_EXPOSED_PASS=58 -- exposed
has_line exposed FAIL && [ "$rc" = 1 ] && pass "58 of exposed-check.sh's 59 cases: exposed fails, exit 1" || fail "exposed fewer: exit $rc: $(grep '^exposed' "$out/summary.txt")"
# content: content-check.sh, the content kind behind its switch, counted
# against its 65 cases, given a folder to keep what it makes in.
run content -- content
grep -E -q "^content +pass +[0-9]+s  65 passed, 0 failed, at least 65 expected$" "$out/summary.txt" && pass "content runs content-check.sh, at least 65 expected" || fail "content: $(cat "$out/summary.txt" 2> /dev/null)"
run content-fewer FAKE_CONTENT_PASS=64 -- content
has_line content FAIL && [ "$rc" = 1 ] && pass "64 of content-check.sh's 65 cases: content fails, exit 1" || fail "content fewer: exit $rc: $(grep '^content' "$out/summary.txt")"
# network: network-check.sh, the network layer behind its switch, counted
# against its 252 cases, given a folder to keep what it makes in.
run network -- network
grep -E -q "^network +pass +[0-9]+s  252 passed, 0 failed, at least 252 expected$" "$out/summary.txt" && pass "network runs network-check.sh, at least 252 expected" || fail "network: $(cat "$out/summary.txt" 2> /dev/null)"
run network-fewer FAKE_NETWORK_PASS=251 -- network
has_line network FAIL && [ "$rc" = 1 ] && pass "251 of network-check.sh's 252 cases: network fails, exit 1" || fail "network fewer: exit $rc: $(grep '^network' "$out/summary.txt")"
# tripwire: tripwire-check.sh, the probing tripwire in each setting,
# counted against its 48 cases, given a folder to keep what it makes in.
run tripwire -- tripwire
grep -E -q "^tripwire +pass +[0-9]+s  48 passed, 0 failed, at least 48 expected$" "$out/summary.txt" && pass "tripwire runs tripwire-check.sh, at least 48 expected" || fail "tripwire: $(cat "$out/summary.txt" 2> /dev/null)"
run tripwire-fewer FAKE_TRIPWIRE_PASS=47 -- tripwire
has_line tripwire FAIL && [ "$rc" = 1 ] && pass "47 of tripwire-check.sh's 48 cases: tripwire fails, exit 1" || fail "tripwire fewer: exit $rc: $(grep '^tripwire' "$out/summary.txt")"
# signin, netdefault, volume, input, rootsock, guardfiles and phrase: each
# check's script run, counted against its floor, an estimate from its written
# cases until a first passing run in the VM sets it: 39, 33, 36 and 51 are the
# FLOOR of the first four scripts, 56, 134 and 87 the result sites of the other
# three. Each fails with one case fewer, with one failing case among enough
# passing ones, and with no script in the tree, naming it.
canned_linux
for spec in signin:39 netdefault:35 volume:36 input:51 rootsock:56 guardfiles:134 phrase:87; do
	step=${spec%%:*}
	least=${spec#*:}
	up=$(printf '%s' "$step" | tr 'a-z' 'A-Z')
	run "$step" -- "$step"
	grep -E -q "^$step +pass +[0-9]+s  $least passed, 0 failed, at least $least expected$" "$out/summary.txt" && grep -q "^$step-check: stand-in done$" "$out/$step.log" &&
		pass "$step runs $step-check.sh, at least $least expected" || fail "$step: $(cat "$out/summary.txt" 2> /dev/null)"
	run "$step-fewer" "FAKE_${up}_PASS=$((least - 1))" -- "$step"
	has_line "$step" FAIL && [ "$rc" = 1 ] && pass "$((least - 1)) of $step-check.sh's $least cases: $step fails, exit 1" || fail "$step fewer: exit $rc: $(grep "^$step " "$out/summary.txt")"
	run "$step-failing" "FAKE_${up}_FAIL=1" -- "$step"
	has_line "$step" FAIL && [ "$rc" = 1 ] && pass "a failing case of $step-check.sh's among $least passing: $step fails, exit 1" || fail "$step failing: exit $rc: $(grep "^$step " "$out/summary.txt")"
	mv "$G/scripts/linux/$step-check.sh" "$T/kept-$step-check.sh"
	run "$step-missing" -- "$step"
	mv "$T/kept-$step-check.sh" "$G/scripts/linux/$step-check.sh"
	has_line "$step" FAIL && grep "^$step " "$out/summary.txt" | grep -q "no scripts/linux/$step-check.sh in this tree" && [ "$rc" = 1 ] && pass "no $step-check.sh in the tree: $step fails, naming it, exit 1" || fail "$step missing: exit $rc: $(grep "^$step " "$out/summary.txt")"
done

# traces, disguise, credplaces, foldermoves, sysplaces, evasion, traceprogs, programs,
# devices, behave, agentsfound and kernelparts: each check's script run, counted against its floor: every
# case a VM run passed for traces (50), disguise (40), sysplaces (182), evasion
# (56), traceprogs (45), kernelparts (50) and foldermoves (190), and the FLOOR the script sets itself, which its text
# says is provisional, for credplaces (85), programs (117), devices (60) and
# behave (50) and agentsfound (110). Each fails with one case fewer, with one failing case
# among enough passing ones, and with no script in the tree, naming it.
canned_linux
for spec in traces:50:traces-check disguise:40:disguise-check credplaces:85:credential-places-check foldermoves:190:folder-moves-check sysplaces:182:system-places-check evasion:56:evasion-check traceprogs:45:trace-programs-check programs:117:programs-check devices:60:devices-check behave:50:behave-check agentsfound:110:agents-found-check kernelparts:50:kernel-parts-check; do
	step=${spec%%:*}
	rest=${spec#*:}
	least=${rest%%:*}
	sname=${rest#*:}
	up=$(printf '%s' "$step" | tr 'a-z' 'A-Z')
	run "$step" -- "$step"
	grep -E -q "^$step +pass +[0-9]+s  $least passed, 0 failed, at least $least expected$" "$out/summary.txt" && grep -q "^$sname: stand-in done$" "$out/$step.log" &&
		pass "$step runs $sname.sh, at least $least expected" || fail "$step: $(cat "$out/summary.txt" 2> /dev/null)"
	run "$step-fewer" "FAKE_${up}_PASS=$((least - 1))" -- "$step"
	has_line "$step" FAIL && [ "$rc" = 1 ] && pass "$((least - 1)) of $sname.sh's $least cases: $step fails, exit 1" || fail "$step fewer: exit $rc: $(grep "^$step " "$out/summary.txt")"
	run "$step-failing" "FAKE_${up}_FAIL=1" -- "$step"
	has_line "$step" FAIL && [ "$rc" = 1 ] && pass "a failing case of $sname.sh among $least passing: $step fails, exit 1" || fail "$step failing: exit $rc: $(grep "^$step " "$out/summary.txt")"
	mv "$G/scripts/linux/$sname.sh" "$T/kept-$sname.sh"
	run "$step-missing" -- "$step"
	mv "$T/kept-$sname.sh" "$G/scripts/linux/$sname.sh"
	has_line "$step" FAIL && grep "^$step " "$out/summary.txt" | grep -q "no scripts/linux/$sname.sh in this tree" && [ "$rc" = 1 ] && pass "no $sname.sh in the tree: $step fails, naming it, exit 1" || fail "$step missing: exit $rc: $(grep "^$step " "$out/summary.txt")"
done

# Fewer cases than the check's least: a failure; the checks after it still run.
canned_linux
run fewer FAKE_INSTALL_PASS=60 --
has_line install FAIL && has_line session pass && has_line left pass && [ "$rc" = 1 ] && pass "60 of 61 cases: install fails, the rest still run, exit 1" || fail "fewer: exit $rc: $(cat "$out/summary.txt")"
said "Release check in stand-in-vm: 1 check(s) failed" && pass "the verdict counts the failure" || fail "verdict: $(tail -n 1 "$out/summary.txt")"

# A failing case among enough passing ones.
canned_linux
run onefail FAKE_CLOSED_FAIL=1 --
has_line closed FAIL && has_line bind pass && [ "$rc" = 1 ] && pass "93 passing and 1 failing case: closed fails" || fail "onefail: $(grep '^closed' "$out/summary.txt")"

# A check script that exits non-zero with enough cases.
canned_linux
run exitone FAKE_INSTALL_RC=1 --
has_line install FAIL && pass "61 cases but exit 1: install fails" || fail "exitone: $(grep '^install' "$out/summary.txt")"

# A check that leaves one of Guard's places it did not find fails, naming
# it, though every case passed; one found there before it is no leftover of
# its own.
canned_linux
# The list is split at spaces, so the place has none in its path, whatever the
# folder this test runs in.
case $T in *[[:space:]]*) fp=/var/tmp/guard-release-check-test-place-$$ ;; *) fp=$T/footprint-place ;; esac
rm -rf "$fp"
run leaves "RC_FOOTPRINT=$fp" "FAKE_INSTALL_MAKES=$fp" --
has_line install FAIL && grep '^install ' "$out/summary.txt" | grep -q -F "61 passed, 0 failed, at least 61 expected; left behind, not there before it: $fp" && has_line session pass && [ "$rc" = 1 ] && pass "a check that leaves a place of Guard's it did not find fails, naming it" || fail "leaves: exit $rc: $(grep '^install ' "$out/summary.txt")"
mkdir -p "$fp"
run found "RC_FOOTPRINT=$fp" "FAKE_INSTALL_MAKES=$fp" --
has_line install pass && has_line session pass && pass "a place there before the check is not its leftover" || fail "found: $(grep '^install ' "$out/summary.txt")"
rm -rf "$fp"
# Guard's places as the release check lists them by default: the pins of
# Guard's BPF programs among them, which would go on refusing with no daemon,
# so that a check that leaves them fails by name, not only left at the end.
footprint_default=$(sed -n 's/^FOOTPRINT=\${RC_FOOTPRINT:-"\(.*\)"}$/\1/p' "$script")
ok=yes
for p in /sys/fs/bpf/guard-linux /run/guard-linux-agent /run/guard-linux-polkit; do
	case " $footprint_default " in *" $p "*) ;; *) ok=no ;; esac
done
[ "$ok" = yes ] && pass "FOOTPRINT names the BPF programs' pins and the daemon's socket folders" || fail "FOOTPRINT: $footprint_default"

# Setup failing fails the step that follows it.
canned_linux
run setupfails FAKE_SETUP_RC=1 --
has_line bind FAIL && has_line closed FAIL && pass "daemon-check setup failing fails bind and closed" || fail "setupfails: $(cat "$out/summary.txt")"

# The harness's clean failing fails its job.
canned_linux
run cleanfails FAKE_CLEAN_RC=1 --
has_line ci-ordinary FAIL && pass "run-job.sh clean failing fails the job" || fail "cleanfails: $(grep '^ci-ordinary' "$out/summary.txt")"

# What a job could not show is said, and is none of what passed.
canned_linux
run unshown FAKE_REACH_UNSHOWN=1 --
has_line ci-reach-enforce pass && grep '^ci-reach-enforce' "$out/summary.txt" | grep -q "37 passed, 0 failed, at least 37 expected; 1 not shown, named in job.log" && pass "a case not shown is told beside the count, not in it" || fail "unshown: $(grep '^ci-reach-enforce' "$out/summary.txt")"
! grep '^ci-ordinary' "$out/summary.txt" | grep -q "not shown" && pass "a job that showed all it has says nothing of it" || fail "shown: $(grep '^ci-ordinary' "$out/summary.txt")"

# What the guest says must be a result line, for that check, with exit 0.
canned_linux
canned tests 0 "573 passed and nothing else said"
canned clippy 1 "result: pass clippy: but exit 1"
canned left 0 "result: pass build: another check's line"
run results --
has_line tests FAIL && grep '^tests' "$out/summary.txt" | grep -q "no result line" && pass "no result line: a failure, said so" || fail "no result: $(grep '^tests' "$out/summary.txt")"
has_line clippy FAIL && grep '^clippy' "$out/summary.txt" | grep -q "exit 1" && pass "a passing line with exit 1: a failure, the exit said" || fail "rc: $(grep '^clippy' "$out/summary.txt")"
has_line left FAIL && pass "another check's result line: a failure" || fail "other line: $(grep '^left ' "$out/summary.txt")"
said "Release check in stand-in-vm: 3 check(s) failed" && [ "$rc" = 1 ] && pass "three failures counted, exit 1" || fail "three: exit $rc: $(tail -n 1 "$out/summary.txt")"

# A check script's own exit is named once, not the guest's beside it.
canned_linux
run failexit FAKE_INSTALL_RC=3 --
grep -E -q '^install +FAIL +[0-9]+s  61 passed, 0 failed, at least 61 expected; exit 3$' "$out/summary.txt" && pass "a FAIL line names its check script's exit once, and not its own" || fail "exit named: $(grep '^install' "$out/summary.txt")"

# Checks named: build first, then those named once each, then left.
canned_linux
run named -- bind tests bind
order=$(order_of)
[ "$order" = "build bind tests left " ] && [ "$rc" = 0 ] && pass "checks named: build, then each named once, then left" || fail "named: exit $rc, order $order"

# devinstall-check.sh in the tree: run and counted, against its 302 cases;
# with none in the tree, devinstall fails, naming it.
canned_linux
run devinstall -- devinstall
has_line devinstall pass && grep -E -q "^devinstall +pass +[0-9]+s  302 passed, 0 failed, at least 302 expected$" "$out/summary.txt" && pass "devinstall-check.sh in the tree: run and counted, at least 302 expected" || fail "devinstall: $(cat "$out/summary.txt")"
run devinstall-fewer FAKE_DEVINSTALL_PASS=301 -- devinstall
has_line devinstall FAIL && [ "$rc" = 1 ] && pass "301 of devinstall-check.sh's 302 cases: devinstall fails, exit 1" || fail "devinstall fewer: exit $rc: $(cat "$out/summary.txt")"
rm -f "$G/scripts/linux/devinstall-check.sh"
run nodevinstall -- devinstall
devinstall_stub
has_line devinstall FAIL && grep '^devinstall ' "$out/summary.txt" | grep -q "devinstall-check.sh" && [ "$rc" = 1 ] && pass "no devinstall-check.sh in the tree: devinstall fails, naming it, exit 1" || fail "no devinstall: exit $rc: $(grep '^devinstall' "$out/summary.txt")"

# A check that says skip: a skip with exit 0, named in the verdict.
canned_linux
canned deb 0 "result: skip deb: a stand-in's skip"
run skipped --
has_line deb skip && [ "$rc" = 0 ] && pass "a check that skips: its line says skip, exit 0" || fail "skip: exit $rc: $(grep '^deb ' "$out/summary.txt")"
said "Release check in stand-in-vm: every check run passed; skipped: deb." && pass "the verdict says what was skipped" || fail "verdict: $(tail -n 1 "$out/summary.txt")"

# The sync failing: said, no check run, exit 1.
canned_linux
: > "$T/sync-fails"
run syncfails --
rm -f "$T/sync-fails"
grep -E -q '^sync +FAIL' "$out/summary.txt" && ! has_line build pass && ! grep -q "release-check.sh guest" "$T/calls" && [ "$rc" = 1 ] && pass "the sync failing: said, no check run, exit 1" || fail "syncfails: exit $rc: $(cat "$out/summary.txt")"

# left, run for real on the host, where it only looks: a case for each path
# devinstall-check.sh makes, and as many cases as CHECKS asks of it. What
# the host has decides each case, so only that each is there is judged.
canned_linux
rm -f "$T/canned/left" "$T/canned/left.rc"
run leftreal -- left
ok=yes
for p in /home/gdev /var/mail/gdev /opt/guard-devcheck-programs /opt/guard-devcheck-programs-2 /opt/guard-devcheck-bad \
	/opt/guard-devcheck-saved /etc/guard-devcheck-target /tmp/guard-devcheck-m2-marker /etc/sysctl.d/zzz-devcheck-stand-in.conf \
	/etc/systemd/system/.guard-setup.dcheck~; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for every path devinstall-check.sh makes" || fail "left: devinstall-check.sh's paths not all looked for: $(grep 'nothing at' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what selfprotect makes, the installer's polkit rule among it.
ok=yes
for p in /etc/polkit-1/rules.d/00-guard-linux.rules /etc/polkit-1/rules.d/50-guard-check.rules \
	/etc/systemd/system/guard-standin.service /mnt/guard-suid /tmp/guard-unit-before; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: guard-standin.service is not active" -e "FAIL: guard-standin.service is not active" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what selfprotect makes, and for the polkit rule" || fail "left: selfprotect's paths not all looked for: $(grep -e 'nothing at' -e 'not active' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what cli-check.sh and the guard command's install make.
ok=yes
for p in /home/gcli1 /home/gcli2 /opt/guard-cli-check-programs /tmp/guard-cli-bus /tmp/guard-cli-nobus /usr/local/bin/guard \
	/etc/systemd/user/guard-notify.service /etc/systemd/user/graphical-session.target.wants/guard-notify.service /run/guard \
	/tmp/guard-unit-link /tmp/guard-unit-rename; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in gcli1 gcli2; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for what cli-check.sh makes, the guard command and its notifier among it" || fail "left: cli-check.sh's not all looked for: $(grep -e 'nothing at' -e 'no account' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# input-check.sh's and volume-check.sh's leftovers, the Wayland lookalike in
# /tmp among them, and their accounts.
ok=yes
for p in /opt/guard-input-check-programs /tmp/guard-input-check-work /tmp/guard-input-check-share /tmp/wayland-97 /tmp/.X11-unix/X97 /tmp/.X11-unix/X97x /tmp/.X11-unix/X96 \
	/opt/guard-volume-check-programs /tmp/guard-volume-check-work /mnt/guard-volume-check; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in ginput1 gvol1; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: nothing mounted under /mnt/guard-volume-check" -e "FAIL: nothing mounted under /mnt/guard-volume-check" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what input-check.sh and volume-check.sh make, the lookalike /tmp/wayland-97 among it, and their accounts" || fail "left: input-check.sh's and volume-check.sh's not all looked for: $(grep -e 'wayland-97' -e ginput1 -e gvol1 "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# The case that looks for a mount of the volume check's folder is run, over a
# table of the test's own: it fails where the folder is mounted, and passes where
# it is not.
mount_case=$(sed -n "s/^[[:space:]]*left_case \"nothing mounted under \/mnt\/guard-volume-check\" sh -c '\(.*\)'\$/\1/p" "$script")
printf '24 1 8:2 / / rw - ext4 /dev/a rw\n30 24 7:3 / /mnt/guard-volume-check/a rw - ext4 /dev/loop3 rw\n' > "$T/mountinfo-with"
printf '24 1 8:2 / / rw - ext4 /dev/a rw\n' > "$T/mountinfo-without"
if [ -n "$mount_case" ]; then
	sh -c "$(printf '%s' "$mount_case" | sed "s#/proc/self/mountinfo#$T/mountinfo-with#")"
	mc_with=$?
	sh -c "$(printf '%s' "$mount_case" | sed "s#/proc/self/mountinfo#$T/mountinfo-without#")"
	mc_without=$?
else
	mc_with=9
	mc_without=9
fi
[ "$mc_with" != 0 ] && [ "$mc_without" = 0 ] && pass "left's case for a mount under the volume check's folder fails where one is there and passes where none is" || fail "left's mount case: with a mount it gave $mc_with, without $mc_without"
# The cases that ask the machine for a loop device, a network namespace and a
# link, run over stand-ins of losetup and ip: each fails where the tool names
# the check's own and passes where it names none.
left_cmd() { sed -n "s/^[[:space:]]*left_case \"$1\" sh -c '\(.*\)'\$/\1/p" "$script"; }
mkdir -p "$T/stub-with" "$T/stub-without"
printf '#!/bin/sh\necho "/dev/loop3: [2049]:12 (/tmp/guard-volume-check-work/a.img (deleted))"\n' > "$T/stub-with/losetup"
printf '#!/bin/sh\necho "/dev/loop3: [2049]:12 (/var/lib/other.img)"\n' > "$T/stub-without/losetup"
printf '#!/bin/sh\ncase "$*" in\n"netns list") echo "gnetdef (id: 0)" ;;\n"link show vgnd0") exit 0 ;;\nesac\nexit 1\n' > "$T/stub-with/ip"
printf '#!/bin/sh\ncase "$*" in\n"netns list") echo "other (id: 0)" ;;\nesac\nexit 1\n' > "$T/stub-without/ip"
chmod 755 "$T/stub-with/losetup" "$T/stub-without/losetup" "$T/stub-with/ip" "$T/stub-without/ip"
ok=yes
for lc in "no loop device holds an image of volume-check.sh's" "no network namespace gnetdef" "no link vgnd0"; do
	lc_cmd=$(left_cmd "$lc")
	[ -n "$lc_cmd" ] || {
		ok=no
		continue
	}
	PATH=$T/stub-with:$PATH sh -c "$lc_cmd" > /dev/null 2>&1 && ok=no
	PATH=$T/stub-without:$PATH sh -c "$lc_cmd" > /dev/null 2>&1 || ok=no
done
[ "$ok" = yes ] && pass "left's cases for a loop device of the volume check's, a namespace gnetdef and a link vgnd0 each fail where there is one and pass where there is none" || fail "left's loop device, namespace and link cases over stand-ins"
# And compares the machine with the record the sync made, the folders the
# guard command's install and polkit's rule are written in among it.
ok=yes
for k in /etc/systemd/user /etc/systemd/user/graphical-session.target.wants /etc/polkit-1/rules.d /usr/local/bin /var/lib; do
	grep -q -F -x -e "pass: as at the start, listing of $k" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left compares the folders the guard command and polkit's rule are written in with the record" || fail "left: the record's listings: $(grep 'as at the start' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And first releases Guard's cgroup hierarchy, which session-check.sh and
# the harness leave for the next daemon, as uninstall releases it, so the
# release check ends with none; then looks for it and its folder.
grep -q "^release: stand-in$" "$out/left.log" 2> /dev/null &&
	grep -F -x -q "pass: Guard's cgroup hierarchy released, as uninstall releases it" "$out/left.log" &&
	grep -F -x -q -e "pass: nothing at /run/guard-linux-lineage" -e "FAIL: nothing at /run/guard-linux-lineage" "$out/left.log" &&
	grep -F -x -q -e "pass: no cgroup hierarchy of Guard's in this process's cgroups" -e "FAIL: no cgroup hierarchy of Guard's in this process's cgroups" "$out/left.log" &&
	pass "left releases Guard's cgroup hierarchy, as uninstall does, then looks for it" || fail "left: the hierarchy: $(grep -e release -e hierarchy -e lineage "$out/left.log" 2> /dev/null | tr '\n' ' ')"
n_left=$(grep -c -E '^(pass|FAIL): ' "$out/left.log" 2> /dev/null)
grep -E -q "^left +(pass|FAIL) +[0-9]+s  [0-9]+ passed, [0-9]+ failed, at least $n_left expected$" "$out/summary.txt" && pass "left's least is every one of its $n_left cases" || fail "left's least: $n_left cases: $(grep '^left ' "$out/summary.txt")"
# And for what Guard's SSH agent and its two checks make.
ok=yes
for p in /etc/profile.d/guard-ssh-agent.sh /run/guard-linux-agent /usr/local/sbin/guard-ssh-agent /opt/guard-sshcheck-programs; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no account gsetup" -e "FAIL: no account gsetup" "$out/left.log" 2> /dev/null || ok=no
grep -F -x -q -e "pass: no SSH agent unit of Guard's" -e "FAIL: no SSH agent unit of Guard's" "$out/left.log" 2> /dev/null || ok=no
grep -F -x -q -e "pass: no SSH agent account of Guard's" -e "FAIL: no SSH agent account of Guard's" "$out/left.log" 2> /dev/null || ok=no
grep -q -F -x -e "pass: as at the start, listing of /etc/profile.d" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what Guard's SSH agent and its checks make" || fail "left: the SSH agent's: $(grep -e 'nothing at' -e account -e unit -e profile "$out/left.log" 2> /dev/null | tr '\n' ' ')"
n_left=$(grep -c -E '^(pass|FAIL): ' "$out/left.log" 2> /dev/null)
# And for the folders of guardd-linux's own sockets in /run.
ok=yes
for p in /run/guard-linux /run/guard-linux-account /run/guard-linux-polkit; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for the folders of guardd-linux's sockets in /run" || fail "left: the socket folders: $(grep -e 'nothing at /run' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for node-flag's file in every home, and its folders in each home
# compared with the record made at the sync.
ok=yes
grep -F -x -q -e "pass: no file of node-flag's in any home" -e "FAIL: no file of node-flag's in any home" "$out/left.log" 2> /dev/null || ok=no
grep -q -F -x -e "pass: as at the start, settings folders in homes" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for node-flag's file and folders in the developers' homes" || fail "left: node-flag's: $(grep -e node-flag -e 'settings folders' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for the pins of Guard's BPF programs, and outside-check.sh's own
# account, programs and stand-ins.
ok=yes
for p in /sys/fs/bpf/guard-linux /opt/guard-outside-check /tmp/guard-outside-check /home/gout /home/gout-home; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no account gout" -e "FAIL: no account gout" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for the BPF programs' pins and what outside-check.sh makes" || fail "left: the pins: $(grep -e 'bpf' -e 'gout' -e 'outside' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for the bus proxy's units, the link enabling its socket, its
# answer socket's folder and a socket in any runtime folder.
ok=yes
for p in /etc/systemd/user/guard-bus-proxy.socket /etc/systemd/user/guard-bus-proxy.service /etc/systemd/user/sockets.target.wants/guard-bus-proxy.socket /run/guard-linux-bus; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no proxy's socket in any runtime folder" -e "FAIL: no proxy's socket in any runtime folder" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for the bus proxy's units, link, answer socket's folder and sockets" || fail "left: the bus proxy's: $(grep -e guard-bus -e guard-linux-bus "$out/left.log" 2> /dev/null | tr '\n' ' ')"
n_left=$(grep -c -E '^(pass|FAIL): ' "$out/left.log" 2> /dev/null)
grep -F -x -q -e "pass: nothing at /tmp/guard-closed-file" -e "FAIL: nothing at /tmp/guard-closed-file" "$out/left.log" 2> /dev/null &&
	pass "left looks for daemon-check.sh closed's file in /tmp" || fail "left: closed's file in /tmp: $(grep 'guard-closed-file' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# 231 = 153 it had + 13 for input-check.sh's and volume-check.sh's leftovers +
# 23 for the checks after them: signin 4 (its programs folder, the record of
# signed-in hosts, its proxy's unit, gsign), netdefault 6 (its programs folder,
# its namespace and link, the forwarder's service and account, gnetdef),
# volume's loop devices 1, rootsock 4 (three folders, grs1), guardfiles 3 (two
# folders, ggf1) and phrase 5 (two folders, gph1, gph2, gphsvc); and 40 for the
# checks after phrase: 26 places that must be absent (traces 2, disguise 2,
# credplaces 1, foldermoves 1, sysplaces 4, evasion 2, traceprogs 2, programs 3, devices 3 and
# behave 3, agentsfound 1, kernelparts 2), 13 accounts and devices' loop device.
[ "$n_left" = 231 ] && pass "left has 231 cases, the 153 it had, 13 for input-check.sh's and volume-check.sh's leftovers, 23 for those of the checks after tripwire and 40 for those of the checks after phrase" || fail "left has $n_left cases, not 231"
# And for what signin, netdefault, volume, rootsock, guardfiles and phrase make.
ok=yes
for p in /opt/guard-signin-check /var/lib/guard-linux/signed-hosts /opt/guard-netdefault-check /opt/guard-rootsock-check-programs /tmp/guard-rootsock-check-work \
	/run/guard-rootsock-check /opt/guard-guardfiles-check /tmp/guard-guardfiles-check /opt/guard-phrase-check-programs /tmp/guard-phrase-check-work; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in gsign gnetdef guard-dns grs1 ggf1 gph1 gph2 gphsvc; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
for c in "guard-signin-proxy.service is not active" "guard-dns.service is not active" "no network namespace gnetdef" "no link vgnd0" "no loop device holds an image of volume-check.sh's"; do
	grep -F -x -q -e "pass: $c" -e "FAIL: $c" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for what signin, netdefault, volume, rootsock, guardfiles and phrase make: folders, record, accounts, units, namespace, link and loop devices" || fail "left: the later checks' not all looked for: $(grep -e signin -e netdefault -e gnetdef -e rootsock -e guardfiles -e phrase -e vgnd0 -e loop "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what the checks after phrase make: their programs, work, share and
# mount folders, the settings file and the node two make, the thirteen accounts
# and the loop device of devices-check.sh's.
ok=yes
for p in /opt/guard-traces-check-programs /tmp/guard-traces-check-work /opt/guard-disguise-check-programs /tmp/guard-disguise-check-work \
	/opt/guard-credential-places-check-programs /opt/guard-folder-moves-check-programs /opt/guard-system-places-check /tmp/guard-system-places-check /etc/sysctl.d/99-guard-system-places-check.conf \
	/opt/guard-evasion-check /tmp/guard-evasion-check /opt/guard-trace-programs-check /tmp/guard-trace-programs-check \
	/opt/guard-programs-check-programs /tmp/guard-programs-check-work /tmp/guard-programs-check-share \
	/opt/guard-devices-check-programs /tmp/guard-devices-check-work /var/tmp/guard-devices-check-share \
	/opt/guard-behave-check-programs /tmp/guard-behave-check-work /mnt/guard-behave-check /opt/guard-agents-found-check-programs \
	/opt/guard-kernel-parts-check /dev/guard-kernel-parts-check; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in gtraces1 gdis1 gcred1 gmove1 gmove2 gsp1 gev1 gtr1 gprog1 gdev1 gbhv1 gfound1 gkp1; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no loop device holds an image of devices-check.sh's" -e "FAIL: no loop device holds an image of devices-check.sh's" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what the checks after phrase make: their folders, the settings file, accounts and the loop device" || fail "left: the checks after phrase's not all looked for"
# And for what footholds-check.sh makes: its accounts, its programs and the
# work folder holding its login's key.
ok=yes
for p in /opt/guard-footholds-check-programs /tmp/guard-footholds-check-work; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in gfoot1 gfoot2 gchain gchainfc gchainsf; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no network namespace guardfootp11" -e "FAIL: no network namespace guardfootp11" "$out/left.log" 2> /dev/null || ok=no
grep -F -x -q -e "pass: nothing at /etc/ssh/sshd_config.d/zz-guard-chain-probe.conf" -e "FAIL: nothing at /etc/ssh/sshd_config.d/zz-guard-chain-probe.conf" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what footholds-check.sh and remote-chain.sh make" || fail "left: footholds-check.sh's or remote-chain.sh's not all looked for: $(grep -e 'footholds' -e 'gfoot' -e 'gchain' -e 'guardfootp11' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what remote-check.sh makes: its accounts, its folders, its file in
# sshd's settings, its sudo and polkit rules and its stand-in unit.
ok=yes
for p in /opt/guard-remote-check-programs /tmp/guard-remote-check-work /etc/ssh/sshd_config.d/zz-guard-remote-check.conf \
	/etc/sudoers.d/guard-remote-check /etc/polkit-1/rules.d/50-guard-remote-check.rules /etc/systemd/system/guard-remote-standin.service; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in grem1 gremsf; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: guard-remote-standin.service is not active" -e "FAIL: guard-remote-standin.service is not active" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what remote-check.sh makes" || fail "left: remote-check.sh's not all looked for: $(grep -e 'remote' -e 'grem' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what exposed-check.sh makes: its account, its folders and its
# network namespace.
ok=yes
for p in /opt/guard-exposed-check-programs /tmp/guard-exposed-check-work /run/guard-exposed-check; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no account gexp1" -e "FAIL: no account gexp1" "$out/left.log" 2> /dev/null || ok=no
grep -F -x -q -e "pass: no network namespace guardexpns" -e "FAIL: no network namespace guardexpns" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what exposed-check.sh makes" || fail "left: exposed-check.sh's not all looked for: $(grep -e 'exposed' -e 'gexp' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what content-check.sh makes: its account, its folders and its
# copy of a packaged program no package owns, and the copy it moves over
# its stand-in browser's file.
ok=yes
for p in /opt/guard-content-check-programs /tmp/guard-content-check-work /run/guard-content-check /usr/local/bin/guard-content-check-viewer /usr/bin/flock.guard-content-check; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
grep -F -x -q -e "pass: no account gcnt1" -e "FAIL: no account gcnt1" "$out/left.log" 2> /dev/null || ok=no
[ "$ok" = yes ] && pass "left looks for what content-check.sh makes" || fail "left: content-check.sh's not all looked for: $(grep -e 'content' -e 'gcnt' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what network-check.sh makes: its account, its folders, its
# network namespace and its link.
ok=yes
for p in /opt/guard-network-check /tmp/guard-network-check-work /run/guard-network-check; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for c in "no account gnet1" "no network namespace guardnet" "no link gnetv0"; do
	grep -F -x -q -e "pass: $c" -e "FAIL: $c" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for what network-check.sh makes" || fail "left: network-check.sh's not all looked for: $(grep -e 'network' -e 'gnet' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
# And for what tripwire-check.sh makes: its accounts, its folders, and the
# tripwire's record of held sessions, which uninstall removes.
ok=yes
for p in /opt/guard-tripwire-check-programs /tmp/guard-tripwire-check-work /tmp/guard-tripwire-check-share /var/lib/guard-linux/tripwire.jsonl; do
	grep -F -x -q -e "pass: nothing at $p" -e "FAIL: nothing at $p" "$out/left.log" 2> /dev/null || ok=no
done
for a in gtrip1 gtrip2; do
	grep -F -x -q -e "pass: no account $a" -e "FAIL: no account $a" "$out/left.log" 2> /dev/null || ok=no
done
[ "$ok" = yes ] && pass "left looks for what tripwire-check.sh makes" || fail "left: tripwire-check.sh's not all looked for: $(grep -e 'tripwire' -e 'gtrip' "$out/left.log" 2> /dev/null | tr '\n' ' ')"
run leftrelease FAKE_RELEASE_RC=1 -- left
grep -F -x -q "FAIL: Guard's cgroup hierarchy released, as uninstall releases it" "$out/left.log" 2> /dev/null && has_line left FAIL &&
	pass "the hierarchy's release failing: left fails, saying so" || fail "left release fails: $(grep '^left ' "$out/summary.txt")"

# The package's checks, run for real on the host: with no build-deb.sh in
# the tree each fails, naming it, and so does a build-deb.sh that fails.
canned_linux
rm -f "$T/canned/deb" "$T/canned/deb.rc" "$T/canned/deb-life" "$T/canned/deb-life.rc"
run nodeb -- deb deb-life
has_line deb FAIL && grep '^deb ' "$out/summary.txt" | grep -q "build-deb.sh" && pass "no packaging/linux/build-deb.sh: deb fails, naming it" || fail "nodeb: $(grep '^deb ' "$out/summary.txt")"
has_line deb-life FAIL && grep '^deb-life ' "$out/summary.txt" | grep -q "build-deb.sh" && pass "no packaging/linux/build-deb.sh: deb-life fails, naming it" || fail "nodeb life: $(grep '^deb-life' "$out/summary.txt")"
mkdir -p "$G/packaging/linux"
printf 'echo "stand-in build-deb: $*"\nexit 1\n' > "$G/packaging/linux/build-deb.sh"
run debfails -- deb deb-life
rm -r -f -- "${G:?}/packaging"
has_line deb FAIL && grep '^deb ' "$out/summary.txt" | grep -q "build-deb.sh failed" && has_line deb-life FAIL && pass "build-deb.sh failing: deb and deb-life fail, saying so" || fail "debfails: $(grep '^deb' "$out/summary.txt")"

# The package's checks with a stand-in build-deb.sh, which makes an empty
# package file, and a stand-in deb-check.sh: deb counted against its 35
# cases, the 31 it had and the four of the analyser's program and unit, and
# deb-life against its 117, which are in deb-check.sh life alone.
mkdir -p "$G/packaging/linux"
printf 'printf "%%s\\n" "$*" >> "$STUB/deb-calls"\nmkdir -p "$1" && : > "$1/guard_0.0.1_arm64.deb"\n' > "$G/packaging/linux/build-deb.sh"
{
	cat "$T/lines.sh"
	cat << 'EOF'
case $1 in
inspect)
	printf '%s\n' "$*" >> "$STUB/deb-check-calls"
	lines pass: "${FAKE_DEB_PASS:-35}"
	echo "note: lintian is not installed, so it was not run; it was not downloaded"
	;;
life) lines pass: "${FAKE_DEBLIFE_PASS:-117}" ;;
*) echo "stand-in deb-check: no step $1"; exit 2 ;;
esac
EOF
} > "$G/scripts/linux/deb-check.sh"
canned_linux
rm -f "$T/canned/deb" "$T/canned/deb.rc" "$T/canned/deb-life" "$T/canned/deb-life.rc"
: > "$T/deb-calls"
: > "$T/deb-check-calls"
run debcounts -- deb deb-life
grep -E -q "^deb +pass +[0-9]+s  35 passed, 0 failed, at least 35 expected; lintian is not installed" "$out/summary.txt" && grep -E -q "^deb-life +pass +[0-9]+s  117 passed, 0 failed, at least 117 expected$" "$out/summary.txt" && pass "deb and deb-life counted against 35 and 117 cases" || fail "deb counts: $(grep '^deb' "$out/summary.txt")"
# Each package build is given a target folder that is new: the first
# package's own, which the package check reads its programs from, and the
# second's, which is built from nothing.
grep -q -- "/package --target-dir .*/target-first$" "$T/deb-calls" && grep -q -- "/again --target-dir .*/target-again$" "$T/deb-calls" && grep -q -- "^inspect .*/package/guard_0.0.1_arm64.deb .*/target-first .*/again/" "$T/deb-check-calls" && pass "deb builds the first package into a target folder of its own and has the package check read it" || fail "deb's target folders: $(cat "$T/deb-calls"): $(cat "$T/deb-check-calls")"
run debfewer FAKE_DEB_PASS=34 FAKE_DEBLIFE_PASS=116 -- deb deb-life
has_line deb FAIL && has_line deb-life FAIL && pass "34 and 116 cases: deb and deb-life fail" || fail "deb fewer: $(grep '^deb' "$out/summary.txt")"
# Each fails alone with a case fewer, so that neither floor is read for the
# other's.
run debfewer-deb FAKE_DEB_PASS=34 -- deb deb-life
has_line deb FAIL && has_line deb-life pass && pass "34 of deb's 35 cases: deb fails and deb-life, with its own 117, passes" || fail "deb fewer alone: $(grep '^deb' "$out/summary.txt")"
run debfewer-life FAKE_DEBLIFE_PASS=116 -- deb deb-life
has_line deb pass && has_line deb-life FAIL && pass "116 of deb-life's 117 cases: deb-life fails and deb passes" || fail "deb-life fewer alone: $(grep '^deb' "$out/summary.txt")"
rm -r -f -- "${G:?}/packaging"
rm -f "$G/scripts/linux/deb-check.sh"

# The package's programs, in every list deb and deb-life read them by: each
# program packaging/linux/build-env.sh builds is stripped into the package
# by build-deb.sh, has its packaged digest in the build's record, which
# deb-check.sh's program_ok asks for, is a path of the package and is looked
# at by deb-check.sh's stripped_ok.
env_sh=$here/../../packaging/linux/build-env.sh
deb_sh=$here/../../packaging/linux/build-deb.sh
check_sh=$here/deb-check.sh
built=$(sed -n 's/^[[:space:]]*for grb_p in \(.*\); do$/\1/p' "$env_sh" | tr ' ' '\n' | sed -n 's/^"\([a-z-]*\):\$\([a-z_]*\)"$/\1:\2/p')
strip_loop=$(sed -n 's/^for bd_p in \(.*\); do$/\1/p' "$deb_sh")
packaged=$(awk 'prev ~ /for bd_n in / && /echo "packaged / {print prev} {prev = $0}' "$deb_sh" | sed -n 's/^[[:space:]]*for bd_n in \(.*\); do$/\1/p')
stripped=$(awk '/^stripped_ok\(\) \{/ {on = 1} on && /for so_f in / {print; exit}' "$check_sh")
want_paths=$(sed -n '/^WANT_PATHS="/,/"$/p' "$check_sh")
missing=""
[ -n "$built" ] || missing="build-env.sh's list of programs"
for p in $built; do
	n=${p%%:*}
	v=${p#*:}
	case " $strip_loop " in *" \"\$$v\" "*) ;; *) missing="$missing $n:build-deb.sh's guard_strip loop" ;; esac
	case " $packaged " in *" $n "*) ;; *) missing="$missing $n:build-deb.sh's packaged lines" ;; esac
	printf '%s\n' "$want_paths" | grep -q -x -F -e "./usr/lib/guard/$n" -e "./usr/lib/guard/$n\"" || missing="$missing $n:deb-check.sh's WANT_PATHS"
	case " $stripped " in *" \"\$1\"/$n "* | *" \"\$1\"/$n;"*) ;; *) missing="$missing $n:deb-check.sh's stripped_ok" ;; esac
done
[ -z "$missing" ] && pass "every program build-env.sh builds is stripped, recorded, listed and looked at in the package's checks" || fail "the package's lists miss:$missing"

# PATH: guard_strip runs the system's strip whatever PATH holds, so a strip
# first on it, here one that notes it was run, is not the one that strips the
# package's programs; and build-deb.sh sets PATH to the system's folders
# before its first tool, uname. Its build needs Ubuntu 24.04, so the second is
# read from its source.
mkdir -p "$T/plant-strip"
printf '#!/bin/sh\necho called >> "%s/strip-called"\nexit 0\n' "$T" > "$T/plant-strip/strip"
chmod 755 "$T/plant-strip/strip"
(
	PATH="$T/plant-strip:$PATH"
	. "$env_sh"
	guard_strip /bin/ls "$T/stripped-ls"
) > /dev/null 2>&1
[ ! -e "$T/strip-called" ] && pass "guard_strip runs the system's strip, not one first on PATH" || fail "guard_strip ran the strip first on PATH"
path_at=$(grep -n '^PATH=/usr/bin:/bin$' "$deb_sh" | head -n 1 | cut -d: -f1)
tool_at=$(grep -n 'uname -s' "$deb_sh" | head -n 1 | cut -d: -f1)
[ -n "$path_at" ] && [ -n "$tool_at" ] && [ "$path_at" -lt "$tool_at" ] && pass "build-deb.sh sets PATH to /usr/bin:/bin before it runs any tool by name" || fail "build-deb.sh's PATH is at line ${path_at:-none}, its first tool at line ${tool_at:-none}"
# Its target folder, where none is named, is a new one it makes and removes,
# never target/ in the tree, which an earlier build leaves full.
! grep -q -F 'pwd -P)/target' "$deb_sh" && grep -q -F 'target=$(mktemp -d "${TMPDIR:-/tmp}/guard-target.XXXXXX")' "$deb_sh" && grep -q -F 'rm -r -f -- "${target_made:?}"' "$deb_sh" && pass "build-deb.sh builds into a new target folder it makes and removes, never target/ in the tree" || fail "build-deb.sh's default target folder"
# What it removes at its end, or when it is interrupted or fails, is only
# what mktemp gave it, recorded as it was made: a stage or a target folder
# named in the environment is not removed, and the two it makes are. Its own
# lines, read from the script, are run with a failing build.
mkdir -p "$T/victim/sub" "$T/victim-target" "$T/made-in"
: > "$T/victim/sub/file"
: > "$T/victim-target/file"
sed -n '/^# What this script made, and all it ever removes/,/^trap .exit 130. INT TERM HUP$/p' "$deb_sh" > "$T/trap-lines.sh"
sed -n '/^if \[ -z "\$target" \]; then$/,/^fi$/p' "$deb_sh" > "$T/target-lines.sh"
sed -n '/^stage=\$(mktemp -d /,/^stage_made=\$stage$/p' "$deb_sh" > "$T/stage-lines.sh"
(
	stage=$T/victim stage_made=$T/victim target=$T/victim-target target_made=$T/victim-target TMPDIR=$T/made-in
	export stage stage_made target target_made TMPDIR
	set -u
	die() { exit 1; }
	. "$T/trap-lines.sh"
	exit 1
) > /dev/null 2>&1
[ -s "$T/trap-lines.sh" ] && grep -q 'trap cleanup EXIT' "$T/trap-lines.sh" && [ -e "$T/victim/sub/file" ] && [ -e "$T/victim-target/file" ] && pass "build-deb.sh, failing, removes no stage or target folder the environment names" || fail "build-deb.sh's trap removed a folder the environment named: $(ls "$T/victim" "$T/victim-target" 2>&1 | tr '\n' ' ')"
(
	target=""
	TMPDIR=$T/made-in
	export TMPDIR
	set -u
	die() { exit 1; }
	. "$T/trap-lines.sh"
	. "$T/target-lines.sh"
	. "$T/stage-lines.sh"
	[ -d "$stage" ] && [ -d "$target" ] || exit 99
	exit 1
) > /dev/null 2>&1
rc=$?
[ "$rc" = 1 ] && [ -s "$T/target-lines.sh" ] && [ -s "$T/stage-lines.sh" ] && [ -z "$(ls -A "$T/made-in")" ] && pass "build-deb.sh, failing, removes the stage and the target folder it made" || fail "build-deb.sh's trap and the folders it made: exit $rc: $(ls -A "$T/made-in" | tr '\n' ' ')"
# A TMPDIR that is not an absolute path is refused before anything is made:
# mktemp would otherwise make its folders below the current folder, and the
# build, stopped, would leave them there.
mkdir -p "$T/rel-cwd"
(cd "$T/rel-cwd" && TMPDIR=relative-tmp sh "$deb_sh" "$T/rel-out") > "$T/rel-tmp.log" 2>&1
rel_rc=$?
[ "$rel_rc" != 0 ] && grep -q "TMPDIR, relative-tmp, is not an absolute path" "$T/rel-tmp.log" && [ -z "$(ls -A "$T/rel-cwd")" ] && [ ! -e "$T/rel-out" ] && pass "build-deb.sh with a relative TMPDIR: refused, nothing made" || fail "build-deb.sh with a relative TMPDIR: exit $rel_rc: $(tail -n 2 "$T/rel-tmp.log"): $(ls -A "$T/rel-cwd")"
# The packages it depends on, read by its own lines from what ldd names, on
# each architecture: amd64's loader is below /lib64, a link to usr/lib64, and
# a library of amd64's may be installed for i386 too, which dpkg-query then
# answers for as well, here first and at another version.
sed -n '/^# The one package that owns a file/,/^done$/p' "$deb_sh" > "$T/depends-lines.sh"
mkdir -p "$T/dpkg-bin"
cat > "$T/dpkg-bin/dpkg-query" << 'EOF'
#!/bin/sh
case $1 in
-S)
	case $3 in
	/usr/lib64/ld-linux-x86-64.so.2 | /usr/lib/x86_64-linux-gnu/libc.so.6) echo "libc6:amd64: $3" ;;
	/usr/lib/x86_64-linux-gnu/libgcc_s.so.1) echo "libgcc-s1:amd64: $3" ;;
	/usr/lib/ld-linux-aarch64.so.1 | /usr/lib/aarch64-linux-gnu/libc.so.6) echo "libc6:arm64: $3" ;;
	*) exit 1 ;;
	esac
	;;
-W)
	for a in $COPIES; do
		v=2.39-0ubuntu8.7
		[ "$3" = libc6 ] || v=14.2.0-4ubuntu2~24.04
		[ "$a" != i386 ] || v=1.0-1
		line=$(printf '%s' "${2%'\n'}" | sed -e 's/^-f=//' -e "s/[$]{Architecture}/$a/" -e "s/[$]{Version}/$v/")
		case $2 in *'\n') printf '%s\n' "$line" ;; *) printf '%s' "$line" ;; esac
	done
	;;
esac
EOF
chmod 755 "$T/dpkg-bin/dpkg-query"
depends_of() { # the architecture built for, those each library is installed for, then the libraries
	(
		set -u
		arch=$1
		COPIES=$2
		PATH=$T/dpkg-bin:$PATH
		export COPIES PATH
		libs=$3
		die() {
			echo "died: $*"
			exit 1
		}
		say() { :; }
		readlink() { printf '%s\n' "$3"; }
		. "$T/depends-lines.sh"
		echo "$depends"
	)
}
amd64_libs="/lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib64/ld-linux-x86-64.so.2"
got=$(depends_of amd64 amd64 "$amd64_libs")
[ "$got" = "libc6 (>= 2.39), libgcc-s1 (>= 14.2.0)" ] && pass "build-deb.sh on amd64: the loader below /lib64 and each library give their packages and versions" || fail "amd64's packages: $got"
got=$(depends_of amd64 "i386 amd64" "$amd64_libs")
[ "$got" = "libc6 (>= 2.39), libgcc-s1 (>= 14.2.0)" ] && pass "and amd64's versions with each library installed for i386 too, at another" || fail "amd64's packages with i386's: $got"
got=$(depends_of arm64 arm64 "/lib/aarch64-linux-gnu/libc.so.6 /lib/ld-linux-aarch64.so.1")
[ "$got" = "libc6 (>= 2.39)" ] && pass "and on arm64, whose loader is below /lib" || fail "arm64's packages: $got"
got=$(depends_of arm64 all "/lib/aarch64-linux-gnu/libc.so.6")
[ "$got" = "libc6 (>= 2.39)" ] && pass "and of a package for every architecture" || fail "a package for all: $got"
got=$(depends_of amd64 i386 "/lib/x86_64-linux-gnu/libc.so.6")
[ "$got" = "died: dpkg gives no version of libc6" ] && pass "a library installed for another architecture alone stops the build" || fail "i386's alone: $got"

# deb-check.sh's own judging, by its functions as they stand there: where core
# dumps go, what a failed case of life prints of the daemon, and lintian's run.
sed -n -e '/^fail() {$/,/^}$/p' -e '/^daemon_now() {$/,/^}$/p' -e '/^apport_takes_dumps() {$/,/^}$/p' -e '/^lintian_wrong() {$/,/^}$/p' "$check_sh" > "$T/deb-check-fns.sh"
dumps() ( # the kernel's core_pattern
	. "$T/deb-check-fns.sh"
	apport_takes_dumps "$1"
)
got=$(dumps '|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h %d')
[ $? = 1 ] && case $got in "deb-check: core dumps are piped to |/usr/lib/systemd/systemd-coredump, not to apport,"*"; nothing done") true ;; *) false ;; esac &&
	pass "deb-check.sh life refuses a machine whose core dumps go to systemd-coredump, and names it" || fail "systemd-coredump: $got"
ok=yes
for pattern in '|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E' core ''; do
	got=$(dumps "$pattern") && [ -z "$got" ] || ok="$pattern: $got"
done
[ "$ok" = yes ] && pass "and takes one whose core dumps go to apport or to a file, saying nothing" || fail "core_pattern $ok"
asked=$(grep -n '^	apport_takes_dumps "$(cat /proc/sys/kernel/core_pattern)" || exit 2$' "$check_sh" | cut -d: -f1)
made=$(awk '/^do_life\(\) {$/ { on = 1 } on && /^\ttmp=\$\(mktemp / { print FNR; exit }' "$check_sh")
[ -n "$asked" ] && [ -n "$made" ] && [ "$asked" -lt "$made" ] && pass "life asks it, and ends with 2, before it makes anything" || fail "life asks at line ${asked:-none}, makes its folder at ${made:-none}"

fails_as() ( # inspect or life, then how many cases fail
	set -u
	cmd=$1
	fails=0
	UNIT=guardd-linux.service
	systemctl() {
		echo "systemctl $*"
		seq 1 40
	}
	journalctl() {
		echo "journalctl $*"
		echo "FAIL: a line of the daemon's own, $(printf '%0400d' 0)"
	}
	. "$T/deb-check-fns.sh"
	for n in $(seq 1 "$2"); do fail "case $n"; done
)
fails_as life 1 > "$T/daemon-now.txt"
[ "$(head -n 1 "$T/daemon-now.txt")" = "FAIL: case 1" ] && grep -q '^    | systemctl status --no-pager --lines=0 guardd-linux.service$' "$T/daemon-now.txt" &&
	grep -q '^    | journalctl -q --no-pager -o short-precise -u guardd-linux.service -n 15$' "$T/daemon-now.txt" &&
	pass "a failed case of life is followed by guardd-linux's state and last lines" || fail "daemon_now: $(head -n 5 "$T/daemon-now.txt" | cut -c1-120)"
[ "$(grep -c '^FAIL' "$T/daemon-now.txt")" = 1 ] && [ "$(wc -l < "$T/daemon-now.txt")" -eq 15 ] && [ "$(awk '{ if (length($0) > n) n = length($0) } END { print n }' "$T/daemon-now.txt")" -eq 306 ] &&
	pass "bounded in lines and width, none of them counted as a case" || fail "daemon_now's bounds: $(wc -l < "$T/daemon-now.txt") lines, $(grep -c '^FAIL' "$T/daemon-now.txt") counted"
[ "$(fails_as life 5 | grep -c '| systemctl')" = 3 ] && [ "$(fails_as life 5 | grep -c '^FAIL')" = 5 ] && pass "at the first three failures alone" || fail "daemon_now: printed $(fails_as life 5 | grep -c '| systemctl') times for 5 failures"
[ "$(fails_as inspect 2 | wc -l)" -eq 2 ] && pass "and never for inspect, which starts no daemon" || fail "inspect's failures: $(fails_as inspect 2)"

lintian_says() ( # its exit status, the errors accepted, then its output
	ACCEPTED_LINTIAN=$2
	printf '%s\n' "$3" > "$T/lintian.txt"
	. "$T/deb-check-fns.sh"
	lintian_wrong "$1" "$T/lintian.txt" | tr '\n' ' '
)
an_error="W: guard: a-warning
E: guard: a-tag [usr/lib/guard/guard]"
[ -z "$(lintian_says 0 "" "W: guard: a-warning")" ] && pass "lintian's exit 0 with no error passes" || fail "lintian 0: $(lintian_says 0 "" "W: guard: a-warning")"
[ "$(lintian_says 2 "" "$an_error")" = "a-tag " ] && [ -z "$(lintian_says 2 "a-tag" "$an_error")" ] && pass "its exit 2 fails by the error it names, unless that is accepted" || fail "lintian 2: $(lintian_says 2 "" "$an_error"), accepted $(lintian_says 2 "a-tag" "$an_error")"
ok=yes
for lrc in 1 2 25 255; do
	case $(lintian_says "$lrc" "a-tag" "Can't locate object method") in "exit $lrc"*"its run did not finish ") ;; *) ok="$ok $lrc" ;; esac
done
case $(lintian_says 1 "a-tag" "$an_error") in "exit 1, "*) ;; *) ok="$ok 1-with-an-error" ;; esac
[ "$ok" = yes ] && pass "a run that failed fails the case, whatever its number and though it named no error" || fail "lintian's failed runs taken: $ok"

# gtest's password field is kept and put back by daemon-check.sh's own
# functions, run here with stand-ins for getent, chpasswd and usermod that
# record each command line and what each reads on standard input: the hash
# is never on a command line, an empty original field is put back as empty,
# and a start that finds the kept value does not take the star for it.
proto_sh=$here/daemon-check.sh
pw_run() {
	pr_field=$1 pr_steps=$2
	: > "$T/pw-argv"
	: > "$T/pw-stdin"
	rm -f "$T/pw-file"
	(
		PERSIST_PW=$T/pw-file
		getent() { printf 'gtest:%s:19000:0:99999:7:::\n' "$PW_FIELD"; }
		chpasswd() {
			echo "chpasswd $*" >> "$T/pw-argv"
			cat >> "$T/pw-stdin"
		}
		usermod() { echo "usermod $*" >> "$T/pw-argv"; }
		eval "$(sed -n '/^persist_pw_keep() {$/,/^}$/p;/^persist_pw_restore() {$/,/^}$/p' "$proto_sh")"
		PW_FIELD=$pr_field
		for pr_s in $pr_steps; do
			case $pr_s in
			keep) persist_pw_keep ;;
			star) PW_FIELD='*' ;;
			restore) persist_pw_restore ;;
			esac
		done
	) > /dev/null 2>&1
}
pw_hash='$y$j9T$salt$abcdefghijklmnop'
pw_run "$pw_hash" "keep star restore"
[ "$(cat "$T/pw-stdin")" = "gtest:$pw_hash" ] && [ "$(cat "$T/pw-argv")" = "chpasswd -e" ] && [ ! -e "$T/pw-file" ] && pass "persist: gtest's password hash goes back on standard input, never on a command line, and the kept file is gone" || fail "persist password restore: argv $(cat "$T/pw-argv"): stdin $(cat "$T/pw-stdin")"
pw_run "" "keep star restore"
[ "$(cat "$T/pw-argv")" = "usermod -p  gtest" ] && [ ! -s "$T/pw-stdin" ] && [ ! -e "$T/pw-file" ] && pass "persist: an empty password field is put back as empty" || fail "persist empty password restore: argv $(cat "$T/pw-argv")"
pw_run "$pw_hash" "keep star keep restore"
[ "$(cat "$T/pw-stdin")" = "gtest:$pw_hash" ] && pass "persist: a start that finds the kept field, left by a run cut short, keeps it and not the star" || fail "persist password kept: stdin $(cat "$T/pw-stdin")"

# The stall-breaker, in a tree that has it: started before the first check;
# a run during which it acted on a stall fails, and one with none passes.
printf '#!/bin/sh\n' > "$T/repo/scripts/linux/stall-breaker.sh"
git -C "$T/repo" -c user.name=test -c user.email=test@test.invalid add .
git -C "$T/repo" -c user.name=test -c user.email=test@test.invalid commit -q -m stall-breaker
canned_linux
rm -f "$T/fake-stall"
run calm --
has_line left pass && [ "$rc" = 0 ] && grep -q 'stall-breaker.sh start' "$T/calls" && pass "the stall-breaker started, and a run with no stall passes" || fail "calm: exit $rc: $(grep ' FAIL ' "$out/summary.txt" | head -n 3; grep -h ': the record has ' "$out"/*.log | head -n 3; tail -n 2 "$out/summary.txt")"
: > "$T/fake-stall"
run stalled --
said "the guest stalled during the run and the stall-breaker acted" && [ "$rc" = 1 ] && pass "a stall the stall-breaker acted on fails the run, saying so" || fail "stalled: exit $rc: $(tail -n 2 "$out/summary.txt")"
rm -f "$T/fake-stall"

# The tiers. The full tier is
# the default and says so; the branch tier leaves deb-life, the .deb's life
# cycle, to the full release check, with a skip line saying so, and says
# the tier on its Tier line and in its verdict, so it cannot be taken for a
# release check.
canned_linux
run tierdefault --
[ "$rc" = 0 ] && grep -q "^Tier: full, the release check\.$" "$out/summary.txt" && said "Release check in stand-in-vm: every check passed." && pass "no tier given: the full tier, said on its Tier line" || fail "tier default: exit $rc: $(grep -e '^Tier' -e '^Release check in' "$out/summary.txt")"
run tierfull -- --tier full
[ "$rc" = 0 ] && [ "$(order_of)" = "$all " ] && grep -q "^Tier: full, the release check\.$" "$out/summary.txt" && said "Release check in stand-in-vm: every check passed." && pass "--tier full: every check, the release check's verdict" || fail "tier full: exit $rc: $(tail -n 2 "$out/summary.txt")"
run tierbranch -- --tier branch
[ "$rc" = 0 ] && [ "$(order_of)" = "$all " ] && ! grep -q "release-check.sh guest deb-life$" "$T/calls" && grep -q "release-check.sh guest deb$" "$T/calls" &&
	grep -E -q "^deb-life +skip +0s  left out by the branch tier; the full release check runs it$" "$out/summary.txt" &&
	pass "--tier branch: deb-life is not run, its line says it was left out, every other check runs" || fail "tier branch: exit $rc: $(grep -e '^deb' "$out/summary.txt"): $(grep 'guest deb' "$T/calls")"
grep -q "^Tier: branch, not a release check: deb-life left out, the rest as in the full release check\.$" "$out/summary.txt" && pass "--tier branch: the Tier line says what it leaves out" || fail "tier line: $(grep '^Tier' "$out/summary.txt")"
said "Release check in stand-in-vm, branch tier, not a release check: every check run passed; left out: deb-life." && pass "--tier branch: the verdict says the tier and what was left out" || fail "verdict: $(tail -n 1 "$out/summary.txt")"
canned deb 0 "result: skip deb: a stand-in's skip"
run tierbranchskip -- --tier=branch
said "Release check in stand-in-vm, branch tier, not a release check: every check run passed; left out: deb-life; skipped: deb." && [ "$rc" = 0 ] && pass "--tier=branch with a check that skips: both said in the verdict" || fail "branch skip: exit $rc: $(tail -n 1 "$out/summary.txt")"
canned_linux
run tierbranchfail FAKE_INSTALL_PASS=60 -- --tier branch
[ "$rc" = 1 ] && has_line install FAIL && said "Release check in stand-in-vm, branch tier, not a release check: 1 check(s) failed; see $out/*.log." && pass "--tier branch with a failure: exit 1, the verdict saying the tier" || fail "branch fail: exit $rc: $(tail -n 1 "$out/summary.txt")"
run tiernamed -- bind --tier branch deb-life tests
[ "$rc" = 0 ] && [ "$(order_of)" = "build bind deb-life tests left " ] && has_line deb-life skip && has_line bind pass && grep -q "^Tier: branch, not a release check: deb-life left out, the rest as in the full release check; only the checks named: bind deb-life tests\.$" "$out/summary.txt" && pass "--tier branch among checks named: deb-life left out in its place, the Tier line naming the checks" || fail "branch named: exit $rc, order $(order_of): $(grep '^Tier' "$out/summary.txt")"
run fullnamed -- bind tests
grep -q "^Tier: full; only the checks named: bind tests\.$" "$out/summary.txt" && pass "checks named in the full tier: the Tier line says only those were named" || fail "full named: $(grep '^Tier' "$out/summary.txt")"
# The tier given before VM and OUT, as the Mac's release check takes it.
: > "$T/calls"
(cd "$T/repo" && PATH=$T/bin:$PATH STUB=$T GUEST_SH=$GUEST_SH sh scripts/linux/release-check.sh --tier branch stand-in-vm "$T/out-tierfirst" deb deb-life) > "$T/driver-tierfirst.txt" 2>&1
rc=$?
out=$T/out-tierfirst
[ "$rc" = 0 ] && [ "$(order_of)" = "build deb deb-life left " ] && has_line deb-life skip && pass "--tier branch before VM: the same" || fail "tier first: exit $rc, order $(order_of): $(cat "$T/driver-tierfirst.txt" | tail -n 3)"
# A tier or option the driver does not know, or --tier with no value: a
# refusal naming it, exit 2, nothing run.
run tierbad -- --tier quick
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && grep -q "quick" "$T/driver-tierbad.txt" && pass "an unknown tier: refused by name, exit 2, nothing run" || fail "tier bad: exit $rc: $(cat "$T/driver-tierbad.txt")"
run tiernone -- bind --tier
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && pass "--tier with no value: refused, exit 2, nothing run" || fail "tier none: exit $rc: $(cat "$T/driver-tiernone.txt")"
run optbad -- --fast
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] && grep -q -e "--fast" "$T/driver-optbad.txt" && pass "an unknown option: refused by name, exit 2, nothing run" || fail "option bad: exit $rc: $(cat "$T/driver-optbad.txt")"

echo "test-release-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
