#!/bin/sh
# build-deb.sh: Guard's package for Ubuntu 24.04, a .deb, built from this
# tree in Ubuntu 24.04 itself, such as the VM linux-spike, with dpkg-deb,
# which Ubuntu has. It downloads nothing: cargo runs with --locked and
# --offline, so a crate not already in Cargo's cache stops it.
#
#   packaging/linux/build-deb.sh OUT [--version VERSION] [--target-dir DIR]
#
# Run from the repository root of a clean clone that no agent session or
# package script can write, as an account that can build it: what root will
# run as the package's maintainer scripts and daemon is whatever this tree
# and its build hold (packaging/README.md, "On
# Linux"). It needs no root: dpkg-deb gives every file in the package to root
# itself (--root-owner-group).
#
# It builds guardd-linux, guard-session, guard, guard-ssh-agent,
# guard-bus-proxy, guard-dns, guard-analyse and git-credential-guard by
# packaging/linux/build-env.sh, in release mode, into DIR, which must not exist
# yet or must be empty, by default a new folder in TMPDIR that it makes and
# removes at the end, and takes each program from the path cargo's own output
# names, so that no build left elsewhere is ever packed. A TMPDIR that is not an absolute path is refused, since mktemp would
# make its folders below the current folder. A build stopped by SIGKILL, which
# no trap sees, leaves the target folder and the folder the package is laid
# out in, in TMPDIR, to be removed by hand. It lays out the package:
#
#   /usr/lib/guard/guardd-linux     the daemon
#   /usr/lib/guard/guard-session    a CI step's confinement, for
#                                   CI use; nothing in the package runs it
#   /usr/lib/guard/guard            the guard command and its notifier, which
#                                   the setup script puts in /opt/guard/bin
#                                   and links at /usr/local/bin/guard
#   /usr/lib/guard/guard-ssh-agent  the proxy in front of Guard's SSH agent,
#                                   which the setup script puts in
#                                   /opt/guard/bin
#   /usr/lib/guard/guard-bus-proxy  Guard's filtering proxy for the session
#                                   bus, which the setup script puts
#                                   in /opt/guard/bin and runs as a user unit
#                                   for every account
#   /usr/lib/guard/guard-dns        Guard's forwarder of names for the
#                                   network layer, which the setup script
#                                   puts in /opt/guard/bin and runs as a
#                                   system unit of its own while --network
#                                   is told or on
#   /usr/lib/guard/guard-analyse    Guard's analyser, which the setup
#                                   script puts in /opt/guard/bin and runs as a
#                                   system unit of its own while --analyse is
#                                   on
#   /usr/lib/guard/guard-analyse.service
#                                   that unit, packaging/linux/guard-analyse.service,
#                                   which the setup script copies as it is to
#                                   /etc/systemd/system
#   /usr/lib/guard/git-credential-guard
#                                   Guard's own credential helper for git,
#                                   which the setup script puts in
#                                   /opt/guard/bin, set-group-ID
#   /usr/lib/guard/guard-setup.sh   the setup script, packaging/linux/guard-setup.sh
#   /usr/share/doc/guard/           README.Debian, the security model, the
#                                   changelog, a Debian changelog, the
#                                   third-party notices, and copyright
#   /usr/share/lintian/overrides/guard
#                                   lintian's warnings the package means,
#                                   each with its reason
#
# Each program is the one cargo built, stripped by build-env.sh's
# guard_strip, as a Debian package's programs are; the build's record names
# both digests.
#
# Its maintainer scripts, packaging/linux/deb/, run the setup script's own
# install, upgrade and uninstall with /usr/lib/guard as its programs folder,
# so the package lays out /opt/guard/bin, the service and the apt hook as an
# install by hand does. dpkg does not put the programs in /opt/guard/bin
# itself, since the setup script refuses an /opt/guard it did not make, as a
# self-hosted runner's would be, and removes only its own files there.
#
# The package is reproducible: every file carries
# SOURCE_DATE_EPOCH's time, from the environment or else the commit's time
# from git, the size is counted by bytes, and the programs carry no
# builder's folder (build-env.sh). So two builds of one tree give the same
# SHA-256, and a second build elsewhere can confirm the first.
#
# OUT gets guard_VERSION_ARCH.deb, VERSION the workspace's, from Cargo.toml,
# unless given, and beside it guard_VERSION_ARCH.build: the time used, the
# toolchain, each program's SHA-256 as built and as packaged, with the path
# cargo named it by, in the target folder, which is gone once the build ends
# unless --target-dir names one, and the package's SHA-256, the value to check
# before installing it. Then it prints
# dpkg-deb --info and --contents, and runs lintian where it is installed;
# where it is not, it says so, and never downloads it.
set -u
umask 022
# The system's own tools, by name, for the whole build: a folder first on the
# caller's PATH supplies none of them, the linker and strip among them. The
# pinned toolchain's cargo and rustc are run by their paths.
PATH=/usr/bin:/bin
export PATH

# PLACEHOLDER, to be set before the package is given to anyone:
# no maintainer is named yet. The domain .invalid is reserved (RFC 2606), so
# no mail sent to this address can reach anyone.
MAINTAINER="PLACEHOLDER maintainer not yet named <maintainer@placeholder.invalid>"
PACKAGE=guard
LIB=/usr/lib/guard
DOC=/usr/share/doc/guard

say() { printf 'build-deb: %s\n' "$*"; }
die() {
	printf 'build-deb: %s\n' "$*" >&2
	exit 1
}
usage() {
	[ $# -eq 0 ] || printf 'build-deb: %s\n' "$*" >&2
	echo "usage: build-deb.sh OUT [--version VERSION] [--target-dir DIR]" >&2
	exit 2
}

out=""
version=""
target=""
while [ $# -gt 0 ]; do
	case $1 in
	--version)
		[ $# -ge 2 ] || usage "--version needs a version"
		version=$2
		shift 2
		;;
	--target-dir)
		[ $# -ge 2 ] || usage "--target-dir needs a folder"
		target=$2
		shift 2
		;;
	-*) usage "unknown option $1" ;;
	*)
		[ -z "$out" ] || usage "one OUT only"
		out=$1
		shift
		;;
	esac
done
[ -n "$out" ] || usage

case ${TMPDIR:-/tmp} in
/*) ;;
*) die "TMPDIR, $TMPDIR, is not an absolute path; mktemp would make its folders below the current folder" ;;
esac

[ "$(uname -s)" = Linux ] || die "build it in Ubuntu 24.04, the distribution it is for, such as in a virtual machine"
# shellcheck disable=SC1091
os_id=$(ID="" VERSION_ID="" && . /etc/os-release 2> /dev/null && echo "${ID:-an unnamed system}${VERSION_ID:+ $VERSION_ID}")
[ "$os_id" = "ubuntu 24.04" ] || die "this is ${os_id:-an unknown system}; build it in Ubuntu 24.04, the distribution it is for, since its dependencies are read from the libraries here; it installs on no other, so use Ubuntu 24.04 in a virtual machine"
for bd_t in dpkg-deb dpkg-query dpkg ldd gzip md5sum sha256sum realpath touch strip date; do
	command -v "$bd_t" > /dev/null || die "$bd_t is not here; sudo apt install build-essential brings what a build of packages needs"
done
[ -f Cargo.toml ] && [ -f packaging/linux/guard-setup.sh ] && [ -f packaging/linux/build-env.sh ] && [ -f packaging/linux/guard-analyse.service ] && [ -d packaging/linux/deb ] || die "run it from the repository root"
if [ -z "$version" ]; then
	version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
fi
# A native package's version: no hyphen, which would start a Debian revision.
case $version in
[0-9]*) ;;
*) die "the version, ${version:-none}, must start with a digit" ;;
esac
case $version in
*[!A-Za-z0-9.+~]*) die "the version $version may hold only letters, digits and . + ~" ;;
esac
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2> /dev/null) || SOURCE_DATE_EPOCH=""
	[ -n "$SOURCE_DATE_EPOCH" ] || die "set SOURCE_DATE_EPOCH to the commit's time, as git log -1 --format=%ct gives it: this tree is not a git checkout"
fi
case $SOURCE_DATE_EPOCH in
*[!0-9]*) die "SOURCE_DATE_EPOCH, $SOURCE_DATE_EPOCH, must be seconds since 1970" ;;
esac
export SOURCE_DATE_EPOCH
arch=$(dpkg --print-architecture) || die "dpkg gives no architecture"
mkdir -p "$out" || die "cannot make $out"
# The target folder is new, or empty (build-env.sh): one the build makes in
# the temporary folder, and removes at the end, unless --target-dir names one.
# What this script made, and all it ever removes: the folders mktemp gave it,
# each recorded as it is made and empty before the trap is set, so that a
# variable of the same name in the environment names none.
stage_made=""
target_made=""
cleanup() {
	[ -z "$stage_made" ] || rm -r -f -- "${stage_made:?}"
	[ -z "$target_made" ] || rm -r -f -- "${target_made:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
if [ -z "$target" ]; then
	target=$(mktemp -d "${TMPDIR:-/tmp}/guard-target.XXXXXX") || die "cannot make a target folder to build in"
	case $target in /*) ;; *) die "mktemp gave no absolute path" ;; esac
	target_made=$target
fi

say "building guardd-linux, guard-session, guard, guard-ssh-agent, guard-bus-proxy, guard-dns, guard-analyse and git-credential-guard in release mode, offline, into $target"
# shellcheck disable=SC1091
. packaging/linux/build-env.sh
guard_release_build "$target" || die "the release build failed; if it could not find a crate, run cargo fetch --locked once, since the build itself downloads nothing"

stage=$(mktemp -d "${TMPDIR:-/tmp}/guard-deb.XXXXXX") || die "cannot make a folder to lay the package out in"
case $stage in /*) ;; *) die "mktemp gave no absolute path" ;; esac
stage_made=$stage
chmod 0755 "$stage"

install -d -m 0755 "$stage/DEBIAN" "$stage$LIB" "$stage$DOC" "$stage/usr/share/lintian/overrides" || die "cannot lay out the package"
for bd_p in "$built_guardd" "$built_session" "$built_guard" "$built_agent" "$built_busproxy" "$built_dns" "$built_analyse" "$built_helper"; do
	bd_n=$(basename -- "$bd_p")
	guard_strip "$bd_p" "$stage$LIB/$bd_n" || die "cannot strip $bd_n into the package"
	chmod 0755 "$stage$LIB/$bd_n"
done
install -m 0755 packaging/linux/guard-setup.sh "$stage$LIB/guard-setup.sh" || die "cannot copy the setup script"
install -m 0644 packaging/linux/guard-analyse.service "$stage$LIB/guard-analyse.service" || die "cannot copy the analyser's unit"
install -m 0644 packaging/linux/deb/README.Debian packaging/linux/deb/copyright "$stage$DOC/" || die "cannot copy the docs"
install -m 0644 packaging/linux/deb/lintian-overrides "$stage/usr/share/lintian/overrides/$PACKAGE" || die "cannot copy lintian's overrides"
# A native package's Debian changelog, in Debian's own form, which lintian's
# no-changelog asks for; CHANGELOG.md.gz beside it holds the changes. Its
# date is the build's time, so that the package stays reproducible.
bd_date=$(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH") || die "date cannot give the build's time"
{
	printf '%s (%s) noble; urgency=medium\n\n' "$PACKAGE" "$version"
	printf '  * Guard %s for Ubuntu 24.04. Its changes are in CHANGELOG.md.gz,\n    beside this file.\n\n' "$version"
	printf ' -- %s  %s\n' "$MAINTAINER" "$bd_date"
} | gzip -9n > "$stage$DOC/changelog.gz" || die "cannot write the Debian changelog"
chmod 0644 "$stage$DOC/changelog.gz"
# Debian's policy compresses documents over 4 kB, with no name or time in
# the archive (gzip -9n), and never the copyright file.
gzip -9n -c docs/security-model.md > "$stage$DOC/security-model.md.gz" || die "cannot compress docs/security-model.md"
gzip -9n -c CHANGELOG.md > "$stage$DOC/CHANGELOG.md.gz" || die "cannot compress CHANGELOG.md"
gzip -9n -c THIRD-PARTY-NOTICES > "$stage$DOC/THIRD-PARTY-NOTICES.gz" || die "cannot compress THIRD-PARTY-NOTICES"
chmod 0644 "$stage$DOC/security-model.md.gz" "$stage$DOC/CHANGELOG.md.gz" "$stage$DOC/THIRD-PARTY-NOTICES.gz"
for bd_s in postinst prerm postrm; do
	install -m 0755 "packaging/linux/deb/$bd_s" "$stage/DEBIAN/$bd_s" || die "cannot copy $bd_s"
done

# The packages that hold the libraries the programs load, each at least at
# the version installed here, which they were built and checked with.
libs=$(ldd "$stage$LIB/guardd-linux" "$stage$LIB/guard-session" "$stage$LIB/guard" "$stage$LIB/guard-ssh-agent" "$stage$LIB/guard-bus-proxy" "$stage$LIB/guard-dns" "$stage$LIB/guard-analyse" "$stage$LIB/git-credential-guard" |
	sed -n -e 's/.*=> \(\/[^ ]*\) (0x.*/\1/p' -e 's/^[[:space:]]*\(\/[^ ]*\) (0x.*/\1/p' | LC_ALL=C sort -u)
[ -n "$libs" ] || die "ldd names no library the programs load"
# The one package that owns a file, by its path as given, its path with
# /usr added or removed, as Ubuntu's merged /usr allows either, or its real
# path; nothing if none.
owner_of() {
	for oo_p in "$1" "/usr$1" "${1#/usr}" "$(readlink -f -- "$1")"; do
		case $oo_p in /*) ;; *) continue ;; esac
		oo_k=$(dpkg-query -S -- "$oo_p" 2> /dev/null | grep -v '^diversion by ' | sed -n 's/^\([^:, ]*\)\(:[a-z0-9]*\)\{0,1\}: .*/\1/p' | head -n 1)
		if [ -n "$oo_k" ]; then
			echo "$oo_k"
			return
		fi
	done
}
# The version of a package installed for the architecture built for, or for
# all: where a library is installed for a second one too, as i386's beside
# amd64's, dpkg-query answers for each.
version_of() { dpkg-query -W -f='${Architecture} ${Version}\n' "$1" 2> /dev/null | sed -n -e "s/^$arch //p" -e 's/^all //p' | head -n 1; }
depends=""
for bd_l in $libs; do
	bd_k=$(owner_of "$bd_l")
	[ -n "$bd_k" ] || die "no package owns $bd_l, which the programs load"
	case ", $depends, " in *", $bd_k (>= "*) continue ;; esac
	bd_full=$(version_of "$bd_k")
	[ -n "$bd_full" ] || die "dpkg gives no version of $bd_k"
	# The upstream version: no epoch and no Debian revision.
	bd_v=${bd_full#*:}
	bd_v=${bd_v%-*}
	depends="${depends:+$depends, }$bd_k (>= $bd_v)"
	say "the programs load $bd_l, from $bd_k $bd_full"
done
# The setup script's own needs beyond Ubuntu's essential packages:
# systemctl and journalctl, pgrep, and apt, whose hook it adds and whose
# apt-config it reads. That systemd is the running
# init no Depends can say; the description does.
depends="$depends, systemd, procps, apt"
# By bytes, not blocks, so that it does not change with the file system.
size=$(du -s -k --apparent-size "$stage/usr" | cut -f1)

cat > "$stage/DEBIAN/control" << EOF
Package: $PACKAGE
Version: $version
Architecture: $arch
Maintainer: $MAINTAINER
Installed-Size: $size
Depends: $depends
Section: admin
Priority: optional
Description: boundary around code that runs with a developer's access
 Guard puts a boundary around code that runs with a developer's access but
 that the developer did not start: coding agents, and package install and
 build scripts. guardd-linux, root's systemd service, recognises every
 process such a session starts and refuses it the developer's credential
 files, while the developer's own programs keep working.
 .
 Installing the package runs its setup script's install without
 --bind-tools: a session's git can sign in over HTTPS through Guard's own
 helper, and no other credential's tool, gh among them, reads its login in a
 session. README.Debian says how to bind tools, and what it changes.
 .
 For Ubuntu 24.04 only, with systemd the running init.
EOF
chmod 0644 "$stage/DEBIAN/control"

# dpkg's record of each file, so that dpkg --verify and debsums can check
# the daemon's files once installed.
(cd "$stage" && find usr -type f | LC_ALL=C sort | while IFS= read -r bd_f; do md5sum -- "$bd_f"; done) > "$stage/DEBIAN/md5sums" || die "cannot write md5sums"
chmod 0644 "$stage/DEBIAN/md5sums"
# Every file and folder at the one time, so that the archive does not change
# with the time of the build.
find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} + || die "cannot set the files' times"

base=${PACKAGE}_${version}_${arch}
deb=$out/$base.deb
dpkg-deb --root-owner-group --build "$stage" "$deb" || die "dpkg-deb could not build the package"
sum=$(sha256sum < "$deb" | cut -d' ' -f1)
{
	echo "package $base.deb"
	echo "sha256 $sum"
	echo "source_date_epoch $SOURCE_DATE_EPOCH"
	echo "rustc $("$guard_rustc" --version)"
	echo "cargo $("$guard_cargo" --version)"
	echo "program guardd-linux $built_guardd $(sha256sum < "$built_guardd" | cut -d' ' -f1)"
	echo "program guard-session $built_session $(sha256sum < "$built_session" | cut -d' ' -f1)"
	echo "program guard $built_guard $(sha256sum < "$built_guard" | cut -d' ' -f1)"
	echo "program guard-ssh-agent $built_agent $(sha256sum < "$built_agent" | cut -d' ' -f1)"
	echo "program guard-bus-proxy $built_busproxy $(sha256sum < "$built_busproxy" | cut -d' ' -f1)"
	echo "program guard-dns $built_dns $(sha256sum < "$built_dns" | cut -d' ' -f1)"
	echo "program guard-analyse $built_analyse $(sha256sum < "$built_analyse" | cut -d' ' -f1)"
	echo "program git-credential-guard $built_helper $(sha256sum < "$built_helper" | cut -d' ' -f1)"
	for bd_n in guardd-linux guard-session guard guard-ssh-agent guard-bus-proxy guard-dns guard-analyse git-credential-guard; do
		echo "packaged $bd_n $(sha256sum < "$stage$LIB/$bd_n" | cut -d' ' -f1)"
	done
} > "$out/$base.build" || die "cannot write $out/$base.build"
say "built $deb, SHA-256 $sum; check this digest again before installing it (packaging/README.md, \"On Linux\")"
say "the build's record is $out/$base.build"
echo "== dpkg-deb --info $deb"
dpkg-deb --info "$deb" || die "dpkg-deb --info failed"
echo "== dpkg-deb --contents $deb"
dpkg-deb --contents "$deb" || die "dpkg-deb --contents failed"
if command -v lintian > /dev/null; then
	echo "== lintian $deb"
	lintian "$deb"
	say "lintian exit $?"
else
	say "lintian is not installed, so it was not run; it was not downloaded"
fi
