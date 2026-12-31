# build-env.sh: sourced, not run. The one way Guard's Linux programs are
# built for release, by packaging/linux/build-deb.sh and by the Linux release
# check alike, so that the release check tests the programs the package
# ships.
#
#   guard_release_build TARGET_DIR
#       makes TARGET_DIR, which must not exist yet or must be empty, and not
#       be a symbolic link, and builds guardd-linux, guard-session, guard, guard-ssh-agent,
#       guard-bus-proxy, guard-dns, guard-analyse and git-credential-guard with
#       cargo build --locked --offline --release
#       -p linux-client -p guard -p git-credential-guard -p analyse
#       --target-dir TARGET_DIR, so that neither CARGO_TARGET_DIR nor
#       build.target-dir can move the build elsewhere, and sets built_guardd,
#       built_session, built_guard, built_agent, built_busproxy, built_dns,
#       built_analyse and built_helper to the paths cargo's own JSON output
#       gives for the eight programs, each checked to be
#       TARGET_DIR/release/NAME, and guard_cargo and guard_rustc to the
#       toolchain it built with. Says why, and
#       returns non-zero, when the build fails or anything is not so.
#   guard_strip PROGRAM OUT
#       writes OUT, a copy of PROGRAM stripped as the package ships it: its
#       symbols and debugging sections removed, and its .comment and .note
#       sections, as a Debian package's programs are (lintian's
#       unstripped-binary-or-object). One way, so that the package check can
#       strip the build again and get the packaged file byte for byte.
#
# Refused, since each would change the code built unseen: RUSTFLAGS,
# CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS, CARGO_BUILD_RUSTC, a rustc
# wrapper, RUSTC and any RUSTC_*, any CARGO_TARGET_*_LINKER or
# CARGO_TARGET_*_RUSTFLAGS, any CARGO_PROFILE_RELEASE_* and RUSTUP_TOOLCHAIN
# in the environment; any Cargo configuration file in the tree, a folder
# above it or the Cargo home, since one can change the build in more ways
# than any reading of it would catch; and a rustup override for the tree or
# a folder above it. The toolchain rust-toolchain.toml pins is run by its
# own path in rustup's toolchains folder, so that no rustup override picks
# another (guard_toolchain); RUSTUP_HOME still says where that folder is.
# The paths of the tree, the target folder and the
# Cargo home are mapped to /src, /target and /cargo in the programs, as
# packaging/make-payload.sh maps the Cargo home on the Mac, since rustc writes
# the absolute path of each dependency's source into the program for its
# panic messages: so no builder's folders are in a program, and builds made
# in different places can match.
#
# Cargo and what it runs, the compiler driver and the linker among them, get
# PATH as the toolchain's own folder, then /usr/bin and /bin, so that a
# folder first on the caller's PATH supplies neither; guard_strip runs
# /usr/bin/strip. A compiler driver or linker that is not in /usr/bin or /bin
# is not found, and the build fails. The other tools this file names, sed and
# realpath among them, come from the caller's PATH, which
# packaging/linux/build-deb.sh sets to /usr/bin:/bin for the whole package.
#
# An empty target folder is removed and made again, so that a file put in it
# after the check fails the removal, and a folder or file put there after
# that fails the making: nothing is built into a folder that was not new.
#
# The target folder is new, since Cargo puts TARGET_DIR/release/deps first in
# the library path it gives rustc and everything rustc runs, and glibc
# searches that path before the RUNPATH of the toolchain's own rustc and
# before its cache. A library left in that folder by an earlier build or by
# anything that could write it, named as one the compiler or the system loads,
# would be loaded into rustc, the linker and every build script. A new folder
# holds none, nor a crate an earlier build left. That order is read from
# glibc's documentation and from the toolchain's dynamic section, not run on
# Linux; the VM check of the build is what shows it.
#
# These checks do not see edited crate sources in the Cargo home, the
# toolchain's files under RUSTUP_HOME, or LD_PRELOAD, and an inherited
# LD_LIBRARY_PATH, which Cargo puts after the target folder's, is unchecked
# and unverified: a second build of the same commit on another machine, whose
# package must have the same SHA-256, is what catches those.

guard_strip() {
	/usr/bin/strip --remove-section=.comment --remove-section=.note -o "$2" -- "$1"
}

# guard_no_cargo_config FILE: fails if FILE, a Cargo configuration file the
# build would read, is there.
guard_no_cargo_config() {
	if [ -e "$1" ] || [ -L "$1" ]; then
		echo "build-env: Cargo would read $1; a release is built with no Cargo configuration, so move it aside" >&2
		return 1
	fi
}

# guard_toolchain TREE: sets guard_cargo and guard_rustc to the cargo and
# rustc of the toolchain TREE's rust-toolchain.toml pins, in rustup's
# toolchains folder, and fails if either is not there or rustup overrides
# the toolchain for TREE or a folder above it.
guard_toolchain() {
	gt_channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$1/rust-toolchain.toml" 2> /dev/null)
	case $(uname -m) in
	arm64 | aarch64) gt_arch=aarch64 ;;
	*) gt_arch=$(uname -m) ;;
	esac
	gt_home=${RUSTUP_HOME:-${HOME:-/nonexistent}/.rustup}
	gt_dir=$gt_home/toolchains/$gt_channel-$gt_arch-unknown-linux-gnu
	guard_cargo=$gt_dir/bin/cargo
	guard_rustc=$gt_dir/bin/rustc
	if [ -z "$gt_channel" ] || [ ! -x "$guard_cargo" ] || [ ! -x "$guard_rustc" ]; then
		echo "build-env: the toolchain $1/rust-toolchain.toml pins, ${gt_channel:-none}, is not at $gt_dir" >&2
		return 1
	fi
	[ -f "$gt_home/settings.toml" ] || return 0
	gt_t=$1/
	gt_over=$(sed -n '/^\[overrides\]/,/^\[/p' "$gt_home/settings.toml" | sed -n 's/^"\(.*\)" *=.*/\1/p' | while IFS= read -r gt_o; do
		[ "${gt_t#"${gt_o%/}"/}" = "$gt_t" ] || printf '%s\n' "$gt_o"
	done)
	if [ -n "$gt_over" ]; then
		echo "build-env: rustup overrides the toolchain for $gt_over; remove it with rustup override unset --path" >&2
		return 1
	fi
}

guard_release_build() {
	# A link is refused as it is named: realpath follows it, so the path it
	# gives is never one.
	if [ -L "${1%/}" ]; then
		echo "build-env: the target folder $1 is a symbolic link; name a folder that does not exist yet" >&2
		return 1
	fi
	grb_target=$(realpath -m -- "$1") || return 1
	if [ -e "$grb_target" ]; then
		grb_held=$(ls -A -- "$grb_target" 2> /dev/null) || grb_held=unreadable
		if [ ! -d "$grb_target" ] || [ -n "$grb_held" ]; then
			echo "build-env: the target folder $grb_target is not new and empty; a library left in it would be loaded into the compiler by Cargo's library path, so build into a folder that does not exist yet" >&2
			return 1
		fi
	fi
	for grb_v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER RUSTUP_TOOLCHAIN; do
		eval "grb_set=\${$grb_v+set}"
		if [ -n "$grb_set" ]; then
			echo "build-env: $grb_v is set in the environment, which would change the programs unseen; unset it" >&2
			return 1
		fi
	done
	grb_vars=$(env | sed -n -E 's/^(RUSTC[A-Za-z0-9_]*|CARGO_PROFILE_RELEASE_[A-Za-z0-9_]*|CARGO_TARGET_[A-Za-z0-9_]+_(LINKER|RUSTFLAGS))=.*/\1/p' | tr '\n' ' ')
	if [ -n "$grb_vars" ]; then
		echo "build-env: ${grb_vars}set in the environment, which would change the programs unseen; unset it" >&2
		return 1
	fi
	grb_src=$(pwd -P)
	grb_home=$(realpath -m -- "${CARGO_HOME:-${HOME:-/nonexistent}/.cargo}")
	grb_d=$grb_src
	while :; do
		for grb_c in "$grb_d/.cargo/config.toml" "$grb_d/.cargo/config"; do
			guard_no_cargo_config "$grb_c" || return 1
		done
		[ "$grb_d" != / ] || break
		grb_d=$(dirname -- "$grb_d")
	done
	for grb_c in "$grb_home/config.toml" "$grb_home/config"; do
		guard_no_cargo_config "$grb_c" || return 1
	done
	guard_toolchain "$grb_src" || return 1
	if [ -d "$grb_target" ]; then
		rmdir -- "$grb_target" 2> /dev/null || {
			echo "build-env: the target folder $grb_target is not new and empty now; a library left in it would be loaded into the compiler by Cargo's library path, so build into a folder that does not exist yet" >&2
			return 1
		}
	fi
	mkdir -p -- "$(dirname -- "$grb_target")" || return 1
	mkdir -- "$grb_target" 2> /dev/null || {
		echo "build-env: the target folder $grb_target was made by something else first; build into a folder that does not exist yet" >&2
		return 1
	}
	# The cache tag cargo writes into a folder it makes itself, and asks for
	# before its own `cargo clean` removes one: this folder is made here, where
	# cargo finds it and writes none, so the tag is written here.
	printf 'Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n# For information about cache directory tags see https://bford.info/cachedir/\n' > "$grb_target/CACHEDIR.TAG" || return 1
	# Three flags, separated as CARGO_ENCODED_RUSTFLAGS wants, by the unit
	# separator, so a path with a space survives. When several match a path,
	# rustc takes the last, so the target folder, which may lie in the tree,
	# comes after the tree.
	CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s' "--remap-path-prefix=$grb_src=/src" "--remap-path-prefix=$grb_target=/target" "--remap-path-prefix=$grb_home=/cargo")
	export CARGO_ENCODED_RUSTFLAGS
	grb_json=$(mktemp "${TMPDIR:-/tmp}/guard-build.XXXXXX") || return 1
	# PATH for cargo and what it runs, the compiler driver and the linker
	# among them: the toolchain's own folder, then the system's, so that a
	# folder first on the caller's PATH supplies none of them.
	RUSTC=$guard_rustc PATH="${guard_cargo%/*}:/usr/bin:/bin" "$guard_cargo" build --locked --offline --release -p linux-client -p guard -p git-credential-guard -p analyse --target-dir "$grb_target" --message-format=json-render-diagnostics > "$grb_json"
	grb_rc=$?
	unset CARGO_ENCODED_RUSTFLAGS
	built_guardd=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guardd-linux"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_session=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard-session"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_guard=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_agent=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard-ssh-agent"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_busproxy=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard-bus-proxy"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_dns=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard-dns"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_analyse=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"guard-analyse"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	built_helper=$(sed -n 's/.*"reason":"compiler-artifact".*"target":{[^}]*"name":"git-credential-guard"[^}]*}.*"executable":"\([^"]*\)".*/\1/p' "$grb_json" | tail -n 1)
	rm -f -- "$grb_json"
	if [ "$grb_rc" != 0 ]; then
		echo "build-env: cargo build failed, exit $grb_rc" >&2
		return 1
	fi
	for grb_p in "guardd-linux:$built_guardd" "guard-session:$built_session" "guard:$built_guard" "guard-ssh-agent:$built_agent" "guard-bus-proxy:$built_busproxy" "guard-dns:$built_dns" "guard-analyse:$built_analyse" "git-credential-guard:$built_helper"; do
		if [ "${grb_p#*:}" != "$grb_target/release/${grb_p%%:*}" ] || [ ! -x "${grb_p#*:}" ]; then
			echo "build-env: cargo's output names ${grb_p%%:*} at ${grb_p#*:}, not $grb_target/release/${grb_p%%:*}" >&2
			return 1
		fi
	done
	echo "build-env: cargo built $built_guardd, $built_session, $built_guard, $built_agent, $built_busproxy, $built_dns, $built_analyse and $built_helper, with $("$guard_rustc" --version) and $("$guard_cargo" --version), the tree, the target folder and the Cargo home mapped to /src, /target and /cargo"
}
