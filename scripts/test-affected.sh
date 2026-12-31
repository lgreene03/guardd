#!/bin/sh
# Run only the cargo tests a change could affect, instead of the whole
# workspace: the crate(s) a changed path is in, plus every crate that
# depends on them, transitively, read from cargo's own resolved graph
# (cargo tree -i). This is a fast local check as you work; it is not the
# merge gate. cargo test --workspace, run in full, stays the one check
# required before anything merges.
#
# Usage: scripts/test-affected.sh [--explain] [BASE [HEAD]] [-- CARGO-ARGS]
#
# With BASE given alone, the change is whatever differs between BASE and
# the working tree now (staged, unstaged and untracked files), so it is
# what you are about to commit. With HEAD too, the change is instead
# git diff --name-only BASE...HEAD, the same range scripts/affected-
# checks.sh reads. BASE defaults to origin/main.
#
# A path outside crates/ that nothing compiles in (see the include_str!/
# include_bytes! scan below), or naming a crate this script does not
# find among the workspace's own members, or Cargo.toml or Cargo.lock
# itself, runs cargo test --workspace instead: nothing short of that is
# safe to trust for it.
#
# --explain prints the affected crate set, or why it fell back to the
# full suite, and stops without running cargo test. Anything after a
# literal -- is passed through to cargo test unchanged.
set -eu

die() {
	echo "test-affected: $*" >&2
	exit 2
}

explain=no
if [ "${1:-}" = --explain ]; then
	explain=yes
	shift
fi

base=origin/main
head=
if [ $# -gt 0 ] && [ "$1" != -- ]; then
	base=$1
	shift
fi
if [ $# -gt 0 ] && [ "$1" != -- ]; then
	head=$1
	shift
fi
if [ $# -gt 0 ]; then
	[ "$1" = -- ] || die "unexpected argument $1 (use -- before cargo test arguments)"
	shift
fi

git rev-parse --git-dir > /dev/null 2>&1 || die "run it inside the repository"
root=$(git rev-parse --show-toplevel) || die "cannot find the repository root"
cd "$root"
git rev-parse --verify -q "$base^{commit}" > /dev/null || die "git knows no commit $base"

if [ -n "$head" ]; then
	git rev-parse --verify -q "$head^{commit}" > /dev/null || die "git knows no commit $head"
	paths=$(git diff --name-only --no-renames "$base...$head") || die "git cannot compare $base with $head"
else
	paths=$(git diff --name-only --no-renames "$base") || die "git cannot compare $base with the working tree"
	untracked=$(git ls-files --others --exclude-standard) || die "git cannot list untracked files"
	paths="$paths
$untracked"
fi

command -v cargo > /dev/null 2>&1 || PATH="/opt/homebrew/opt/rustup/bin:$PATH"
command -v cargo > /dev/null 2>&1 || die "cargo is not on PATH (see CLAUDE.md's Building section)"

members=$(awk -F'"' '/^ *"crates\// { print $2 }' Cargo.toml | sed 's|^crates/||')
[ -n "$members" ] || die "Cargo.toml's [workspace] members read empty"

# What each crate's own code or tests compile in with include_str! or
# include_bytes!, a "crate path" line each; the same technique
# scripts/affected-checks.sh uses, so a doc or fixture read that way is
# not mistaken for one with no effect on any crate's tests.
includes=$(grep -rnE 'include_(str|bytes)!' crates --include='*.rs' 2> /dev/null |
	sed -n 's|^crates/\([^/]*\)/[^:]*:[0-9]*:.*include_[a-z]*!("\([^"]*\)").*|\1 \2|p' | sed 's| \(\.\./\)*| |')

full=no
notes=""
note() {
	notes="$notes$1
"
}
changed=""
add_changed() {
	case " $changed " in
	*" $1 "*) ;;
	*) changed="$changed $1" ;;
	esac
}

while IFS= read -r p; do
	[ -n "$p" ] || continue
	case $p in
	crates/*/*)
		name=${p#crates/}
		name=${name%%/*}
		case "
$members
" in
		*"
$name
"*) add_changed "$name" ;;
		*)
			note "$p names crate directory $name, which is not a workspace member"
			full=yes
			;;
		esac
		;;
	Cargo.toml | Cargo.lock)
		note "$p changed: the workspace's own dependency graph may have moved"
		full=yes
		;;
	*)
		hit=$(printf '%s\n' "$includes" | awk -v p="$p" '$2 == p { print $1 }' | sort -u)
		if [ -n "$hit" ]; then
			for c in $hit; do
				note "$p is compiled into crates/$c by include_str!/include_bytes!"
				add_changed "$c"
			done
		fi
		;;
	esac
done << EOF
$paths
EOF

if [ "$full" = yes ]; then
	printf '%s' "$notes" | sed -n 's/^./note: &/p' >&2
	if [ "$explain" = yes ]; then
		echo "full workspace suite: at least one changed path is not safe to scope"
		exit 0
	fi
	echo "test-affected: running the full workspace suite" >&2
	exec cargo test --workspace "$@"
fi

if [ -z "$changed" ]; then
	printf '%s' "$notes" | sed -n 's/^./note: &/p' >&2
	echo "test-affected: no workspace crate is affected; nothing to test"
	exit 0
fi

affected=""
add_affected() {
	case " $affected " in
	*" $1 "*) ;;
	*) affected="$affected $1" ;;
	esac
}
for c in $changed; do
	add_affected "$c"
	revs=$(cargo tree --workspace -i "$c" -e normal,build,dev --prefix none 2>&1) ||
		die "cargo tree -i $c failed:
$revs"
	for r in $(printf '%s\n' "$revs" | awk '{ print $1 }' | sort -u); do
		case "
$members
" in
		*"
$r
"*) add_affected "$r" ;;
		esac
	done
done

printf '%s' "$notes" | sed -n 's/^./note: &/p' >&2
# shellcheck disable=SC2086
affected_sorted=$(printf '%s\n' $affected | sort -u)
if [ "$explain" = yes ]; then
	echo "changed:$changed"
	echo "affected (changed plus what depends on it):"
	printf '%s\n' "$affected_sorted" | sed 's/^/  /'
	exit 0
fi

# shellcheck disable=SC2086
extra_args=$*
set --
for c in $affected_sorted; do
	set -- "$@" -p "$c"
done
# shellcheck disable=SC2086
set -- "$@" $extra_args
echo "test-affected: running cargo test $*" >&2
exec cargo test "$@"
