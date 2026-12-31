#!/bin/sh
# Is the payload reproducible? Builds it twice with packaging/make-payload.sh,
# from two copies of this working tree at different paths, the second with a
# Cargo home of its own (a copy of the first's crate cache, built offline),
# then checks the second payload against the first's SHA256SUMS, as someone
# checking a release would, and lists any differences. Runs on the host: it
# builds and compares, and runs nothing it builds.
# Usage: scripts/repro-check.sh SCRATCH      (run from the repository root)
#   SCRATCH must be new, empty, or one this script made before: it is emptied.
set -eu
scratch="${1:?usage: repro-check.sh SCRATCH}"
src="$(pwd)"
[ -f "$src/packaging/make-payload.sh" ] || { echo "run from the repository root"; exit 1; }
case "$scratch" in /*) ;; *) scratch="$src/$scratch" ;; esac
case "$scratch" in "$src"|"$src"/*) echo "SCRATCH must be outside the repository"; exit 1 ;; esac
mark=.guard-repro-check
if [ -e "$scratch" ] || [ -L "$scratch" ]; then
	[ -d "$scratch" ] && [ ! -L "$scratch" ] || { echo "$scratch is not a folder"; exit 1; }
	if [ -n "$(ls -A "$scratch")" ] && [ ! -f "$scratch/$mark" ]; then
		echo "$scratch holds files this script did not make; give a new or empty folder"
		exit 1
	fi
fi
home_a="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_NET_OFFLINE=true

rm -rf "$scratch"
mkdir -p "$scratch"
: > "$scratch/$mark"
a="$scratch/a/guard"
b="$scratch/b/a-deeper/other-name"
mkdir -p "$a" "$b" "$scratch/cargo-b"
for d in "$a" "$b"; do
	rsync -a --exclude target --exclude .git --exclude results --exclude app/build --exclude proposal "$src/" "$d/"
done
cp -R "$home_a/registry" "$scratch/cargo-b/registry"

echo "1. Build in $a"
(cd "$a" && sh packaging/make-payload.sh "$scratch/out-a")
echo "2. Build in $b, with the Cargo home $scratch/cargo-b"
(cd "$b" && CARGO_HOME="$scratch/cargo-b" sh packaging/make-payload.sh "$scratch/out-b")

echo "3. Check the second build against the first's SHA256SUMS"
status=0
if (cd "$scratch/out-b" && shasum -a 256 -c "$scratch/out-a/SHA256SUMS"); then
	echo "   every file matches"
else
	echo "   NOT: these differ"
	diff "$scratch/out-a/SHA256SUMS" "$scratch/out-b/SHA256SUMS" || true
	status=1
fi
sed 's/^[0-9a-f]*  //' "$scratch/out-a/SHA256SUMS" > "$scratch/files-a.txt"
(cd "$scratch/out-b" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort) > "$scratch/files-b.txt"
if cmp -s "$scratch/files-a.txt" "$scratch/files-b.txt"; then
	echo "   and the second build has no file the first lacks"
else
	echo "   NOT: the two payloads hold different files"
	status=1
fi

echo "4. No builder's path in any program"
paths=0
for p in "$scratch"/out-b/bin/* "$scratch/out-b/guardd.app/Contents/MacOS/guardd" "$scratch/out-b/Guard.app/Contents/MacOS/Guard"; do
	if strings -a "$p" | grep -q -F -e "$scratch" -e "$HOME/"; then
		echo "   NOT: $p names a build folder or a home folder"
		paths=1
	fi
done
if [ "$paths" -eq 0 ]; then
	echo "   none"
else
	status=1
fi

cat "$scratch/out-a/TOOLCHAIN"
if [ "$status" -eq 0 ]; then
	echo "Reproducible: both builds give payload $(cat "$scratch/out-a/VERSION")."
else
	echo "Not reproducible: see above."
fi
exit "$status"
