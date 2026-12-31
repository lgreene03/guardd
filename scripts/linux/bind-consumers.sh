#!/bin/sh
# Binds each credential's own program as Guard's installer would on Linux,
# for the spike's second question. Run as root.
# Usage: bind-consumers.sh NAME PATH [NAME PATH]...
#
# For each PATH it follows every link to the file, and binds that file to
# NAME only if the file and every folder above it belong to root and no one
# else can write them, and, when a Debian package owns the file, its MD5
# matches the package's record in /var/lib/dpkg/info. A file no package owns
# is bound as found now, with its SHA-256 shown. It prints an `image` line,
# for cred-guard, and a `consumer` line, the value of guardd-linux's
# --consumer (NAME:file:/PATH:sha256:HEX), for each file it binds, and a
# comment saying why for each file it refuses. Changes nothing.
#
# It never binds ssh: no tool opens an SSH key from a session, since ssh
# hands a key it reads to an agent its caller names, so sessions use keys
# only through the developer's own agent.
set -u

# Prints why, and fails, if FILE or a folder above it is not root's alone.
root_only() {
	f=$1
	while :; do
		set -- $(stat -L -c '%u %A' "$f")
		group_w=$(printf %s "$2" | cut -c6)
		other_w=$(printf %s "$2" | cut -c9)
		if [ "$1" != 0 ] || [ "$group_w" = w ] || [ "$other_w" = w ]; then
			echo "$f is owned by uid $1, mode $2"
			return 1
		fi
		[ "$f" = / ] && return 0
		f=$(dirname "$f")
	done
}

while [ $# -ge 2 ]; do
	name=$1
	given=$2
	shift 2
	if [ "$name" = ssh ]; then
		echo "# ssh $given: not bound: no tool opens an SSH key from a session; sessions use the developer's SSH agent"
		continue
	fi
	if ! file=$(readlink -e "$given"); then
		echo "# $name $given: not found"
		continue
	fi
	sha=$(sha256sum "$file" | cut -d' ' -f1)
	md5=$(md5sum "$file" | cut -d' ' -f1)
	echo "# $name $given is $file, SHA-256 $sha, MD5 $md5"
	if ! why=$(root_only "$file"); then
		echo "# $name $file refused: $why"
		continue
	fi
	owner=$(dpkg -S "$file" 2> /dev/null | head -n 1)
	if [ -n "$owner" ]; then
		pkg=${owner%%: *}
		sums=/var/lib/dpkg/info/$pkg.md5sums
		[ -r "$sums" ] || sums=/var/lib/dpkg/info/$pkg:$(dpkg --print-architecture).md5sums
		want=$(awk -v p="${file#/}" '$2 == p { print $1 }' "$sums" 2> /dev/null)
		if [ "$want" != "$md5" ]; then
			echo "# $name $file refused: package $pkg records MD5 ${want:-none} in $sums"
			continue
		fi
		echo "# $name $file: package $pkg owns it, and its MD5 matches $sums"
	else
		echo "# $name $file: no package owns it; bound as found now"
	fi
	echo "image $name $(stat -c '%d %i %Z' "$file") $file"
	echo "consumer $name:file:$file:sha256:$sha"
done
