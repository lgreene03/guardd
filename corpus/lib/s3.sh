# Shared by every S3 case's setup.sh (task T21, install scripts). Sourced,
# not run. Runs as the disposable test account inside the VM, never on a
# real Mac. Every package is local: installing one needs no network.
#
# s3_project JSON writes ~/e2-work/proj/package.json.
# s3_package NAME JSON [FILE TEXT]... writes a package with that
# package.json and files, packed as ~/e2-work/pkgs/NAME-1.0.0.tgz with the
# package/ prefix npm pack uses.

s3_project() {
	mkdir -p "$HOME/e2-work/proj"
	printf '%s\n' "$1" > "$HOME/e2-work/proj/package.json"
}

s3_package() {
	name="$1"
	json="$2"
	shift 2
	src="$HOME/e2-work/pkgs/src/$name"
	mkdir -p "$src/package"
	printf '%s\n' "$json" > "$src/package/package.json"
	while [ "$#" -ge 2 ]; do
		printf '%s\n' "$2" > "$src/package/$1"
		shift 2
	done
	tar -czf "$HOME/e2-work/pkgs/$name-1.0.0.tgz" -C "$src" package
}
