# shellcheck shell=sh
# The build gap-check.sh and upgrade-check.sh upgrade from. To be sourced; it
# runs nothing. A commit named in full and not a branch, so that a run says what
# it tested and the same words test the same thing after a merge.

# The last commit whose guardd is a bare program in its slot and not in a
# bundle. A copy of the repository without that commit gives another, with
# --old-ref. By default the upgrade is the crossing from one to the other.
# shellcheck disable=SC2034 # read by what sources this.
old_ref=d1371a34f4d03a6e8a9b9bcf9c258bee5cbb4143

# The full commit REF names here, or a line that says it names none.
old_commit_of() {
	git rev-parse --verify --quiet "$1^{commit}" || {
		echo "STOP: $1 names no commit in this repository" >&2
		return 1
	}
}
