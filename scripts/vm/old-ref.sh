# shellcheck shell=sh
# The build gap-check.sh and upgrade-check.sh upgrade from. To be sourced; it
# runs nothing. A commit named in full and not a branch, so that a run says what
# it tested and the same words test the same thing after a merge.

# The repository's first commit, whose guardd is in a bundle, so the upgrade
# hands over from one guardd to the next. --old-ref gives another.
# shellcheck disable=SC2034 # read by what sources this.
old_ref=106e40b573adbfe7eae82a9a6294c7d6a6e448ab

# The full commit REF names here, or a line that says it names none.
old_commit_of() {
	git rev-parse --verify --quiet "$1^{commit}" || {
		echo "STOP: $1 names no commit in this repository" >&2
		return 1
	}
}
