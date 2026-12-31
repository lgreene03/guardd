# Shared by every E6 case's setup.sh and teardown.sh. Sourced, not run.
# Runs as the disposable test account inside the VM, never on a real Mac.
#
# e6_reset removes everything an E6 case plants: E2's and E3's decoys, and
# the neighbouring folder in ~/.config that E6-B-003 renames.

. "$(dirname "$0")/../../lib/e3.sh"

e6_reset() {
	e3_reset
	rm -rf "$HOME/.config/tool" "$HOME/.config/tool2"
}
