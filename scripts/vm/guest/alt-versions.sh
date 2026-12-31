#!/bin/sh
# Runs inside the guest as admin. Puts a given version of an alternative
# under test in place, to re-measure E12 and E13 against the current
# release.
#
#   srt VERSION      Anthropic's sandbox runtime from npm, globally, with
#                    install scripts off, after npm verifies the version's
#                    registry signatures and provenance in a scratch project
#   claude VERSION   the test account e2's native Claude Code, through its
#                    own installer
set -eu
cd /tmp
PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH

case "${1:?srt or claude}" in
srt)
	v="${2:?srt VERSION}"
	scratch="$(mktemp -d /tmp/srt-verify.XXXXXX)"
	(
		cd "$scratch"
		npm init -y > /dev/null
		npm install --ignore-scripts --no-audit --no-fund "@anthropic-ai/sandbox-runtime@$v" > /dev/null
		npm audit signatures
	)
	rm -rf "$scratch"
	sudo npm install -g --ignore-scripts --no-audit --no-fund "@anthropic-ai/sandbox-runtime@$v" > /dev/null
	got="$(srt --version)"
	[ "$got" = "$v" ] || { echo "STOP: srt reports $got, not $v"; exit 1; }
	echo "srt $got installed"
	;;
claude)
	v="${2:?claude VERSION}"
	sudo -u e2 -H /Users/e2/.local/bin/claude install "$v"
	got="$(sudo -u e2 -H /Users/e2/.local/bin/claude --version)"
	case "$got" in
	"$v "*) echo "e2's Claude Code: $got" ;;
	*) echo "STOP: e2's Claude Code reports $got, not $v"; exit 1 ;;
	esac
	;;
*)
	echo "srt or claude" >&2
	exit 2
	;;
esac
