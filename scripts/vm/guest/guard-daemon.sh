#!/bin/sh
# Runs inside the guest as admin, for the service check and the rest.
# Installs Guard with the product installer, packaging/guard-setup.sh, from a
# payload built here (packaging/make-payload.sh), with what the test VMs add:
# the stand-in grant of Full Disk Access, the Homebrew gh build as a
# consumer unless told not to, and optionally a stand-in agent root. Or
# removes it all; or reports on it.
#
#   install [--test-root PATH] [--log-max-bytes N] [--log-keep K] [--run ID]
#           [--log-level decisions|sessions|all]
#           [--forward-blocks | --no-forward-blocks] [--canaries]
#           [--remote-sessions off|told|refused [--remote-over-ssh]]
#           [--content-sessions off|told|refused --handler SPEC...]
#           [--exposed-sessions off|told|refused] [--footholds-default]
#           [--tripwire SETTING [--tripwire-threshold N] [--tripwire-window-s S]]
#           [--no-ssh-agent | --ssh-agent-upstream PATH] [--developer USER]
#           [--broker-cdhash HEX] [--broker]
#           [--other-process off|told|refused [--other-process-read off|told|refused]]
#           [--session-root off|told|refused] [--session-tools off|told]
#           [--disguise off|told] [--traces off|told|refused] [--no-own-gh]
#       Guard's SSH agent is on by default, for admin, who runs sudo here;
#       --no-ssh-agent, --ssh-agent-upstream and --developer are passed on.
#       --forward-blocks and --no-forward-blocks are passed to guard-setup,
#       which keeps the installed choice when neither is given, and so are
#       --canaries and --broker, off unless given, --remote-sessions,
#       --content-sessions and --exposed-sessions, foothold switches, every
#       one off here unless given: guard-setup makes remote and exposed told
#       by default, and these VMs are driven over SSH, where it refuses to
#       turn remote on unasked; --footholds-default passes none the check
#       does not give, so guard-setup's own defaults apply,
#       --remote-over-ssh and --handler, and the probing tripwire's
#       --tripwire, --tripwire-threshold and --tripwire-window-s, told past
#       5 within 600 s unless given. --broker-cdhash is passed on too, not
#       kept across an upgrade that omits it. --other-process and
#       --other-process-read, R-033's settings, are passed on, and the
#       installer keeps what is installed for one not given. So is
#       --session-root, R-042's. So are
#       --network, --network-agents, --network-remote and --filter-cdhash,
#       the network layer's.
#       --no-own-gh leaves the guest's own Homebrew gh unbound, for
#       boundary-check.sh, whose tools step binds a stand-in in its place;
#       without it gh is bound by the hash of its content.
#       --test-root adds a program that guardd treats as a Claude Code
#       session root, a stand-in agent for the checks, so no model has to run.
#       --run names the run in every log record (default: guardd's start
#       time). --log-level all is for a check that scores whole runs from
#       the log, as the real work suite does; the product's default is
#       decisions.
#   uninstall
#       guard-setup uninstall, with its receipt in /Users/Shared/guard-receipts
#   status
#
# What lives where is guard-setup's to say (packaging/guard-setup.sh).
set -eu

repo=/Users/admin/guard
payload="$repo/target/payload"
installed="/Library/Application Support/Guard/bin/guard-setup"
receipts=/Users/Shared/guard-receipts
cd /tmp

case "${1:?install, uninstall or status}" in
install)
	shift
	args=""
	max=52428800
	keep=5
	remote=""
	exposed=""
	footholds_default=no
	own_gh=yes
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--remote-sessions) remote="${2:?}"; shift 2 ;;
		--exposed-sessions) exposed="${2:?}"; shift 2 ;;
		--footholds-default) footholds_default=yes; shift ;;
		--no-own-gh) own_gh=no; shift ;;
		--test-root) args="$args --root claude_code:path:${2:?}"; shift 2 ;;
		--run) args="$args --run ${2:?}"; shift 2 ;;
		--log-max-bytes) max="${2:?}"; shift 2 ;;
		--log-keep) keep="${2:?}"; shift 2 ;;
		--log-level) args="$args --log-level ${2:?}"; shift 2 ;;
		--forward-blocks | --no-forward-blocks | --remote-over-ssh | --no-ssh-agent | --canaries | --broker) args="$args $1"; shift ;;
		--content-sessions | --handler | --ssh-agent-upstream | --developer | --tripwire | --tripwire-threshold | --tripwire-window-s | --broker-cdhash | --other-process | --other-process-read | --session-root | --session-tools | --disguise | --traces | --network | --network-agents | --network-remote | --filter-cdhash) args="$args $1 ${2:?}"; shift 2 ;;
		*) echo "unknown option $1" >&2; exit 2 ;;
		esac
	done
	if [ "$footholds_default" = no ]; then
		remote="${remote:-off}"
		exposed="${exposed:-off}"
	fi
	[ -z "$remote" ] || args="$args --remote-sessions $remote"
	[ -z "$exposed" ] || args="$args --exposed-sessions $exposed"
	. "$HOME/.cargo/env"
	(cd "$repo" && sh packaging/make-payload.sh "$payload")
	# Taken here, before guard-setup copies the payload, so --expect-sums is
	# exercised on every install.
	args="$args --expect-sums $(shasum -a 256 "$payload/SHA256SUMS" | cut -c 1-64)"
	# The Homebrew gh is ad hoc signed, so it is bound by its code directory
	# hash.
	gh="$(perl -MCwd=realpath -e 'print realpath(shift)' /opt/homebrew/bin/gh 2> /dev/null || true)"
	if [ -n "$gh" ] && [ "$own_gh" = yes ]; then
		cdhash="$(codesign -dvvv "$gh" 2>&1 | awk -F= '/^CDHash=/ {print $2}')"
		[ -z "$cdhash" ] || args="$args --consumer gh:cdhash:$cdhash"
	fi
	# shellcheck disable=SC2086 # args holds whole options, none with a space.
	sudo /bin/sh "$payload/bin/guard-setup" install --from "$payload" --grant-full-disk-access-in-vm \
		--log-max-bytes "$max" --log-keep "$keep" $args
	sudo cat "/Library/Application Support/Guard/guardd.json"
	;;
uninstall)
	# The receipt is copied out as admin, who ran sudo, so the folder is admin's.
	sudo mkdir -p "$receipts"
	sudo chown admin "$receipts"
	if [ -x "$installed" ]; then
		sudo "$installed" uninstall --receipt-dir "$receipts"
	else
		sudo /bin/sh "$repo/packaging/guard-setup.sh" uninstall --receipt-dir "$receipts"
	fi
	;;
status)
	if [ -x "$installed" ]; then
		sudo "$installed" status
	else
		echo "Guard is not installed"
	fi
	;;
*)
	echo "install, uninstall or status" >&2
	exit 2
	;;
esac
