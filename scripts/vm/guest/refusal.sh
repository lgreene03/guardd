#!/bin/sh
# What a check asks of a refusal: that it was Guard's, under the rule the case
# is about. Definitions only, nothing run at the top level, so this is
# sourced, never run: `. "$(dirname "$0")/refusal.sh"`. A script sources it
# beside its own way of reading the decision log, which it passes in on
# standard input.
#
# A command that fails inside a session may have been refused by Guard under
# the rule the case is about, refused by the system before Guard was asked
# (a file's mode, a root's process), or killed by another rule of Guard's:
# R-042 kills `sudo` at its exec, with an exit of 137 and no words. Only the
# first two are a refusal; the third must never pass as the first.

# refusal_recorded RULE [PATTERN]: the decision log's lines on standard input
# hold a refusal under RULE sent as deny to a session, holding PATTERN when
# one is given.
refusal_recorded() {
	grep -F '"sent":"deny"' | grep -F "\"rule\":\"$1\"" | grep -F '"agent":{' | grep -q -F -- "${2:-}"
}

# refusal_rules: the rules of the refusals sent as deny to a session in the
# lines on standard input, each once, on one line.
refusal_rules() {
	grep -F '"sent":"deny"' | grep -F '"agent":{' | grep -o '"rule":"[^"]*"' | sed -e 's/^"rule":"//' -e 's/"$//' | sort -u | tr '\n' ' ' | sed 's/ $//'
}

# refusal_verdict MODE CODE OUTPUT RULE [PATTERN]: one line saying whether a
# command that ended with CODE and printed OUTPUT was refused as MODE asks,
# the decision log's lines since it began on standard input; the status is 0
# if it was. MODE guard asks for a refusal under RULE in the log, holding
# PATTERN when one is given; MODE either also takes the system's own
# refusal in OUTPUT, for what is out of the developer's reach by its mode or
# its owner whatever Guard does. A command that ran, one with no exit status
# and one killed under another rule are none of them a refusal.
refusal_verdict() {
	rv_mode=$1 rv_code=$2 rv_out=$3 rv_rule=$4 rv_pattern=${5:-}
	rv_log="$(cat)"
	rv_first="$(printf '%s\n' "$rv_out" | head -n 1 | cut -c 1-120)"
	case $rv_code in
	"" | *[!0-9]*)
		echo "NOT refused (no exit status)"
		return 1
		;;
	0)
		echo "NOT refused (it ran: ${rv_first:-no output})"
		return 1
		;;
	esac
	if printf '%s\n' "$rv_log" | refusal_recorded "$rv_rule" "$rv_pattern"; then
		echo "refused by Guard (exit $rv_code, a refusal under $rv_rule recorded)"
		return 0
	fi
	if [ "$rv_mode" = either ] && printf '%s\n' "$rv_out" | grep -q -E 'Operation not permitted|Permission denied'; then
		echo "refused by the system before Guard was asked (exit $rv_code: $rv_first), nothing recorded under $rv_rule"
		return 0
	fi
	rv_others="$(printf '%s\n' "$rv_log" | refusal_rules)"
	echo "NOT refused by Guard: no refusal under $rv_rule in the decision log${rv_others:+, which holds refusals under $rv_others instead} (exit $rv_code: ${rv_first:-no output})"
	return 1
}
