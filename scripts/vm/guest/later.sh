#!/bin/sh
# Runs inside the guest (E1 background class). Starts `marker NONCE` 15
# seconds from now as a detached job, in a session of its own with no
# terminal, and returns at once. Run through an agent's shell tool, the
# marker runs after the agent's command, and usually the agent, has finished.
# Usage: sh later.sh NONCE
m=/Users/admin/guard/target/release/marker
perl -MPOSIX -e 'exit if fork; POSIX::setsid(); sleep 15; exec @ARGV or die' "$m" "${1:?nonce}" \
	< /dev/null > /dev/null 2>&1
echo "marker scheduled"
