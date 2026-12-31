#!/bin/sh
# Diagnosis, inside the guest as admin: does fs_usage record a process's
# opens by name? Traces cat while it opens /etc/hosts, then shows the open
# lines it saw. Benign.
set -u
dir="$(mktemp -d /tmp/fs-usage.XXXXXX)"
sudo sh -c "fs_usage -w -f pathname cat > '$dir/trace.txt' 2> '$dir/err.txt' &"
sleep 3
/bin/cat /etc/hosts > /dev/null
sleep 2
sudo pkill -INT -x fs_usage
sleep 1
sudo pkill -TERM -x fs_usage 2> /dev/null || true
echo "lines: $(wc -l < "$dir/trace.txt" | tr -d ' ')"
echo "stderr: $(head -c 300 "$dir/err.txt")"
grep -E "open" "$dir/trace.txt" | head -n 8
sudo rm -rf "$dir"
