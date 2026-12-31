#!/bin/bash
# Copy this repository into a test VM at ~/guard, leaving out build output,
# git history and the large proposal files. Rerun after every host edit.
# Release checks' own result folders are left out too: no check reads them in
# a guest, and when two VMs run the release check from one tree, the other
# run's files change while this one copies them. The repository's own
# .claude folder is left out: it holds agents' worktrees, each a full copy
# with its own results, which filled a guest's disk.
#
# Usage: scripts/vm/sync.sh VM_NAME   (after scripts/vm/ssh-key.sh)
set -euo pipefail

vm="${1:?usage: sync.sh VM_NAME}"
key="$HOME/.ssh/guard_vm_ed25519"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
ip="$(tart ip "$vm")"

# Files are compared by checksum and their times are not kept (-a without
# -t), so a file that changed is written with the guest's time now and
# Cargo rebuilds it. Keeping times would let a source put back to an older
# version look older than the guest's last build, so Cargo would keep the newer
# build and a check would run the wrong guardd.
rsync -rlpgoDz --checksum --no-times --delete \
  --exclude target/ --exclude app/build/ --exclude .venv/ --exclude .git/ \
  --exclude proposal/ --exclude docs/img/ --exclude '/results/release-*/' \
  --exclude /.claude/ \
  -e "ssh -i $key -o BatchMode=yes" \
  "$repo/" "admin@$ip:guard/"
echo "Synced $repo to $vm:~/guard"
