#!/bin/bash
# Give the host a dedicated SSH key for a test VM and authorise it in the
# guest through `tart exec`, so no password is typed or stored.
#
# The key opens only the VM: the guest receives the public half, never a
# private key, so nothing in the VM can reach another machine with it.
#
# Usage: scripts/vm/ssh-key.sh VM_NAME   (the VM must be running)
set -euo pipefail

vm="${1:?usage: ssh-key.sh VM_NAME}"
key="$HOME/.ssh/guard_vm_ed25519"

if [[ ! -f "$key" ]]; then
  ssh-keygen -t ed25519 -N "" -C "guard test VM only" -f "$key"
fi
pub="$(cat "$key.pub")"

# Append the key once; rerunning is harmless.
tart exec "$vm" /bin/sh -c "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF '$pub' ~/.ssh/authorized_keys || echo '$pub' >> ~/.ssh/authorized_keys)"

ip="$(tart ip "$vm")"
ssh -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "admin@$ip" \
  'echo "ssh ok: macOS $(sw_vers -productVersion), $(csrutil status)"'
echo "Shell: ssh -i $key admin@$ip"
