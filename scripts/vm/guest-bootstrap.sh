#!/bin/bash
# Runs INSIDE the test VM. Reports the facts later steps depend on, then
# installs Rust if it is missing. Benign setup only: nothing hostile runs
# here, and the VM still has ordinary network access at this stage.
#
# From the host: ssh -i ~/.ssh/guard_vm_ed25519 admin@$(tart ip VM) 'bash -s' < scripts/vm/guest-bootstrap.sh
set -euo pipefail

echo "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
echo "SIP: $(csrutil status)"

if xcode-select -p >/dev/null 2>&1; then
  echo "Command line tools: $(xcode-select -p)"
else
  echo "Command line tools: missing. Use the -xcode image, or run xcode-select --install in the VM window." >&2
  exit 1
fi

if [[ ! -x "$HOME/.cargo/bin/cargo" ]]; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
"$HOME/.cargo/bin/cargo" --version
"$HOME/.cargo/bin/rustc" --version
