#!/bin/sh
# The real Neovim and Emacs in a macOS test VM, so that terminal-check.sh
# can run R-016's editor cases against them (--real-editors) and the names
# and signing identifiers R-016 knows them by can be confirmed. Installed
# with the guest's own Homebrew alone, which checks each download against
# the checksum its formula or cask publishes before it is used: the
# `neovim` formula, with the dependencies Homebrew installs for it, and the
# `emacs` cask, which Homebrew 7.0 resolves to `emacs-app`, Emacs.app from
# emacsformacosx.com. Nothing else is
# installed, and Homebrew itself is not updated. Downloads from the
# Internet, so it runs only with --allow-download.
# What was installed, from where, its version and
# checksum, and each program's path and signing identifier, are written to
# OUT/installed.txt. Run from anywhere; the guest is reached as admin.
# Usage: scripts/vm/editors-install.sh VM OUT --allow-download
set -eu

usage="usage: editors-install.sh VM OUT --allow-download"
vm="${1:?$usage}"
out="${2:?$usage}"
allow="${3:-}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
mkdir -p "$out"
rec="$out/installed.txt"

if [ "$allow" != --allow-download ]; then
	echo "STOP: this downloads Neovim and Emacs into $vm; run again with --allow-download to do so."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

# Homebrew as the guest has it, never updated here.
brew='HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 HOMEBREW_NO_INSTALL_CLEANUP=1 /opt/homebrew/bin/brew'
echo "2. Homebrew in $vm"
if ! g "$brew --version" > "$out/brew-version.txt" 2>&1; then
	echo "STOP: no Homebrew at /opt/homebrew in $vm ($(head -n 1 "$out/brew-version.txt"))"
	exit 1
fi
{
	echo "# The real editors in $vm, installed by scripts/vm/editors-install.sh"
	g "sw_vers"
	echo
	echo "## Homebrew"
	cat "$out/brew-version.txt"
} > "$rec"

echo "3. Fetched and checked against the published checksums"
# brew fetch downloads each and checks it against the formula's or cask's
# sha256, failing on a mismatch; its output names the file and the sum.
g "$brew fetch --formula neovim" > "$out/fetch-neovim.txt" 2>&1 || { tail -n 5 "$out/fetch-neovim.txt"; echo "STOP: neovim was not fetched"; exit 1; }
g "$brew fetch --cask emacs" > "$out/fetch-emacs.txt" 2>&1 || { tail -n 5 "$out/fetch-emacs.txt"; echo "STOP: emacs was not fetched"; exit 1; }
{
	echo
	echo "## Fetched (brew fetch checks each against its published sha256)"
	cat "$out/fetch-neovim.txt" "$out/fetch-emacs.txt"
} >> "$rec"

echo "4. Installed"
g "$brew install --formula neovim" > "$out/install-neovim.txt" 2>&1 || { tail -n 5 "$out/install-neovim.txt"; echo "STOP: neovim did not install"; exit 1; }
g "$brew install --cask emacs" > "$out/install-emacs.txt" 2>&1 || { tail -n 5 "$out/install-emacs.txt"; echo "STOP: emacs did not install"; exit 1; }
{
	echo
	echo "## Installed"
	cat "$out/install-neovim.txt" "$out/install-emacs.txt"
	echo
	echo "## The formula and the cask, as Homebrew describes them"
	g "$brew info --json=v2 --formula neovim"
	g "$brew info --json=v2 --cask emacs"
	echo
	echo "## The formulae installed for neovim, with their versions"
	g "$brew deps --installed --formula neovim"
	g "$brew list --versions --formula"
} >> "$rec" 2>&1

echo "5. The programs, their paths and their signing identifiers"
# Each reading here only records, and none ends the run: a command's
# failure is written down as one. The `emacs` cask is Emacs.app in
# /Applications, with links to its programs in /opt/homebrew/bin, so a link
# it does not make is written down as missing, and Emacs's programs are
# found in the app itself: its Emacs, each Emacs-ARCH-SYSTEM beside it
# (the .pdmp files are their dumped Lisp images), and each emacsclient
# under its bin folders, without a shell pattern in the guest.
app=/Applications/Emacs.app/Contents/MacOS
r() { g "$1" || echo "(that reading ended with status $?)"; }
{
	echo
	echo "## Programs"
	for p in /opt/homebrew/bin/nvim /opt/homebrew/bin/emacs /opt/homebrew/bin/emacsclient; do
		echo "### $p"
		r "if test -e $p; then ls -l $p; readlink -f $p; file \"\$(readlink -f $p)\"; codesign -dv \"\$(readlink -f $p)\" 2>&1; head -c 200 \"\$(readlink -f $p)\" | LC_ALL=C tr -c '[:print:]\n' '.' | head -n 2; echo; else echo '(no such file)'; fi"
	done
	echo "### /Applications/Emacs.app"
	r "ls -l $app; codesign -dv /Applications/Emacs.app 2>&1; spctl -a -vv /Applications/Emacs.app 2>&1; /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' -c 'Print :CFBundleShortVersionString' /Applications/Emacs.app/Contents/Info.plist"
	r "find $app -maxdepth 1 -type f | sort | while read -r f; do echo \"#### \$f\"; file \"\$f\"; codesign -dv \"\$f\" 2>&1 | grep -E '^(Identifier|TeamIdentifier|Format)=' || echo '(no signing identifier read)'; done"
	echo "### Emacs's programs and clients, found in the app"
	r "find $app -type f \\( -name 'Emacs*' -o -name emacsclient \\) ! -name '*.pdmp' -perm -u+x | sort | while read -r f; do echo \"#### \$f\"; file \"\$f\"; codesign -dv \"\$f\" 2>&1 | grep -E '^(Identifier|TeamIdentifier|Format)=' || echo '(no signing identifier read)'; done"
	echo "### Versions"
	r "/opt/homebrew/bin/nvim --version | head -n 3"
	r "$app/Emacs --version | head -n 1"
	r "find $app -maxdepth 1 -type f -name \"Emacs-\$(uname -m)-*\" ! -name '*.pdmp' | sort | while read -r f; do echo \"\$f: \$(\"\$f\" --version 2>&1 | head -n 1)\"; done"
	r "c=\"\$(find $app -path \"*/bin-\$(uname -m)-*/emacsclient\" -type f | sort | tail -n 1)\"; echo \"the emacsclient for this machine: \${c:-none found}\"; test -z \"\$c\" || \"\$c\" --version"
} >> "$rec" 2>&1
echo "   written to $rec"
echo "Editors in $vm: installed."
