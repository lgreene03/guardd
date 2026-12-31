#!/bin/sh
# Runs inside the guest as admin (E3 follow-up). Downloads the official
# GitHub CLI and AWS CLI installers from their vendors, checks them, and
# expands them into /Users/Shared/official without installing anything, so
# the test account can run both tools by full path while Homebrew's stay
# where they are. Then prints how each binary is signed.
#
# Sources: the GitHub CLI release page's universal installer and checksum
# list (github.com/cli/cli/releases), and the AWS CLI version 2 installer
# at awscli.amazonaws.com/AWSCLIV2.pkg.
#
# Usage: sh e3-official.sh GH_VERSION
#   sh e3-official.sh 2.103.3
set -eu

gh_version="${1:?usage: e3-official.sh GH_VERSION}"
dir=/Users/Shared/official
gh_pkg="gh_${gh_version}_macOS_universal.pkg"
release="https://github.com/cli/cli/releases/download/v$gh_version"

sudo rm -rf "$dir"
mkdir -p "$dir/downloads"
cd "$dir/downloads"
curl -fsSL --max-time 300 -o "$gh_pkg" "$release/$gh_pkg"
curl -fsSL --max-time 60 -o checksums.txt "$release/gh_${gh_version}_checksums.txt"
curl -fsSL --max-time 300 -o AWSCLIV2.pkg https://awscli.amazonaws.com/AWSCLIV2.pkg

echo "== Downloads"
ls -l "$gh_pkg" AWSCLIV2.pkg
echo "== GitHub's published SHA-256"
grep " $gh_pkg\$" checksums.txt | shasum -a 256 -c -
echo "== Installer signatures (pkgutil exits 1 for an unsigned installer)"
pkgutil --check-signature "$gh_pkg" || true
pkgutil --check-signature AWSCLIV2.pkg || true

pkgutil --expand-full "$gh_pkg" "$dir/gh-pkg"
pkgutil --expand-full AWSCLIV2.pkg "$dir/aws-pkg"
gh="$(find "$dir/gh-pkg" -type f -name gh -perm -u+x | head -n 1)"
aws="$(find "$dir/aws-pkg" -type f -name aws -perm -u+x | head -n 1)"
test -n "$gh"
test -n "$aws"
ln -s "$gh" "$dir/gh"
ln -s "$aws" "$dir/aws"
chmod -R a+rX "$dir"

for tool in "$gh" "$aws"; do
	echo "== $tool"
	file "$tool"
	codesign -dvvv "$tool" 2>&1 | grep -E '^(Identifier|Format|CodeDirectory|Authority|TeamIdentifier|CDHash|Runtime Version|Timestamp)='
	codesign --verify --strict --verbose=1 "$tool" 2>&1
done
echo "== Versions"
"$dir/gh" --version | head -n 1
"$dir/aws" --version
