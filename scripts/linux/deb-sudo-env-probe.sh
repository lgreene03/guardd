#!/bin/sh
# Whether SUDO_UID reaches a package's maintainer script under
# `sudo apt install ./FILE.deb`, which decides whether a package's postinst
# can name the developer for Guard's SSH agent. Run in
# the Ubuntu VM linux-spike as an account that has sudo, not as root. It
# builds a stand-in package with dpkg-deb, needing no download and holding
# no file but its control files, whose postinst writes the SUDO_ variables
# and the user it ran as to a file of root's; installs it with sudo apt
# install; prints what the postinst saw; and purges the package and the
# file. It prints "answer: ..." last.
set -u
[ "$(id -u)" != 0 ] || { echo "deb-sudo-env-probe: run as an account with sudo, not as root"; exit 2; }
for t in dpkg-deb apt mktemp; do
	command -v "$t" > /dev/null || { echo "deb-sudo-env-probe: $t is not here"; exit 2; }
done
SAW=/var/tmp/guard-env-probe.postinst
work=$(mktemp -d) || exit 2
pkg=$work/guard-env-probe
mkdir -p "$pkg/DEBIAN"
cat > "$pkg/DEBIAN/control" << 'EOF'
Package: guard-env-probe
Version: 0.0.1
Architecture: all
Maintainer: Guard's checks <checks@guard.invalid>
Description: stand-in for Guard's checks
 Writes what its postinst's environment says of sudo, and nothing else.
EOF
cat > "$pkg/DEBIAN/postinst" << 'EOF'
#!/bin/sh
{
	echo "uid=$(id -u)"
	env | grep -E '^(SUDO_[A-Z]+|USER|LOGNAME)=' | sort
} > /var/tmp/guard-env-probe.postinst
exit 0
EOF
chmod 0755 "$pkg/DEBIAN/postinst"
dpkg-deb --root-owner-group --build "$pkg" "$work/guard-env-probe.deb" > /dev/null || { echo "deb-sudo-env-probe: dpkg-deb failed"; exit 1; }
chmod 0755 "$work"
chmod 0644 "$work/guard-env-probe.deb"
echo "== sudo apt install ./guard-env-probe.deb, as uid $(id -u)"
sudo -n apt install -y "$work/guard-env-probe.deb" > "$work/apt.log" 2>&1
echo "apt install exit: $?"
tail -n 3 "$work/apt.log"
echo "== what the postinst saw"
cat "$SAW" 2> /dev/null || echo "(nothing written)"
seen=$(sed -n 's/^SUDO_UID=//p' "$SAW" 2> /dev/null)
sudo -n apt purge -y guard-env-probe > "$work/purge.log" 2>&1
echo "apt purge exit: $?"
sudo -n rm -f "$SAW"
rm -rf "${work:?}"
if [ -n "$seen" ]; then
	echo "answer: SUDO_UID reaches the postinst under sudo apt install, as $seen"
else
	echo "answer: SUDO_UID does not reach the postinst under sudo apt install"
fi
