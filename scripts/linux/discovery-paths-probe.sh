#!/bin/sh
# Probe P-LIN-D2, with no product code and no judgement, in the Ubuntu VM
# linux-spike: where each program the analyser's table of Linux discovery
# programs names really is, so that the table is held to a real image. Every
# line it writes is "fact: KEY = VALUE": for each program of the table, in the
# order it is written there, its path and the file that path resolves to (the
# name the kernel gives the file it runs), "link-to" and that file where they
# differ, and "missing" where the path is not there; then the real paths that
# two or more of the table's programs resolve to, which is a program that is
# several names (busybox, or kmod behind lsmod and modinfo) and which no name
# can tell apart; then whether each system file and folder of the table is
# there. It reads the table from the source text and changes nothing: it
# installs and downloads nothing.
#
# Run as root, from the tree synced to /home/admin/guard-src (GUARD_SRC
# changes it), saving the output:
#   tart exec -i linux-spike sh -s < scripts/linux/discovery-paths-probe.sh
# DISCOVERY_ROOT, which is empty on a machine, is a folder to read the system
# below instead, for the host test's stand-in tree.
# Usage: sh scripts/linux/discovery-paths-probe.sh
set -u
src="${GUARD_SRC:-/home/admin/guard-src}"
root="${DISCOVERY_ROOT:-}"
table="$src/crates/analyse/src/tools.rs"
tmp=$(mktemp -d /tmp/guard-discovery-paths-probe.XXXXXX) || exit 1
fact() { echo "fact: $1 = $2"; }
have() { command -v "$1" > /dev/null 2>&1; }
cleanup() {
	rm -r -f -- "${tmp:?}"
}
# Armed before the guard: a machine that is refused is left with nothing but
# this fresh folder, which the trap removes.
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
echo "== discovery-paths-probe.sh"
# contained_refusal: why this machine is not one this may touch, said in one
# line, or nothing and a zero exit where it is a virtual machine that was
# started contained: the marker scripts/vm/start-contained.sh leaves, a
# hypervisor (systemd-detect-virt --vm, which a container does not satisfy), a
# default route and no answer from the gateway, which for a guest started
# contained is the host. A missing tool or route is a refusal, never a pass.
# The same text is in check-lib.sh and the other probes; a host test holds
# them equal. the test reads a marker of its own from copies with the path changed.
contained_refusal() {
	cr_mark=/run/guard-contained
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
		echo "this machine does not hold the marker $cr_mark, which scripts/vm/mark-contained.sh leaves in a guest that scripts/vm/start-contained.sh started contained, and a reboot clears it. Once you have confirmed that this VM is contained, put the marker back from the host with: sh scripts/vm/mark-contained.sh VM (it uses tart exec and sudo -n in the guest, and no sudo on the host). Marking a VM that start-contained.sh did not start is your judgement, and this check does not make it"
		return 1
	}
	command -v systemd-detect-virt > /dev/null 2>&1 || {
		echo "systemd-detect-virt is not installed, so it cannot be shown that this is a virtual machine"
		return 1
	}
	cr_vm=$(systemd-detect-virt --vm 2> /dev/null) || cr_vm=none
	if [ -z "$cr_vm" ] || [ "$cr_vm" = none ]; then
		echo "this is not a virtual machine (systemd-detect-virt --vm says ${cr_vm:-nothing}), and this changes the machine it runs on: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if systemd-detect-virt --container > /dev/null 2>&1; then
		echo "this runs in a container, which is not the virtual machine itself: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if ! command -v ip > /dev/null 2>&1 || ! command -v ping > /dev/null 2>&1; then
		echo "ip or ping is not installed, so it cannot be shown that the host is out of reach"
		return 1
	fi
	cr_gw=$(ip route show default 2> /dev/null | awk '/^default/ {print $3; exit}')
	if [ -z "$cr_gw" ]; then
		echo "this machine has no default route, so there is no gateway to show out of reach"
		return 1
	fi
	ping -c 2 -W 3 "$cr_gw" > /dev/null 2>&1
	cr_rc=$?
	case $cr_rc in
		0)
			echo "the VM reaches its gateway, $cr_gw, which is its host: start it with scripts/vm/start-contained.sh"
			return 1
			;;
		1) return 0 ;;
		*)
			echo "ping could not run (exit $cr_rc), so it cannot show that the gateway, $cr_gw, is out of reach"
			return 1
			;;
	esac
}
contained() {
	c_why=$(contained_refusal) || {
		echo "STOP: $c_why"
		exit 1
	}
}
contained
fact kernel "$(uname -srm)"
fact os "$(sed -n 's/^PRETTY_NAME=//p' "$root/etc/os-release" 2> /dev/null | tr -d '"')"
if [ ! -r "$table" ]; then
	echo "FAIL: no $table (sync the tree first)"
	exit 1
fi
# resolve PATH: the file PATH ends at, with every link followed, or nothing.
resolve() {
	if have realpath; then
		realpath "$1" 2> /dev/null
	else
		readlink -f "$1" 2> /dev/null
	fi
}
# table_of NAME: the first quoted text of each line of the table NAME, which
# is a path, in the order written.
table_of() {
	awk -v name="$1" '
		$0 ~ ("^pub const " name "[:=]") { f = 1; next }
		f && /^\];/ { f = 0 }
		f && match($0, /^[ \t]*\("[^"]+"/) {
			s = substr($0, RSTART, RLENGTH)
			sub(/^[ \t]*\("/, "", s)
			sub(/"$/, "", s)
			print s
		}
	' "$table"
}
table_of LINUX_DISCOVERY > "$tmp/programs"
table_of DISCOVERY_FILES > "$tmp/files"
table_of DISCOVERY_FOLDERS > "$tmp/folders"
for t in programs files folders; do
	if [ ! -s "$tmp/$t" ]; then
		echo "FAIL: the table of $t is not in $table, or is empty"
		exit 1
	fi
done
if [ -n "$root" ]; then
	rootreal=$(cd "$root" 2> /dev/null && pwd -P) || {
		echo "FAIL: DISCOVERY_ROOT $root is not a folder"
		exit 1
	}
else
	rootreal=""
fi
: > "$tmp/resolved"
entries=0
present=0
missing=0
links=0
while IFS= read -r p; do
	entries=$((entries + 1))
	if [ ! -e "$root$p" ]; then
		fact "$p" missing
		missing=$((missing + 1))
		continue
	fi
	r=$(resolve "$root$p") || r=""
	if [ -z "$r" ]; then
		fact "$p" "not read: it could not be resolved"
		continue
	fi
	r=${r#"$rootreal"}
	present=$((present + 1))
	if [ "$r" = "$p" ]; then
		fact "$p" "$r"
	else
		fact "$p" "link-to $r"
		links=$((links + 1))
	fi
	echo "$r $p" >> "$tmp/resolved"
done < "$tmp/programs"
fact programs.entries "$entries"
fact programs.present "$present"
fact programs.missing "$missing"
fact programs.links "$links"
# The real paths that two or more entries resolve to.
sort "$tmp/resolved" | awk '
	{ names[$1] = names[$1] " " $2; n[$1]++ }
	END { for (r in n) if (n[r] > 1) print r "\t" names[r] }
' | sort > "$tmp/shared"
shared=0
while IFS="$(printf '\t')" read -r r names; do
	fact "shared.$r" "${names# }"
	shared=$((shared + 1))
done < "$tmp/shared"
fact programs.shared "$shared"
while IFS= read -r p; do
	if [ -f "$root$p" ]; then fact "file.$p" present; else fact "file.$p" missing; fi
done < "$tmp/files"
while IFS= read -r p; do
	if [ -d "$root$p" ]; then fact "folder.$p" present; else fact "folder.$p" missing; fi
done < "$tmp/folders"
