#!/bin/sh
# Checks Guard's package for Ubuntu 24.04, the .deb packaging/linux/build-deb.sh
# builds, in the Ubuntu VM linux-spike or on GitHub's hosted x86_64 runner,
# which ends with its job (.github/workflows/linux-x86.yml), never on a
# physical machine. Each case prints "pass:" or "FAIL:"; the last line counts
# the failures.
#
#   deb-check.sh inspect DEB TARGET [AGAIN]
#       as any account: what dpkg-deb --info and --contents say. The name,
#       version and architecture; the maintainer the marked placeholder; the
#       libraries' packages, systemd, procps and apt depended on; exactly the
#       programs, guardd-linux, guard-session, guard, guard-ssh-agent,
#       guard-bus-proxy, guard-dns and guard-analyse, the analyser's unit, the
#       setup script and the docs, each root's with the mode it needs and the
#       build record's
#       time; an md5sums file that covers them; each program the one cargo
#       named in TARGET, stripped again here as build-env.sh strips it, by
#       the build record build-deb.sh wrote beside DEB, and none with a
#       symbol table; the Debian changelog's first and last lines; lintian's
#       overrides the tree's; the analyser's unit the tree's, holding each
#       line that narrows it;
#       the setup script, the docs and the maintainer scripts the tree's own;
#       and no other package by its name in apt's lists. With AGAIN, a second
#       build of the same tree from another target folder, that both have one
#       SHA-256. lintian too where it is installed, each of its errors a
#       failure but those ACCEPTED_LINTIAN names, and a run it did not finish
#       one too; it is never downloaded.
#   deb-check.sh life DEB NEWER
#       as root, with the two packages copied first into a folder of root's:
#       DEB installed with apt install ./DEB, apt's plan touching no other
#       package and fetching nothing, dpkg's record of its files checked and
#       the package's own record of the install made; its status; a stand-in
#       agent's session refused a stand-in credential, by cat and by git,
#       while the developer reads it; --bind-tools given by hand with the
#       package's setup script, and the session's git then bound; the
#       analyser on as the package ships it, telling discovery alone,
#       kept so by that install, then turned off by one with --analyse off
#       and made again by one with --analyse on, each keeping --bind-tools,
#       its unit, root's configuration and findings file in place, refused
#       as an option to upgrade; an upgrade
#       to NEWER that keeps the choices, guardd-linux running on throughout;
#       an upgrade to a copy of NEWER whose guardd-linux differs, which
#       restarts it; apt remove, which runs the setup script's uninstall,
#       every setting put back, the analyser's unit, configuration, program
#       and findings with a rotated one gone, no account made or removed, and
#       only dpkg's record left; an install by
#       hand made then, which apt purge leaves as it is; and nothing left, the
#       machine as recorded before. Then an uninstall that cannot finish:
#       root changes the unit and the sysctl file, so apt remove keeps them
#       and the program the unit runs, and apt purge removes only what the
#       uninstall left in /etc/guard-linux, saying it and writing it to the
#       journal. Then an uninstall that keeps Codex's requirements and
#       secret-items, which root has added to, and a purge that keeps them
#       too. Then ~/.gitconfig, which the install had name Guard's git
#       helper, becomes a link: apt remove keeps the helper, the command it
#       prints mends the file, and a second install and remove leave nothing.
#       Before the package and after it, guard-setup check with no root
#       changes no file, and the package's setup script reads each row of
#       packaging/hook-cases.tsv as the row says, with the machine's own awk.
#       It makes and deletes the account gdeb, holding stand-ins
#       only, and refuses to start where Guard, its package, the account or
#       its home is here already, or where core dumps are piped to a program
#       that is not apport, which --bind-tools leaves alone and so binds no
#       tool. At each of the first three failures it prints guardd-linux's
#       state and last lines, since its cleanup removes the service.
#
# SRC names the repository, default /home/admin/guard-src, with the tree the
# package was built from.
set -u
SRC=${SRC:-/home/admin/guard-src}
ACCOUNT=gdeb
H=/home/$ACCOUNT
# The stand-in agent: a copy of dash where --default-roots names Claude
# Code's native binary.
AGENT=$H/.local/share/claude/versions/0.0.0-stand-in
AS="runuser -u $ACCOUNT --"
# The stand-in credentials: a made-up user and password for a host under
# .invalid, a name that cannot exist, and a line that is no credential.
GIT_DECOY="https://decoy-user:decoy-not-a-credential@example.invalid"
GIT_SECRET=decoy-not-a-credential
GIT_SAID="password=$GIT_SECRET"
AWS_DECOY="decoy, not a credential"
GIT_GET="printf 'protocol=https\nhost=example.invalid\n\n' | git credential-store --file=$H/.git-credentials get"
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
SYSCTL=/etc/sysctl.d/zz-guard-linux.conf
RECORD=/var/lib/guard/package-install
ANALYSE_UNIT=guard-analyse.service
ANALYSE_UNIT_FILE=/etc/systemd/system/$ANALYSE_UNIT
ANALYSE_CONF=/etc/guard-linux/analyse.json
FINDINGS=/var/lib/guard-linux/analyse/findings.jsonl
# lintian's errors the project accepts, each with its reason. None.
# Its warnings the package means are overridden in the package, each with
# its reason (packaging/linux/deb/lintian-overrides).
ACCEPTED_LINTIAN=""
fails=0
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
	[ "$cmd" != life ] || [ "$fails" -gt 3 ] || daemon_now
}
daemon_now() {
	{
		systemctl status --no-pager --lines=0 "$UNIT" 2>&1 | head -n 12
		journalctl -q --no-pager -o short-precise -u "$UNIT" -n 15 2>&1
	} | cut -c1-300 | sed 's/^/    | /'
}
check() {
	ck_label=$1
	shift
	if "$@"; then pass "$ck_label"; else fail "$ck_label"; fi
}
# says TEXT DESCRIPTION COMMAND...: the command succeeds, saying TEXT.
says() {
	sy_text=$1
	sy_desc=$2
	shift 2
	sy_out=$("$@" 2>&1)
	sy_rc=$?
	printf '%s\n' "$sy_out"
	if [ $sy_rc -eq 0 ] && printf '%s\n' "$sy_out" | grep -q -F -- "$sy_text"; then
		pass "$sy_desc"
	else
		fail "$sy_desc: exit $sy_rc, want \"$sy_text\""
	fi
}
# refused DESCRIPTION MESSAGE SECRET COMMAND...: the command fails, its
# reader saying MESSAGE, the kernel's refusal, and SECRET nowhere in what it
# printed.
refused() {
	rf_desc=$1
	rf_msg=$2
	rf_secret=$3
	shift 3
	rf_out=$("$@" 2>&1)
	rf_rc=$?
	if [ $rf_rc -ne 0 ] && printf '%s\n' "$rf_out" | grep -q -F -- "$rf_msg" && ! printf '%s\n' "$rf_out" | grep -q -F -- "$rf_secret"; then
		pass "refused: $rf_desc: $rf_msg"
	else
		fail "want refused, saying \"$rf_msg\": $rf_desc: exit $rf_rc: $rf_out"
	fi
}
# prints LINE DESCRIPTION COMMAND...: the command succeeds, printing LINE.
prints() {
	pr_line=$1
	pr_desc=$2
	shift 2
	pr_out=$("$@" 2>&1)
	pr_rc=$?
	if [ $pr_rc -eq 0 ] && printf '%s\n' "$pr_out" | grep -q -x -F -- "$pr_line"; then
		pass "$pr_desc"
	else
		fail "$pr_desc: exit $pr_rc: $pr_out"
	fi
}

tmp=""
cleanup_tmp() { [ -z "$tmp" ] || rm -r -f -- "${tmp:?}"; }

# ---- inspect -----------------------------------------------------------

# The package's paths, as dpkg-deb --contents lists them, sorted.
WANT_PATHS="./
./usr/
./usr/lib/
./usr/lib/guard/
./usr/lib/guard/git-credential-guard
./usr/lib/guard/guard
./usr/lib/guard/guard-analyse
./usr/lib/guard/guard-analyse.service
./usr/lib/guard/guard-bus-proxy
./usr/lib/guard/guard-dns
./usr/lib/guard/guard-session
./usr/lib/guard/guard-setup.sh
./usr/lib/guard/guard-ssh-agent
./usr/lib/guard/guardd-linux
./usr/share/
./usr/share/doc/
./usr/share/doc/guard/
./usr/share/doc/guard/CHANGELOG.md.gz
./usr/share/doc/guard/README.Debian
./usr/share/doc/guard/THIRD-PARTY-NOTICES.gz
./usr/share/doc/guard/changelog.gz
./usr/share/doc/guard/copyright
./usr/share/doc/guard/security-model.md.gz
./usr/share/lintian/
./usr/share/lintian/overrides/
./usr/share/lintian/overrides/guard"

# The mode a path in the package must have.
mode_for() {
	case $1 in
	*/) echo drwxr-xr-x ;;
	./usr/lib/guard/*.service) echo -rw-r--r-- ;;
	./usr/lib/guard/*) echo -rwxr-xr-x ;;
	*) echo -rw-r--r-- ;;
	esac
}

placeholder() {
	case $1 in *PLACEHOLDER*"<"*"@placeholder.invalid>") return 0 ;; esac
	return 1
}
depends_ok() {
	for dk in libc6 systemd procps apt; do
		printf '%s\n' "$1" | tr ',' '\n' | sed 's/^ *//' | grep -q -e "^$dk\$" -e "^$dk (" || return 1
	done
}
version_ok() {
	case $1 in "$2" | "$2"+*) return 0 ;; esac
	return 1
}
# Each entry's owner, mode and time, as --contents gives them in UTC, against
# what it must be; a line for each that is not.
entries_bad() {
	printf '%s\n' "$contents" | while read -r eb_perm eb_owner eb_size eb_date eb_time eb_path; do
		[ -n "$eb_path" ] || continue
		[ "$eb_owner" = root/root ] || echo "not root's: $eb_path $eb_owner"
		[ "$eb_perm" = "$(mode_for "$eb_path")" ] || echo "mode $eb_perm, want $(mode_for "$eb_path"): $eb_path"
		[ "$eb_date $eb_time" = "$1" ] || echo "time $eb_date $eb_time, want $1: $eb_path"
		: "$eb_size"
	done
}
same() { cmp -s -- "$1" "$2"; }
sha() { sha256sum < "$1" | cut -d' ' -f1; }
# The record's field: its line starting WORD, the rest after it.
record_of() { sed -n "s/^$2 //p" "$1" | head -n 1; }
# program_ok RECORD NAME TARGET PACKAGED: cargo named NAME at TARGET/release,
# the record says so with that file's digest, and the packaged file is that
# file stripped again here by build-env.sh's guard_strip, byte for byte, the
# record's packaged digest.
program_ok() {
	po_line=$(sed -n "s/^program $2 //p" "$1" | head -n 1)
	po_path=${po_line% *}
	po_sum=${po_line##* }
	po_packed=$(sed -n "s/^packaged $2 //p" "$1" | head -n 1)
	[ "$po_path" = "$3/release/$2" ] && [ -f "$po_path" ] && [ "$(sha "$po_path")" = "$po_sum" ] || return 1
	guard_strip "$po_path" "$tmp/stripped-$2" || return 1
	[ -n "$po_packed" ] && [ "$(sha "$tmp/stripped-$2")" = "$po_packed" ] && [ "$(sha "$4")" = "$po_packed" ]
}
# Each program in the folder holds no symbol table, as stripped.
stripped_ok() {
	for so_f in "$1"/guardd-linux "$1"/guard-session "$1"/guard "$1"/guard-ssh-agent "$1"/guard-bus-proxy "$1"/guard-dns "$1"/guard-analyse "$1"/git-credential-guard; do
		readelf -S -W -- "$so_f" > "$tmp/sections" 2>&1 || return 1
		! grep -q -F '.symtab' "$tmp/sections" || return 1
	done
}
# The Debian changelog: its first line names the package and the version,
# and its last the maintainer and the build's time.
changelog_ok() {
	gzip -d -c "$1" > "$tmp/changelog" || return 1
	[ "$(head -n 1 "$tmp/changelog")" = "guard ($2) noble; urgency=medium" ] || return 1
	[ "$(tail -n 1 "$tmp/changelog")" = " -- $3  $(LC_ALL=C date -u -R -d "@$4")" ]
}
# The lines that narrow the analyser's unit, each of which its packaged and
# its installed copy must hold whole: what it is given to run, the sandbox,
# its ceilings and its address filter.
ANALYSE_SANDBOX='After=guardd-linux.service
ExecStart=/opt/guard/bin/guard-analyse watch --config /etc/guard-linux/analyse.json
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/guard-linux
ReadWritePaths=/var/lib/guard-linux/analyse
IPAddressDeny=any
IPAddressAllow=127.0.0.0/8
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CPUQuota=50%
MemoryMax=256M
Nice=19
SystemCallFilter=@system-service
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes'
# unit_missing FILE: a line for each of the lines above that FILE lacks.
unit_missing() {
	printf '%s\n' "$ANALYSE_SANDBOX" | while IFS= read -r um_line; do
		grep -q -x -F -- "$um_line" "$1" || echo "$um_line"
	done
}
unit_holds() { [ -z "$(unit_missing "$1")" ] && [ -s "$1" ]; }
# Its first line is the mark guard-setup.sh's uninstall knows its own units by.
unit_marked() { head -n 1 "$1" | grep -q -F -- "Written by Guard's guard-setup.sh for this developer's machine"; }
md5sums_ok() {
	[ -f "$1/md5sums" ] || return 1
	[ "$(sed 's/^[0-9a-f]\{32\}  //' "$1/md5sums")" = "$(cd "$2" && find usr -type f | LC_ALL=C sort)" ] || return 1
	(cd "$2" && md5sum --quiet -c "$1/md5sums") > /dev/null 2>&1
}

# lintian_wrong RC OUTPUT: what is wrong by lintian's exit status RC and the
# file OUTPUT, or nothing. lintian exits 0 with no error found, 2 where it
# found one, which --fail-on's default asks, and 1 where its own run failed.
# It can also die with another number, 2 among them, so 2 is taken only
# beside an error it names.
lintian_wrong() {
	lw_tags=$(sed -n 's/^E: [^ ]*: \([^ ]*\).*/\1/p' "$2" | LC_ALL=C sort -u)
	case $1 in
	0) ;;
	2) [ -n "$lw_tags" ] || echo "exit 2 with no error named, so its run did not finish" ;;
	*) echo "exit $1, so its run did not finish" ;;
	esac
	for lw_tag in $lw_tags; do
		case " $ACCEPTED_LINTIAN " in *" $lw_tag "*) ;; *) echo "$lw_tag" ;; esac
	done
}

do_inspect() {
	deb=$1
	target=$2
	again=${3:-}
	if [ ! -f "$deb" ]; then
		fail "there is no package at $deb"
		return
	fi
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/deb-check.XXXXXX") || {
		fail "cannot make a folder to unpack the package in"
		return
	}
	trap cleanup_tmp EXIT
	# guard_strip, the one way the package's programs are stripped.
	# shellcheck disable=SC1091
	. "$SRC/packaging/linux/build-env.sh"
	build=${deb%.deb}.build
	echo "== dpkg-deb --info $deb"
	dpkg-deb --info "$deb" || fail "dpkg-deb --info failed"
	echo "== dpkg-deb --contents $deb, times in UTC"
	contents=$(TZ=UTC dpkg-deb --contents "$deb") || fail "dpkg-deb --contents failed"
	printf '%s\n' "$contents"
	echo "== the build's record, $build"
	cat "$build" 2> /dev/null || echo "(none)"
	echo "== the cases"
	version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/Cargo.toml" | head -n 1)
	arch=$(dpkg --print-architecture)
	pk=$(dpkg-deb --field "$deb" Package)
	v=$(dpkg-deb --field "$deb" Version)
	a=$(dpkg-deb --field "$deb" Architecture)
	m=$(dpkg-deb --field "$deb" Maintainer)
	d=$(dpkg-deb --field "$deb" Depends)
	epoch=$(record_of "$build" source_date_epoch 2> /dev/null)
	check "Package: $pk, guard" [ "$pk" = guard ]
	check "Version: $v, the workspace's $version or one marked after it" version_ok "$v" "$version"
	check "Architecture: $a, this machine's $arch" [ "$a" = "$arch" ]
	check "the file's name is guard_VERSION_ARCH.deb: $(basename "$deb")" [ "$(basename "$deb")" = "guard_${v}_${a}.deb" ]
	check "Maintainer: the placeholder, marked as one, at a reserved domain no mail reaches: $m" placeholder "$m"
	check "Depends: libc6, systemd, procps and apt among them: $d" depends_ok "$d"
	check "Description: a synopsis and a long description, which says systemd must be the running init" sh -c 'dpkg-deb --field "$1" Description > "$2" && [ "$(wc -l < "$2")" -gt 3 ] && grep -q "systemd the running init" "$2"' sh "$deb" "$tmp/description"
	paths=$(printf '%s\n' "$contents" | awk '{print $6}' | LC_ALL=C sort)
	if [ "$paths" = "$WANT_PATHS" ]; then
		pass "it holds exactly the programs, the setup script and the docs"
	else
		fail "its paths are not the ones expected: $(printf '%s\n' "$paths" | tr '\n' ' ')"
	fi
	if [ -n "$epoch" ]; then
		eb_want=$(TZ=UTC date -d "@$epoch" '+%Y-%m-%d %H:%M')
		eb_bad=$(entries_bad "$eb_want")
	else
		eb_bad="the build's record gives no source_date_epoch"
	fi
	if [ -z "$eb_bad" ]; then
		pass "every file and folder root's, the programs and the setup script 755, the docs 644, each at the build's time, $eb_want"
	else
		fail "owners, modes or times: $eb_bad"
	fi
	if dpkg-deb -x "$deb" "$tmp/x" && dpkg-deb -e "$deb" "$tmp/c"; then
		pass "dpkg-deb unpacks its files and its control files"
	else
		fail "dpkg-deb could not unpack it"
	fi
	check "the build's record names this package and its SHA-256" sh -c '[ "$(sed -n "s/^package //p" "$1")" = "$(basename "$2")" ] && [ "$(sed -n "s/^sha256 //p" "$1")" = "$(sha256sum < "$2" | cut -d" " -f1)" ]' sh "$build" "$deb"
	check "guardd-linux is the build cargo named at $target/release, by the record's digest" program_ok "$build" guardd-linux "$target" "$tmp/x/usr/lib/guard/guardd-linux"
	check "guard-session is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard-session "$target" "$tmp/x/usr/lib/guard/guard-session"
	check "guard is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard "$target" "$tmp/x/usr/lib/guard/guard"
	check "guard-ssh-agent is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard-ssh-agent "$target" "$tmp/x/usr/lib/guard/guard-ssh-agent"
	check "guard-bus-proxy is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard-bus-proxy "$target" "$tmp/x/usr/lib/guard/guard-bus-proxy"
	check "guard-dns is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard-dns "$target" "$tmp/x/usr/lib/guard/guard-dns"
	# Written to fail against the package built before the analyser was added:
	# it holds no guard-analyse, so the record names none and the file is not
	# there; and no unit, so no line that narrows it.
	check "guard-analyse is the build cargo named at $target/release, by the record's digest" program_ok "$build" guard-analyse "$target" "$tmp/x/usr/lib/guard/guard-analyse"
	check "guard-analyse.service is the tree's packaging/linux/guard-analyse.service" same "$tmp/x/usr/lib/guard/guard-analyse.service" "$SRC/packaging/linux/guard-analyse.service"
	check "the packaged unit holds every line that narrows the analyser: its sandbox, its ceilings and loopback alone" unit_holds "$tmp/x/usr/lib/guard/guard-analyse.service"
	check "the packaged unit's first line is the mark guard-setup.sh's uninstall knows its own units by" unit_marked "$tmp/x/usr/lib/guard/guard-analyse.service"
	check "git-credential-guard is the build cargo named at $target/release, by the record's digest" program_ok "$build" git-credential-guard "$target" "$tmp/x/usr/lib/guard/git-credential-guard"
	check "guard-setup.sh is the tree's packaging/linux/guard-setup.sh" same "$tmp/x/usr/lib/guard/guard-setup.sh" "$SRC/packaging/linux/guard-setup.sh"
	check "README.Debian and copyright are the tree's" sh -c 'cmp -s "$1/README.Debian" "$2/README.Debian" && cmp -s "$1/copyright" "$2/copyright"' sh "$tmp/x/usr/share/doc/guard" "$SRC/packaging/linux/deb"
	check "the security model, the changelog and the third-party notices are the tree's, compressed" sh -c 'gzip -d -c "$1/THIRD-PARTY-NOTICES.gz" | cmp -s - "$2/THIRD-PARTY-NOTICES" && gzip -d -c "$1/security-model.md.gz" | cmp -s - "$2/docs/security-model.md" && gzip -d -c "$1/CHANGELOG.md.gz" | cmp -s - "$2/CHANGELOG.md"' sh "$tmp/x/usr/share/doc/guard" "$SRC"
	check "the Debian changelog names guard $v, noble, the maintainer and the build's time" changelog_ok "$tmp/x/usr/share/doc/guard/changelog.gz" "$v" "$m" "${epoch:-0}"
	check "lintian's overrides are the tree's packaging/linux/deb/lintian-overrides" same "$tmp/x/usr/share/lintian/overrides/guard" "$SRC/packaging/linux/deb/lintian-overrides"
	check "every program is stripped: no symbol table in any" stripped_ok "$tmp/x/usr/lib/guard"
	check "its md5sums lists every file it holds, and each sum is the file's" md5sums_ok "$tmp/c" "$tmp/x"
	for ms in postinst prerm postrm; do
		if same "$tmp/c/$ms" "$SRC/packaging/linux/deb/$ms" && [ -x "$tmp/c/$ms" ] && sh -n "$tmp/c/$ms"; then
			pass "its $ms is the tree's, executable, and its shell syntax good"
		else
			fail "its $ms is not the tree's, not executable, or not good shell"
		fi
	done
	check "no other maintainer script: no preinst, no config" sh -c '[ ! -e "$1/preinst" ] && [ ! -e "$1/config" ]' sh "$tmp/c"
	ip_madison=$(apt-cache madison guard 2> /dev/null)
	if [ -z "$ip_madison" ]; then
		pass "apt's lists know no other package named guard, as of their last update"
	else
		fail "apt's lists know another package named guard, which could replace this one: $ip_madison"
	fi
	if [ -n "$again" ]; then
		if [ -f "$again" ] && [ "$(sha "$again")" = "$(sha "$deb")" ]; then
			pass "reproducible: a second build of the tree, from another target folder, has the same SHA-256, $(sha "$deb")"
		else
			fail "not reproducible: $deb is $(sha "$deb"), the second build $again is $(sha "$again" 2> /dev/null)"
		fi
	fi
	if command -v lintian > /dev/null; then
		echo "== lintian $deb"
		lintian "$deb" > "$tmp/lintian.txt" 2>&1
		li_rc=$?
		echo "lintian exit $li_rc"
		cat "$tmp/lintian.txt"
		for li_tag in $ACCEPTED_LINTIAN; do
			! grep -q "^E: [^ ]*: $li_tag" "$tmp/lintian.txt" || echo "note: lintian's error $li_tag is accepted"
		done
		li_bad=$(lintian_wrong "$li_rc" "$tmp/lintian.txt" | tr '\n' ' ')
		if [ -z "$li_bad" ]; then
			pass "lintian: no error but those accepted"
		else
			fail "lintian: $li_bad"
		fi
	else
		echo "note: lintian is not installed, so it was not run; it was not downloaded"
	fi
}

# ---- life --------------------------------------------------------------

# What the package or the setup script could change, as one record: the
# settings --bind-tools changes, then a line ---, then what is installed.
state() {
	echo "apport.service: $(systemctl is-enabled apport.service 2>&1), $(systemctl is-active apport.service 2>&1)"
	for st_k in kernel/core_pattern fs/suid_dumpable kernel/core_pipe_limit kernel/yama/ptrace_scope; do
		echo "$st_k: $(cat "/proc/sys/$st_k" 2>&1)"
	done
	echo ---
	if dpkg_known; then echo "dpkg: $(dpkg_status)"; else echo "dpkg: guard not installed"; fi
	echo "$UNIT: $(systemctl is-active "$UNIT" 2>&1)"
	for st_d in /etc/systemd/system /etc/systemd/system/multi-user.target.wants /etc/systemd/user /etc/apt/apt.conf.d /etc/sysctl.d /etc/polkit-1/rules.d /opt /usr/local/bin; do
		echo "$st_d: $(ls -A "$st_d" 2>&1 | tr '\n' ' ')"
	done
	for st_p in /etc/guard-linux /opt/guard /usr/lib/guard /usr/share/doc/guard /var/lib/guard /var/lib/dpkg/info/guard.list; do
		[ ! -e "$st_p" ] || echo "here: $st_p"
	done
	find /run -maxdepth 1 -name 'guard-setup.*' 2> /dev/null | sed 's/^/here: /'
	pgrep -x guardd-linux > /dev/null && echo "runs: guardd-linux"
	return 0
}
settings() { state | sed '/^---$/q'; }
# same_settings FILE: the settings now are the ones in FILE, a state.
same_settings() { settings | cmp -s - "$tmp/settings-$1.txt"; }
keep_settings() { sed '/^---$/q' "$tmp/before.txt" > "$tmp/settings-$1.txt"; }
# same_settings_but_dumps FILE: as same_settings, but for fs.suid_dumpable,
# which the git helper, on by default, sets to 0.
same_settings_but_dumps() {
	settings | grep -v '^fs/suid_dumpable: ' > "$tmp/settings-now.txt"
	grep -v '^fs/suid_dumpable: ' "$tmp/settings-$1.txt" | cmp -s - "$tmp/settings-now.txt"
}

journal_now() {
	jn_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$jn_inv" 2> /dev/null
}
journal_has() { journal_now | grep -q -F -- "$1"; }
# logged TEXT DESCRIPTION: guardd-linux's current run logged TEXT, waited for.
logged() {
	if journal_wait journal_has "$1"; then
		pass "logged: $2"
	else
		fail "not logged: $2: $1"
	fi
}
# apt_local LOG NAME: apt install ./NAME, run in the root-owned folder the
# packages were copied into, as the package is meant to be installed; its
# output kept in LOG and shown.
apt_local() {
	(cd "$pkgs" && DEBIAN_FRONTEND=noninteractive apt -o DPkg::Lock::Timeout=120 install -y "./$2") > "$1" 2>&1
	al_rc=$?
	cat "$1"
	return $al_rc
}
# ran_saying RC LOG TEXT: RC is 0 and LOG says TEXT.
ran_saying() { [ "$1" = 0 ] && grep -q -F -- "$3" "$2"; }
# ends_saying LOG AFTER TEXT ...: each TEXT is in LOG after the first line that
# holds AFTER.
ends_saying() {
	es_log=$1
	es_after=$2
	shift 2
	for es_t in "$@"; do
		sed "1,/$es_after/d" "$es_log" | grep -q -F -- "$es_t" || {
			echo "deb-check: not said after \"$es_after\": $es_t"
			return 1
		}
	done
}
# only_local LOG PLAN: apt's plan was PLAN, so it touched no other package,
# and it fetched nothing over the network.
only_local() { grep -q -F -- "$2" "$1" && ! grep -E -q '^Get:[0-9]+ [a-z]+://' "$1"; }
main_pid() { systemctl show -p MainPID --value "$UNIT"; }
same_pid() { [ -n "$1" ] && [ "$1" != 0 ] && [ "$1" = "$2" ]; }
new_pid() { [ -n "$2" ] && [ "$2" != 0 ] && [ "$1" != "$2" ]; }
apt_run() { DEBIAN_FRONTEND=noninteractive apt -o DPkg::Lock::Timeout=120 "$@"; }
dpkg_status() { dpkg-query -W -f='${Status} ${Version}' guard 2> /dev/null; }
# Whether dpkg knows the package as anything but not installed.
dpkg_known() {
	case $(dpkg_status) in "" | *" not-installed"*) return 1 ;; esac
	return 0
}
installed_as() { [ "$(dpkg_status)" = "install ok installed $1" ]; }
removed_kept() { case $(dpkg_status) in "deinstall ok config-files"*) return 0 ;; esac; return 1; }
purged() { [ "$1" = 0 ] && ! dpkg_known && [ ! -e /var/lib/dpkg/info/guard.list ] && [ ! -e /var/lib/dpkg/info/guard.postrm ]; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
# files_now: every file and folder where Guard keeps anything, or looks, each
# file with its times, but for the logs guardd-linux writes as it runs.
files_now() {
	find /etc /opt /usr/lib/guard /usr/local /var/lib/guard /var/lib/guard-linux -xdev \
		\( -name 'decisions.jsonl*' -o -path /var/lib/guard-linux/analyse \) -prune \
		-o -type f -printf '%p %s %m %U %G %T@ %C@\n' -o -printf '%p %y %m %U %G %l\n' 2> /dev/null | LC_ALL=C sort
	find /run /tmp -maxdepth 1 \( -name 'guard*' -o -user nobody \) -printf '%p\n' 2> /dev/null | LC_ALL=C sort
}
# check_changes_nothing LOG SCRIPT: SCRIPT check, by an account that is not
# root, exits 0 with its words in LOG, and no file is made, changed or removed.
check_changes_nothing() {
	files_now > "$tmp/files-before.txt"
	runuser -u nobody -- sh "$2" check > "$1" 2>&1
	cn_rc=$?
	files_now > "$tmp/files-after.txt"
	cat "$1"
	[ "$cn_rc" = 0 ] && [ "$(wc -l < "$tmp/files-before.txt")" -gt 100 ] && diff "$tmp/files-before.txt" "$tmp/files-after.txt"
}
# hook_rows AWK: the package's own hook_state, with AWK for its awk, answers
# each row of hook-cases.tsv as it says, in a UTF-8 locale.
hook_rows() (
	hr_awk=$1
	awk() { "$hr_awk" "$@"; }
	sed -n '/^hook_state() {$/,/^}$/p' /usr/lib/guard/guard-setup.sh > "$tmp/hook-state.sh"
	. "$tmp/hook-state.sh"
	LC_ALL=C.UTF-8
	export LC_ALL
	hr_n=0
	hr_wrong=0
	while IFS='	' read -r hr_agent hr_want hr_text; do
		case $hr_agent in '#'*) continue ;; esac
		hr_n=$((hr_n + 1))
		printf '%s\n' "$hr_text" | LC_ALL=C tr '|~' '\n\377' | LC_ALL=C sed 's#@#/opt/guard/bin/guard#g' > "$tmp/hook-row"
		hr_got=$(hook_state "$tmp/hook-row" "$hr_agent")
		[ "$hr_got" = "$hr_want" ] || {
			echo "deb-check: $hr_agent: want $hr_want, got $hr_got: $hr_text"
			hr_wrong=$((hr_wrong + 1))
		}
	done < "$SRC/packaging/hook-cases.tsv"
	echo "deb-check: $hr_n rows of hook-cases.tsv read with $hr_awk, $hr_wrong wrong"
	[ "$hr_n" -ge 66 ] && [ "$hr_wrong" = 0 ]
)
nothing_installed() {
	for ni_p in "$UNIT_FILE" /opt/guard /etc/guard-linux /usr/lib/guard /etc/apt/apt.conf.d/80guard-linux "$SYSCTL" \
		/usr/local/bin/guard /etc/systemd/user/guard-notify.service /etc/profile.d/guard-ssh-agent.sh /run/guard-linux-agent \
		/etc/claude-code/managed-settings.d/50-guard.json /etc/codex/requirements.toml \
		/etc/systemd/user/guard-bus-proxy.socket /etc/systemd/user/guard-bus-proxy.service /run/guard-linux-bus \
		/etc/systemd/system/guard-dns.service /run/guard "$ANALYSE_UNIT_FILE"; do
		absent "$ni_p" || return 1
	done
	! systemctl is-active --quiet "$UNIT" && ! pgrep -x guardd-linux > /dev/null
}
# The accounts there are, but the check's own, so that what an install makes
# and its uninstall removes is seen by what is left.
accounts() { getent passwd | cut -d: -f1 | grep -v -x "$ACCOUNT" | LC_ALL=C sort | tr '\n' ' '; }
# The analyser as an install by hand with --analyse on leaves it, and as an
# upgrade keeps it: recorded on, its program, unit and configuration there.
analyse_installed() {
	grep -q -x 'analyse=on' /etc/guard-linux/setup.conf && [ -x /opt/guard/bin/guard-analyse ] && [ -f "$ANALYSE_UNIT_FILE" ] && [ -f "$ANALYSE_CONF" ]
}
# Nothing of the analyser: no program, unit, configuration, findings or
# rotated findings, and its service neither enabled nor active.
analyse_absent() {
	for aa_p in /opt/guard/bin/guard-analyse "$ANALYSE_UNIT_FILE" "$ANALYSE_CONF" "$FINDINGS" "$FINDINGS.1" "$FINDINGS.2"; do
		absent "$aa_p" || return 1
	done
	! systemctl is-active --quiet "$ANALYSE_UNIT" && ! systemctl is-enabled --quiet "$ANALYSE_UNIT" 2> /dev/null && ! pgrep -x guard-analyse > /dev/null
}
# The configuration the install wrote: root's, mode 600, valid JSON, backend
# off with no model named, the decision log and the findings log by their
# Linux paths, and every detector in shadow.
analyse_conf_ok() {
	[ "$(stat -c '%U %a' "$ANALYSE_CONF")" = "root 600" ] || return 1
	python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))
want = {"version": 1, "backend": "off", "decisions": "/var/lib/guard-linux/decisions.jsonl", "findings": "/var/lib/guard-linux/analyse/findings.jsonl"}
sys.exit(0 if all(c.get(k) == v for k, v in want.items()) and len(c["detectors"]) == 12 and set(c["detectors"].values()) == {"shadow"} else 1)
' "$ANALYSE_CONF"
}
# A first install's: discovery told and every other detector in shadow, as
# recorded and as the analyser's configuration says.
discovery_told() {
	grep -q -x "analyse_detectors=discovery_burst=told" /etc/guard-linux/setup.conf && grep -q -x "log_level=sessions" /etc/guard-linux/setup.conf || return 1
	python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))
d = dict(c["detectors"])
sys.exit(0 if c.get("push") is True and len(d) == 12 and d.pop("discovery_burst") == "told" and set(d.values()) == {"shadow"} else 1)
' "$ANALYSE_CONF"
}
verify_quiet() { [ -z "$(dpkg --verify guard 2>&1)" ]; }
newest_kept() { grep -q -x bind_tools=yes /etc/guard-linux/setup.conf && installed_as "$1"; }
kept_unfinished() { removed_kept && [ -f "$RECORD" ] && [ -f /etc/guard-linux/restore ]; }
purged_all() { [ ! -e /etc/guard-linux ] && [ ! -e /var/lib/guard ] && purged 0; }
# The foothold switches as the package ships them: remote logins off and
# listeners' children told, in setup.conf and in the unit.
footholds_shipped() {
	grep -q -x 'remote=off' /etc/guard-linux/setup.conf && grep -q -x 'exposed=told' /etc/guard-linux/setup.conf \
		&& grep -q -e '--exposed-sessions told' "$UNIT_FILE" && ! grep -q -e '--remote-sessions' "$UNIT_FILE"
}
# The network layer as the package ships it, with no flag given: told, in
# setup.conf and in the unit, with guard-dns's account made and its service
# active.
network_shipped() {
	grep -q -x 'network=told' /etc/guard-linux/setup.conf && grep -q -e '--network told' "$UNIT_FILE" \
		&& getent passwd guard-dns > /dev/null && systemctl is-active --quiet guard-dns.service && systemctl is-enabled --quiet guard-dns.service
}
choice_is() {
	grep -q -x "bind_tools=$1" /etc/guard-linux/setup.conf 2> /dev/null || return 1
	if [ "$1" = yes ]; then grep -q -- --no-session-cores "$UNIT_FILE"; else ! grep -q -- --no-session-cores "$UNIT_FILE"; fi
}
service_on() { systemctl is-active --quiet "$UNIT" && systemctl is-enabled --quiet "$UNIT"; }

# The account, with no home made by useradd: its home is made here and
# known by its inode, and only the files put in it are removed, by name, with
# no recursive removal.
HOME_DIRS="$H/.local/share/claude/versions $H/.local/share/claude $H/.local/share $H/.local $H/.aws $H"
HOME_FILES="$AGENT $H/.git-credentials $H/.aws/credentials"
home_inode=""
make_account() {
	useradd -M -d "$H" -s /bin/sh "$ACCOUNT" || return 1
	install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0755 "$H" || return 1
	home_inode=$(stat -c %i "$H")
	for ma_d in "$H/.aws" "$H/.local" "$H/.local/share" "$H/.local/share/claude" "$H/.local/share/claude/versions"; do
		install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0755 "$ma_d" || return 1
	done
	install -o "$ACCOUNT" -g "$ACCOUNT" -m 0755 /bin/dash "$AGENT" || return 1
	printf '%s\n' "$GIT_DECOY" > "$H/.git-credentials" || return 1
	printf '%s\n' "$AWS_DECOY" > "$H/.aws/credentials" || return 1
	chown "$ACCOUNT:$ACCOUNT" "$H/.git-credentials" "$H/.aws/credentials" || return 1
	chmod 0600 "$H/.git-credentials" "$H/.aws/credentials"
}
remove_account() {
	id "$ACCOUNT" > /dev/null 2>&1 || return 0
	if [ -n "$home_inode" ] && [ -d "$H" ] && [ ! -L "$H" ] && [ "$(stat -c '%i %U' "$H")" = "$home_inode $ACCOUNT" ]; then
		for ra_f in $HOME_FILES; do
			[ ! -f "$ra_f" ] || [ -L "$ra_f" ] || rm -f -- "$ra_f"
		done
		for ra_d in $HOME_DIRS; do
			[ ! -d "$ra_d" ] || [ -L "$ra_d" ] || rmdir -- "$ra_d" 2> /dev/null || echo "cleanup: kept $ra_d, which holds what the check did not put there: $(ls -A "$ra_d" | tr '\n' ' ')"
		done
	elif [ -e "$H" ]; then
		echo "cleanup: kept $H, which is not the home this check made"
	fi
	if [ -f "/var/mail/$ACCOUNT" ] && [ ! -L "/var/mail/$ACCOUNT" ] && [ "$(stat -c %U "/var/mail/$ACCOUNT")" = "$ACCOUNT" ]; then
		rm -f -- "/var/mail/$ACCOUNT"
	fi
	userdel "$ACCOUNT" && echo "cleanup: removed the account $ACCOUNT"
}

# What root changed in the scenario where the uninstall cannot finish,
# removed by hand as root would, once the package is gone.
CHANGED_LINE="# changed by root, so no longer guard-setup's"
# What root adds at the end of the hook's file and of secret-items.
ADDED_LINE="# added by root, for this check"
remove_kept() {
	if [ -f "$UNIT_FILE" ]; then
		systemctl disable --now "$UNIT" > /dev/null 2>&1
		rm -f -- "$UNIT_FILE"
		systemctl daemon-reload
		systemctl reset-failed "$UNIT" 2> /dev/null
		echo "by hand: stopped, disabled and removed the kept $UNIT_FILE"
		# What the kept daemon made in /run while it ran, now it has stopped:
		# the report socket's folder with the blocks kept beside it, and the
		# SSH agent's, polkit's and the bus proxy's answer sockets' folders;
		# each file by name, no link followed, and each folder only once
		# empty.
		for rk_f in /run/guard/guardd.sock /run/guard/dns.sock /run/guard/blocks.jsonl /run/guard/blocks.jsonl.1 /run/guard/logins-told /run/guard/logins-told.new \
			/run/guard-linux-agent/ask.sock /run/guard-linux-polkit/polkit.sock /run/guard-linux-bus/ask.sock; do
			{ [ -S "$rk_f" ] || [ -f "$rk_f" ]; } && [ ! -L "$rk_f" ] && rm -f -- "$rk_f"
		done
		# And its decision log with its rotated files, its record of held
		# files (R-013), and their folder once empty, which the package's
		# install made here.
		for rk_f in /var/lib/guard-linux/decisions.jsonl /var/lib/guard-linux/decisions.jsonl.1 /var/lib/guard-linux/decisions.jsonl.2 \
			/var/lib/guard-linux/decisions.jsonl.3 /var/lib/guard-linux/decisions.jsonl.4 /var/lib/guard-linux/decisions.jsonl.5 \
			/var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed; do
			[ -f "$rk_f" ] && [ ! -L "$rk_f" ] && rm -f -- "$rk_f"
		done
		for rk_d in /run/guard /run/guard-linux-agent /run/guard-linux-polkit /run/guard-linux-bus /var/lib/guard-linux; do
			if [ -d "$rk_d" ] && [ ! -L "$rk_d" ] && rmdir -- "$rk_d" 2> /dev/null; then
				echo "by hand: removed $rk_d, which the kept daemon made"
			fi
		done
	fi
	if [ -f /opt/guard/bin/guardd-linux ] && [ ! -e /opt/guard/bin/guard-setup ]; then
		rm -f /opt/guard/bin/guardd-linux
		rmdir /opt/guard/bin /opt/guard 2> /dev/null
		echo "by hand: removed the kept /opt/guard/bin/guardd-linux"
	fi
	if [ -f "$SYSCTL" ] && head -n 1 "$SYSCTL" | grep -q -x -F -- "$CHANGED_LINE"; then
		rm -f -- "$SYSCTL"
		echo "by hand: removed the kept $SYSCTL"
	fi
	for rk_f in /etc/guard-linux/secret-items /etc/codex/requirements.toml; do
		if [ -f "$rk_f" ] && [ ! -L "$rk_f" ] && tail -n 1 "$rk_f" | grep -q -x -F -- "$ADDED_LINE"; then
			rm -f -- "$rk_f"
			rmdir -- "${rk_f%/*}" 2> /dev/null
			echo "by hand: removed the kept $rk_f"
		fi
	done
}

hand=""
# Whatever happened, the account goes, and what a case that failed left is
# removed, each said.
cleanup_life() {
	remove_account
	if dpkg_known; then
		echo "cleanup: the package is still known to dpkg, as $(dpkg_status); purging it"
		apt_run purge -y guard
	fi
	if [ -f /opt/guard/bin/guard-setup ]; then
		echo "cleanup: an install of Guard is still here; uninstalling it"
		sh /opt/guard/bin/guard-setup uninstall
	fi
	remove_kept
	if [ -n "$hand" ] && [ -d "$hand" ]; then
		rm -f -- "$hand/guardd-linux" "$hand/guard" "$hand/guard-ssh-agent" "$hand/guard-bus-proxy" "$hand/guard-dns" "$hand/git-credential-guard" "$hand/guard-setup.sh"
		rmdir -- "$hand"
	fi
	cleanup_tmp
}

# apport_takes_dumps PATTERN: whether --bind-tools can bind a tool where the
# kernel's core_pattern is PATTERN; says why where it cannot.
apport_takes_dumps() {
	case $1 in
	'|/usr/share/apport/apport'*) ;;
	'|'*)
		echo "deb-check: core dumps are piped to $(printf '%s\n' "$1" | cut -d' ' -f1), not to apport, so --bind-tools would bind no tool and its cases could not pass; install apport, as Ubuntu does, first; nothing done"
		return 1
		;;
	esac
}

do_life() {
	deb=$1
	newer=$2
	[ "$(id -u)" = 0 ] || {
		echo "deb-check: life runs as root"
		exit 2
	}
	for lf_f in "$deb" "$newer"; do
		[ -f "$lf_f" ] || {
			echo "deb-check: there is no package at $lf_f"
			exit 2
		}
	done
	if dpkg_known || [ -e /opt/guard ] || [ -e /etc/guard-linux ] || [ -e "$UNIT_FILE" ] || [ -e /var/lib/guard ] || [ -e "$SYSCTL" ] ||
		id "$ACCOUNT" > /dev/null 2>&1 || [ -e "$H" ] || [ -L "$H" ] || [ -e "/var/mail/$ACCOUNT" ] || [ -L "/var/mail/$ACCOUNT" ]; then
		echo "deb-check: Guard, its package, its record, the account $ACCOUNT, its home or its mail is here already; remove it first; nothing done"
		exit 2
	fi
	command -v git > /dev/null || {
		echo "deb-check: git is not installed, and the cases need Ubuntu's git"
		exit 2
	}
	apport_takes_dumps "$(cat /proc/sys/kernel/core_pattern)" || exit 2
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/deb-check.XXXXXX") || exit 2
	trap cleanup_life EXIT
	trap 'exit 130' INT TERM HUP
	# Root installs only what is in a folder of root's, which no other account
	# can change once the packages are copied in; apt's
	# own account reads it.
	chmod 0755 "$tmp"
	pkgs=$tmp/packages
	install -d -m 0755 "$pkgs"
	deb_name=$(basename "$deb")
	newer_name=$(basename "$newer")
	install -m 0644 "$deb" "$pkgs/$deb_name"
	install -m 0644 "$newer" "$pkgs/$newer_name"
	deb_version=$(dpkg-deb --field "$pkgs/$deb_name" Version)
	newer_version=$(dpkg-deb --field "$pkgs/$newer_name" Version)
	# A copy of NEWER whose guardd-linux has one byte after its end: the same
	# program, another file, so that its upgrade restarts the daemon.
	newest_version=$newer_version+changed
	newest_name=guard_${newest_version}_$(dpkg --print-architecture).deb
	dpkg-deb -R "$pkgs/$newer_name" "$tmp/newest"
	printf 'x' >> "$tmp/newest/usr/lib/guard/guardd-linux"
	sed -i "s/^Version: .*/Version: $newest_version/" "$tmp/newest/DEBIAN/control"
	(cd "$tmp/newest" && find usr -type f | LC_ALL=C sort | while IFS= read -r nf; do md5sum -- "$nf"; done) > "$tmp/newest/DEBIAN/md5sums"
	dpkg-deb --root-owner-group --build "$tmp/newest" "$pkgs/$newest_name" > /dev/null
	state > "$tmp/before.txt"
	accounts_before=$(accounts)
	keep_settings before
	echo "== the machine before, as recorded"
	cat "$tmp/before.txt"

	echo "== guard-setup check with no root, before Guard is here"
	install -m 0644 "$SRC/packaging/linux/guard-setup.sh" "$pkgs/guard-setup.sh"
	check "check, by an account that is not root on a machine without Guard, exits 0 and changes no file" check_changes_nothing "$tmp/check-clean.log" "$pkgs/guard-setup.sh"
	check "and says that Guard can be installed, and that Guard's SSH agent can be made" sh -c 'grep -q "^Guard can be installed here" "$1" && grep -q -x -F "  yes   what Guard'"'"'s SSH agent needs" "$1"' sh "$tmp/check-clean.log"

	echo "== apt install ./$deb_name"
	apt_local "$tmp/install.log" "$deb_name"
	ai_rc=$?
	if ran_saying "$ai_rc" "$tmp/install.log" "guard-setup: installed"; then
		pass "apt install ./$deb_name: exit 0, the setup script's install run by postinst"
	else
		fail "apt install ./$deb_name: exit $ai_rc, want \"guard-setup: installed\""
		echo "deb-check: the package did not install, so no case after it is run"
		return
	fi
	check "apt's plan installed guard alone, from the local file, fetching nothing over the network" only_local "$tmp/install.log" "0 upgraded, 1 newly installed, 0 to remove"
	check "it ends by saying that Guard is on, and names three commands" ends_saying "$tmp/install.log" "guard-setup: installed" "Guard is on, and starts with this machine." "  guard status " "  guard log " "  guard pause 15m "
	check "and this machine lacks nothing guardd-linux needs, by guard-setup check with no root, which changes no file" check_changes_nothing "$tmp/check-installed.log" /opt/guard/bin/guard-setup
	check "it names the copy that root may run to look where only root can" grep -q -F "sudo sh /opt/guard/bin/guard-setup check looks there too" "$tmp/check-installed.log"
	says "  yes   nothing of another's where Guard is kept" "and that copy, run by root, looks everywhere" sh /opt/guard/bin/guard-setup check
	check "Ubuntu's own mawk is here, which is awk where no other is installed" [ -x /usr/bin/mawk ]
	check "with it, the setup script reads each row of hook-cases.tsv as the row says" hook_rows /usr/bin/mawk
	own_awk=$(readlink -f "$(command -v awk)")
	check "and with the awk this machine runs, $own_awk" hook_rows "$own_awk"
	check "dpkg: installed, $deb_version" installed_as "$deb_version"
	check "dpkg --verify guard finds every file as its md5sums records it" verify_quiet
	check "the package's own record says it made the install" [ -f "$RECORD" ]
	check "$UNIT active and enabled" service_on
	check "installed without --bind-tools: setup.conf says no, and the unit gives no --no-session-cores" choice_is no
	check "the foothold switches as shipped: remote logins off, listeners' children told" footholds_shipped
	check "the network layer as shipped: told, guard-dns's account made and its service active and enabled" network_shipped
	check "no setting --bind-tools changes was changed but fs.suid_dumpable, which the git helper sets" same_settings_but_dumps before
	check "fs.suid_dumpable is 0, as the git helper sets it" sh -c '[ "$(cat /proc/sys/fs/suid_dumpable)" = 0 ]'
	check "/opt/guard/bin holds the package's guardd-linux and setup script" sh -c 'cmp -s /opt/guard/bin/guardd-linux /usr/lib/guard/guardd-linux && cmp -s /opt/guard/bin/guard-setup /usr/lib/guard/guard-setup.sh'
	check "/opt/guard/bin holds the package's guard, and /usr/local/bin/guard links to it" sh -c 'cmp -s /opt/guard/bin/guard /usr/lib/guard/guard && [ "$(readlink /usr/local/bin/guard)" = /opt/guard/bin/guard ]'
	check "/opt/guard/bin holds the package's guard-ssh-agent" cmp -s /opt/guard/bin/guard-ssh-agent /usr/lib/guard/guard-ssh-agent
	check "/opt/guard/bin holds the package's guard-bus-proxy, and its socket unit is enabled for every account" sh -c 'cmp -s /opt/guard/bin/guard-bus-proxy /usr/lib/guard/guard-bus-proxy && [ -L /etc/systemd/user/sockets.target.wants/guard-bus-proxy.socket ]'
	check "/opt/guard/bin holds the package's git-credential-guard, root's, set-group-ID to guard-git-helper" sh -c 'cmp -s /opt/guard/bin/git-credential-guard /usr/lib/guard/git-credential-guard && [ "$(stat -c "%U %G %a" /opt/guard/bin/git-credential-guard)" = "root guard-git-helper 2755" ]'
	# Written to fail against the build before, whose first install left the
	# analyser off.
	check "the analyser is on as the package ships it: setup.conf records analyse=on" grep -q -x "analyse=on" /etc/guard-linux/setup.conf
	check "the package holds the analyser's program and unit in /usr/lib/guard" sh -c 'cmp -s /usr/lib/guard/guard-analyse.service "$1/packaging/linux/guard-analyse.service" && [ -x /usr/lib/guard/guard-analyse ]' sh "$SRC"
	check "and installs both, with its configuration" analyse_installed
	check "it tells discovery_burst alone, in its configuration too, and the decision log is at sessions" discovery_told

	echo "== status"
	says "Guard is installed for this developer's machine, --bind-tools no" "status says Guard is installed, without --bind-tools" /opt/guard/bin/guard-setup status
	says "$UNIT: active, enabled" "status says the service is active and enabled" /opt/guard/bin/guard-setup status
	says "the network layer: told" "status says the network layer is told" /opt/guard/bin/guard-setup status

	echo "== a stand-in agent's session, and the developer"
	make_account || fail "cannot make the account $ACCOUNT and its home"
	refused "the stand-in agent's cat of ~/.git-credentials" "cat: $H/.git-credentials: Operation not permitted" "$GIT_SECRET" $AS "$AGENT" -c "cat $H/.git-credentials"
	refused "the stand-in agent's cat of ~/.aws/credentials" "cat: $H/.aws/credentials: Operation not permitted" "$AWS_DECOY" $AS "$AGENT" -c "cat $H/.aws/credentials"
	refused "the stand-in agent's git reading ~/.git-credentials, no tool bound without --bind-tools" "fatal: unable to open $H/.git-credentials: Operation not permitted" "$GIT_SECRET" $AS "$AGENT" -c "$GIT_GET"
	logged "/usr/bin/git is not bound for R-004: Yama's ptrace_scope" "the daemon says why git is not bound"
	prints "$GIT_DECOY" "the developer's own cat reads ~/.git-credentials" $AS cat "$H/.git-credentials"
	prints "$GIT_SAID" "the developer's own git reads it" $AS sh -c "$GIT_GET"

	echo "== --bind-tools, given by hand with the package's setup script"
	says "guard-setup: a recorded tool can bind now" "install --programs /usr/lib/guard --bind-tools: exit 0, a tool can bind" \
		sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --bind-tools
	check "it keeps what it is not given: the analyser telling discovery alone, and the decision log's level" discovery_told
	prints "$GIT_SAID" "the session's git, started now, is bound and reads the stand-in" $AS "$AGENT" -c "$GIT_GET"
	refused "the session's cat is still refused it" "cat: $H/.git-credentials: Operation not permitted" "$GIT_SECRET" $AS "$AGENT" -c "cat $H/.git-credentials"

	echo "== the analyser, turned off and on by an install, which keeps --bind-tools"
	says "Kept from before, and not the usual setting: --bind-tools" "install --analyse off: exit 0, and it says that it keeps --bind-tools" \
		sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --analyse off
	check "setup.conf still says yes, and the unit still gives --no-session-cores" choice_is yes
	says "guard-setup: a recorded tool can bind now" "install --analyse on, over the analyser off: exit 0, a tool can still bind" \
		sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --analyse on
	# Written to fail against the build before: its setup script knew no
	# --analyse, so the install above would have refused it, and each case
	# below would find nothing in place.
	check "the analyser is in place: recorded on, its program in /opt/guard/bin, its unit and its configuration" analyse_installed
	check "its unit is the package's, byte for byte" cmp -s "$ANALYSE_UNIT_FILE" /usr/lib/guard/guard-analyse.service
	check "its installed unit holds every line that narrows it" unit_holds "$ANALYSE_UNIT_FILE"
	check "systemd reads its sandbox: NoNewPrivileges yes and ProtectSystem strict" sh -c '[ "$(systemctl show -p NoNewPrivileges --value "$1")" = yes ] && [ "$(systemctl show -p ProtectSystem --value "$1")" = strict ]' sh "$ANALYSE_UNIT"
	check "its program is the package's" cmp -s /opt/guard/bin/guard-analyse /usr/lib/guard/guard-analyse
	check "its configuration is root's, mode 600, valid JSON naming the Linux logs, with backend off and every detector in shadow" analyse_conf_ok
	check "its findings file is root's alone, mode 600, in the analyser's own folder inside the decision log's" sh -c '[ "$(stat -c "%U %a" "$1")" = "root 600" ]' sh "$FINDINGS"
	check "its service is enabled" systemctl is-enabled --quiet "$ANALYSE_UNIT"
	says "analyser: on, $ANALYSE_UNIT active;" "status says the analyser is on and its service active" /opt/guard/bin/guard-setup status
	says "analyser: asks no model" "status says no model is asked" /opt/guard/bin/guard-setup status
	refused "an upgrade refuses --analyse, which only install changes" "upgrade keeps the recorded choices" "$GIT_SECRET" sh /usr/lib/guard/guard-setup.sh upgrade --programs /usr/lib/guard --analyse off
	check "the refused upgrade changed nothing: the analyser is still recorded on and in place" analyse_installed
	# A stand-in rotated findings file, as the analyser leaves one at 2 MiB,
	# which uninstall must remove with the rest.
	check "a stand-in rotated findings file, root's, mode 600, is made for the uninstall to remove" sh -c '(umask 077 && printf "%s\n" "{}" > "$1.1")' sh "$FINDINGS"

	echo "== an upgrade to $newer_name"
	pid_before=$(main_pid)
	apt_local "$tmp/upgrade.log" "$newer_name"
	au_rc=$?
	if ran_saying "$au_rc" "$tmp/upgrade.log" "guard-setup: upgraded"; then
		pass "apt install ./$newer_name: exit 0, the setup script's upgrade run by postinst"
	else
		fail "apt install ./$newer_name: exit $au_rc, want \"guard-setup: upgraded\""
		echo "deb-check: the upgrade failed, so no case after it is run"
		return
	fi
	check "apt's plan upgraded guard alone, from the local file, fetching nothing over the network" only_local "$tmp/upgrade.log" "1 upgraded, 0 newly installed, 0 to remove"
	check "it ends by saying what changed, and that no setting did" ends_saying "$tmp/upgrade.log" "guard-setup: upgraded" "What changed:" "  - no setting: each is as you had it"
	check "dpkg: installed, $newer_version" installed_as "$newer_version"
	check "the choice kept: setup.conf says yes, and the unit gives --no-session-cores" choice_is yes
	# Written to fail against a setup script whose upgrade reads no analyser
	# choice: it would write the default, off, and remove the analyser.
	check "the analyser kept by the upgrade: still recorded on, its program, unit and configuration in place" analyse_installed
	check "the analyser's findings file and its stand-in rotated file kept by the upgrade" sh -c '[ -f "$1" ] && [ -f "$1.1" ]' sh "$FINDINGS"
	pid_after=$(main_pid)
	check "guardd-linux ran on through the upgrade, its programs unchanged: pid $pid_before, then $pid_after" same_pid "$pid_before" "$pid_after"
	prints "$GIT_SAID" "after the upgrade the session's git is still bound" $AS "$AGENT" -c "$GIT_GET"

	echo "== an upgrade to $newest_name, whose guardd-linux differs"
	apt_local "$tmp/upgrade2.log" "$newest_name"
	au_rc=$?
	if ran_saying "$au_rc" "$tmp/upgrade2.log" "guard-setup: upgraded"; then
		pass "apt install ./$newest_name: exit 0, the setup script's upgrade run by postinst"
	else
		fail "apt install ./$newest_name: exit $au_rc, want \"guard-setup: upgraded\""
		echo "deb-check: the upgrade failed, so no case after it is run"
		return
	fi
	pid_newest=$(main_pid)
	check "dpkg: installed, $newest_version, the choice still yes" newest_kept "$newest_version"
	check "it names guardd-linux among the programs replaced, and says that exceptions ended" ends_saying "$tmp/upgrade2.log" "guard-setup: upgraded" "  - programs replaced: guardd-linux" "each exception given with guard allow has ended"
	check "guardd-linux restarted for its new program: pid $pid_after, then $pid_newest, running the new file" sh -c '[ "$1" != "$2" ] && [ -n "$2" ] && [ "$2" != 0 ] && cmp -s /opt/guard/bin/guardd-linux /usr/lib/guard/guardd-linux' sh "$pid_after" "$pid_newest"
	prints "$GIT_SAID" "after the restart a session's git started now is bound" $AS "$AGENT" -c "$GIT_GET"

	echo "== apt remove guard"
	apt_run remove -y guard > "$tmp/remove.log" 2>&1
	ar_rc=$?
	cat "$tmp/remove.log"
	check "apt remove guard: exit $ar_rc, the setup script's uninstall leaving nothing" ran_saying "$ar_rc" "$tmp/remove.log" "guard-setup: left: none"
	# apt ends each line of a maintainer script's it shows with CR LF.
	check "prerm says the uninstall's left line again, after the uninstall's own lines: none" sh -c 'tr -d "\r" < "$1" | grep -q -x -F "guard prerm: the uninstall left: none"' sh "$tmp/remove.log"
	check "the uninstall says that Guard is off" ends_saying "$tmp/remove.log" "guard-setup: " "Guard is off this machine: it refuses nothing any more"
	check "dpkg: removed, its record kept for the purge: $(dpkg_status)" removed_kept
	check "the package's own record went with a clean uninstall" absent "$RECORD"
	check "nothing of Guard installed or running: no unit, no /opt/guard, /etc/guard-linux or /usr/lib/guard, no apt hook or sysctl file, no /usr/local/bin/guard, no notifier's unit, and no SSH agent's start file or answer socket" nothing_installed
	check "every setting --bind-tools changed is as it was before the package" same_settings before
	# Written to fail against a setup script whose uninstall knew nothing of
	# the analyser: its unit, configuration, program, findings and rotated
	# findings would stay, and the unit with them.
	check "the analyser's program, unit, configuration, findings and rotated findings are gone, its service neither enabled nor active nor running" analyse_absent
	check "no account was made for the analyser, and none was removed: the accounts are as before the package" [ "$(accounts)" = "$accounts_before" ]
	prints "$GIT_DECOY" "with Guard removed, the stand-in agent's cat reads it: the boundary went with the package" $AS "$AGENT" -c "cat $H/.git-credentials"

	echo "== an install by hand made now, then apt purge guard"
	# In a folder of root's alone on a file system that lets programs run:
	# /run is mounted noexec, so the setup script found its programs there
	# could not be run.
	hand=$(mktemp -d /var/lib/guard-deb-check.XXXXXX) || {
		fail "cannot make a folder of root's for the install by hand"
		hand=""
		echo "deb-check: no folder for the install by hand, so no case after it is run"
		return
	}
	check "the install by hand's folder is root's alone, mode 700, no link, on a file system that runs programs" sh -c \
		'[ ! -L "$1" ] && [ "$(stat -c "%u %a" "$1")" = "0 700" ] && ! findmnt -n -o OPTIONS --target "$1" | tr , "\n" | grep -q -x noexec' sh "$hand"
	dpkg-deb -x "$pkgs/$deb_name" "$tmp/hand-x"
	install -m 0755 "$tmp/hand-x/usr/lib/guard/guardd-linux" "$tmp/hand-x/usr/lib/guard/guard" "$tmp/hand-x/usr/lib/guard/guard-ssh-agent" "$tmp/hand-x/usr/lib/guard/guard-bus-proxy" "$tmp/hand-x/usr/lib/guard/guard-dns" "$tmp/hand-x/usr/lib/guard/git-credential-guard" "$tmp/hand-x/usr/lib/guard/guard-setup.sh" "$hand/"
	says "guard-setup: installed" "an install by hand, from the package's own programs in a folder of root's: exit 0" sh "$hand/guard-setup.sh" install --programs "$hand"
	apt_run purge -y guard
	pg_rc=$?
	check "apt purge guard: exit $pg_rc, and dpkg knows no package guard" purged "$pg_rc"
	check "the install by hand survives the purge: its service active, its setup.conf and its setup script there" sh -c 'systemctl is-active --quiet guardd-linux.service && [ -f /etc/guard-linux/setup.conf ] && [ -f /opt/guard/bin/guard-setup ]'
	says "guard-setup: left: none" "its own uninstall: exit 0, leaving nothing" sh /opt/guard/bin/guard-setup uninstall
	rm -f -- "$hand/guardd-linux" "$hand/guard" "$hand/guard-ssh-agent" "$hand/guard-bus-proxy" "$hand/guard-dns" "$hand/git-credential-guard" "$hand/guard-setup.sh"
	rmdir -- "$hand" && hand=""
	state > "$tmp/after.txt"
	if cmp -s "$tmp/before.txt" "$tmp/after.txt"; then
		pass "nothing left: the machine as recorded before the package"
	else
		fail "the machine is not as before: $(diff "$tmp/before.txt" "$tmp/after.txt" | tr '\n' ' ')"
	fi

	echo "== an uninstall that cannot finish: root changed the unit and the sysctl file"
	apt_local "$tmp/install-b.log" "$deb_name"
	ai_rc=$?
	if ran_saying "$ai_rc" "$tmp/install-b.log" "guard-setup: installed"; then
		pass "apt install ./$deb_name again: exit 0"
	else
		fail "apt install ./$deb_name again: exit $ai_rc, want \"guard-setup: installed\""
		echo "deb-check: the package did not install, so no case after it is run"
		return
	fi
	says "guard-setup: a recorded tool can bind now" "install --bind-tools by hand again: exit 0" \
		sh /usr/lib/guard/guard-setup.sh install --programs /usr/lib/guard --bind-tools
	sed -i "1s/.*/$CHANGED_LINE/" "$UNIT_FILE" "$SYSCTL"
	apt_run remove -y guard > "$tmp/remove-b.log" 2>&1
	ar_rc=$?
	cat "$tmp/remove-b.log"
	check "apt remove guard: exit $ar_rc, the package removed although the uninstall could not finish" [ "$ar_rc" = 0 ]
	check "the uninstall kept the unit, and the guardd-linux it runs" sh -c 'grep -q -F "guard-setup: kept /etc/systemd/system/guardd-linux.service" "$1" && grep -q -F "guard-setup: kept /opt/guard/bin/guardd-linux, which the kept" "$1"' sh "$tmp/remove-b.log"
	check "prerm says again, last, what the uninstall left, the kept daemon's /run/guard among it" sh -c 'tr -d "\r" < "$1" | grep "^guard prerm: the uninstall left: " | grep "/opt/guard/bin/guardd-linux" | grep -q -E "(: | )/run/guard( |$)"' sh "$tmp/remove-b.log"
	check "the kept unit still runs its program, which is there" sh -c 'systemctl is-active --quiet guardd-linux.service && [ -x /opt/guard/bin/guardd-linux ]'
	check "dpkg: removed, its record kept, and the package's own record kept with what the uninstall left" kept_unfinished
	check "every setting --bind-tools changed is as it was before the package, all the same" same_settings before
	jr_since=$(date '+%Y-%m-%d %H:%M:%S')
	apt_run purge -y guard > "$tmp/purge-b.log" 2>&1
	pg_rc=$?
	cat "$tmp/purge-b.log"
	check "apt purge guard: exit $pg_rc, saying what the record held, and removing it" sh -c '[ "$1" = 0 ] && grep -q "guard postrm: the settings found before --bind-tools" "$2" && grep -q -F "guard postrm: removed /etc/guard-linux/restore" "$2"' sh "$pg_rc" "$tmp/purge-b.log"
	postrm_said() { journalctl -q --no-pager -t guard-postrm --since "$jr_since" | grep -q "purged the record of a setting"; }
	check "the journal holds what the record held" journal_wait postrm_said
	check "after the purge: no /etc/guard-linux, no record of the package's, dpkg knows no package guard" purged_all
	check "the purge left what root changed: the unit, its program and the sysctl file" sh -c '[ -f "$1" ] && [ -f /opt/guard/bin/guardd-linux ] && [ -f "$2" ]' sh "$UNIT_FILE" "$SYSCTL"
	remove_kept
	state > "$tmp/after-b.txt"
	if cmp -s "$tmp/before.txt" "$tmp/after-b.txt"; then
		pass "with what root changed removed by hand, nothing left: the machine as recorded before the package"
	else
		fail "the machine is not as before: $(diff "$tmp/before.txt" "$tmp/after-b.txt" | tr '\n' ' ')"
	fi

	echo "== an uninstall after root changed Codex's requirements and secret-items, then apt purge guard"
	apt_local "$tmp/install-c.log" "$deb_name"
	ai_rc=$?
	if ran_saying "$ai_rc" "$tmp/install-c.log" "guard-setup: installed"; then
		pass "apt install ./$deb_name a third time: exit 0"
	else
		fail "apt install ./$deb_name a third time: exit $ai_rc, want \"guard-setup: installed\""
		echo "deb-check: the package did not install, so no case after it is run"
		return
	fi
	for ed_f in /etc/codex/requirements.toml /etc/guard-linux/secret-items; do
		printf '%s\n' "$ADDED_LINE" >> "$ed_f"
		cp -- "$ed_f" "$tmp/${ed_f##*/}"
	done
	kept_edits() { cmp -s "$tmp/requirements.toml" /etc/codex/requirements.toml && cmp -s "$tmp/secret-items" /etc/guard-linux/secret-items; }
	apt_run remove -y guard > "$tmp/remove-c.log" 2>&1
	ar_rc=$?
	cat "$tmp/remove-c.log"
	check "apt remove guard: exit $ar_rc, both files kept as root left them" eval '[ "$ar_rc" = 0 ] && kept_edits'
	check "prerm names both among what is left" sh -c 'tr -d "\r" < "$1" | grep "^guard prerm: the uninstall left: " | grep -F "/etc/guard-linux/secret-items" | grep -q -F "/etc/codex/requirements.toml"' sh "$tmp/remove-c.log"
	check "and says to take the hook's lines out by hand, since they still run it" grep -q -F "guard prerm: open /etc/codex/requirements.toml and take the lines that run /opt/guard/bin/guard hook out by hand" "$tmp/remove-c.log"
	check "apt purge, which removes neither, is not offered for them" sh -c '! grep -q -F "apt purge guard" "$1"' sh "$tmp/remove-c.log"
	apt_run purge -y guard > "$tmp/purge-c.log" 2>&1
	pg_rc=$?
	cat "$tmp/purge-c.log"
	check "apt purge guard: exit $pg_rc, both files still as root left them" eval '[ "$pg_rc" = 0 ] && kept_edits'
	check "it says what /etc/guard-linux still holds" grep -q -F "guard postrm: kept /etc/guard-linux, which still holds: secret-items" "$tmp/purge-c.log"
	check "dpkg knows no package guard, and the package's own record is gone" eval 'purged "$pg_rc" && absent "$RECORD"'
	remove_kept
	state > "$tmp/after-c.txt"
	if cmp -s "$tmp/before.txt" "$tmp/after-c.txt"; then
		pass "with both removed by hand, nothing left: the machine as recorded before the package"
	else
		fail "the machine is not as before: $(diff "$tmp/before.txt" "$tmp/after-c.txt" | tr '\n' ' ')"
	fi

	echo "== ~/.gitconfig becomes a link, as dotfile managers make it, before apt remove guard"
	# The developer Guard sets up is the one who ran sudo.
	was_sudo_user=${SUDO_USER:-}
	was_sudo_uid=${SUDO_UID:-}
	export SUDO_USER="$ACCOUNT" SUDO_UID="$(id -u "$ACCOUNT")"
	helper=/opt/guard/bin/git-credential-guard
	# From /, since git reads its folder first and the account may not enter
	# this one.
	helper_of() { (cd / && $AS git config --file "$H/.gitconfig" --get-all credential.helper); }
	(cd / && $AS git config --file "$H/.gitconfig" credential.helper store)
	cp -- "$H/.gitconfig" "$tmp/gitconfig"
	apt_local "$tmp/install-d.log" "$deb_name"
	ai_rc=$?
	check "apt install ./$deb_name: exit $ai_rc, and ~/.gitconfig names Guard's git helper" [ "$ai_rc $(helper_of)" = "0 $helper" ]
	$AS mkdir "$H/dotfiles"
	$AS mv "$H/.gitconfig" "$H/dotfiles/gitconfig"
	$AS ln -s "$H/dotfiles/gitconfig" "$H/.gitconfig"
	apt_run remove -y guard > "$tmp/remove-d.log" 2>&1
	ar_rc=$?
	tr -d '\r' < "$tmp/remove-d.log" | tee "$tmp/remove-d.txt"
	check "apt remove guard: exit $ar_rc, and it says that the file names the helper, which is kept" ran_saying "$ar_rc" "$tmp/remove-d.txt" "$H/.gitconfig still names Guard's git helper, so $helper is kept"
	check "the helper is still there for the developer's git to run" $AS test -x "$helper"
	# The command as printed, run as the developer it names.
	mend=$(sed -n "s/^.*: as $ACCOUNT, run \(sed -i --follow-symlinks .*\)\$/\1/p" "$tmp/remove-d.txt" | head -n 1)
	[ -n "$mend" ] && (cd / && $AS sh -c "$mend")
	check "the command it printed puts git's own store back through the link: ${mend:-none was printed}" [ "$(helper_of) $(readlink "$H/.gitconfig")" = "store $H/dotfiles/gitconfig" ]
	apt_local "$tmp/install-e.log" "$deb_name"
	ai_rc=$?
	apt_run remove -y guard > "$tmp/remove-e.log" 2>&1
	ar_rc=$?
	cat "$tmp/remove-e.log"
	check "installed again (exit $ai_rc) and removed (exit $ar_rc): nothing is left" ran_saying "$((ai_rc + ar_rc))" "$tmp/remove-e.log" "guard-setup: left: none"
	check "and the developer's file is as they had it, a link still" sh -c '[ "$(readlink "$1")" = "$2" ] && cmp -s "$2" "$3"' sh "$H/.gitconfig" "$H/dotfiles/gitconfig" "$tmp/gitconfig"
	apt_run purge -y guard
	SUDO_USER=$was_sudo_user SUDO_UID=$was_sudo_uid
	[ -n "$SUDO_USER" ] || unset SUDO_USER SUDO_UID
	$AS rm -f "$H/.gitconfig" "$H/dotfiles/gitconfig"
	$AS rmdir "$H/dotfiles"
	state > "$tmp/after-e.txt"
	if cmp -s "$tmp/before.txt" "$tmp/after-e.txt"; then
		pass "nothing left: the machine as recorded before the package"
	else
		fail "the machine is not as before: $(diff "$tmp/before.txt" "$tmp/after-e.txt" | tr '\n' ' ')"
	fi
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
inspect)
	[ $# -eq 2 ] || [ $# -eq 3 ] || {
		echo "usage: deb-check.sh inspect DEB TARGET [AGAIN]" >&2
		exit 2
	}
	do_inspect "$@"
	;;
life)
	[ $# -eq 2 ] || {
		echo "usage: deb-check.sh life DEB NEWER" >&2
		exit 2
	}
	do_life "$1" "$2"
	;;
*)
	sed -n '2,/^set -u$/{/^set -u$/!p;}' "$0"
	exit 2
	;;
esac
echo "deb-check $cmd: $fails failed"
[ "$fails" -eq 0 ]
