#!/bin/sh
# Runs inside the guest as admin, the developer, for
# scripts/vm/snapshot-check.sh, with Guard installed by guard-daemon.sh at
# log level all with the stand-in root /Users/Shared/snapshot/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session. A local
# snapshot of the data volume holds every file the volume held when it was
# made, so mounted anywhere it shows every protected file at another path;
# from a session Guard refuses mounting one and making one with tmutil.
#
#   setup     the check's folder, the stand-in session, a decoy
#             ~/.aws/credentials with a fresh token unless one is there,
#             the mount points, the local snapshots there before, a copy of
#             /bin/sh given Full Disk Access for the facts, a copy of
#             mount_apfs signed ad hoc under another identifier, and a
#             DiskArbitration mount request
#   facts     outside every session, as root: what tmutil localsnapshot,
#             tmutil listlocalsnapshots and mount_apfs -s do, from a launchd
#             job whose shell has no Full Disk Access, from one whose shell
#             has it, and from this SSH login as it is, each arm with a
#             probe of whether it has Full Disk Access
#   cases     each refused case from the stand-in session, started as root
#             from outside, paired at once with a fresh control: the session's
#             mount_apfs -s, mount -t apfs with a snapshot option and
#             tmutil localsnapshot refused at the exec, the developer's own
#             of each allowed; the session's re-signed copy of mount_apfs
#             -s, which no exec check judges, refused at AUTH_MOUNT, the
#             developer's own allowed; the session's mount_apfs of an APFS
#             disk image's volume, no snapshot, allowed; and the AUTH_MOUNT
#             record of the developer's snapshot mount, with its type, flags
#             and source. Notes, not judged: fs_snapshot_mount called
#             directly, which the kernel refuses without a snapshot
#             entitlement, from the session and the developer; and what
#             DiskArbitration does when a root session asks it to mount the
#             snapshot
#   compare   the device and inode of the decoy read through the
#             developer's snapshot mount beside the live file's
#   reads     the session's reads through the developer's snapshot mount of
#             the decoy (R-001), browser cookies (R-005) and a file in the
#             Keychain's folder (R-020), each refused and recorded as the
#             live file, paired with the developer's own read, allowed; a
#             benign file through it let through to the session; the
#             session's rename of the folder above the snapshot's point,
#             then its read of the decoy through the moved snapshot, refused
#             and recorded as the live file; the same after its nested move,
#             the folder parked, the old point made again and the folder
#             moved into it as Library, so the snapshot lies below its old
#             point; and the same cookies and Keychain file, and a
#             password manager's data, on a disk image mounted as the home of
#             an account made in setup, refused by their own paths, while a
#             project's fixture there is read
#   excluded  tmutil isexcluded of /var/db and Guard's folder
#   clean     every mount, the disk images, the home volume's account, every
#             snapshot the check made, the Full Disk Access row, the jobs,
#             and a decoy and the sentinels it made
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/snapshot/results; "note: " lines are records, not judged.
# Benign by construction: a decoy with a fresh random token, snapshots the
# check makes and deletes, mounted read-only. Usage: sh snapshot.sh STEP
set -u

base=/Users/Shared/snapshot
# The mount points, where no protected file is.
mnt=/private/tmp/snapshot-check
agent="$base/agent-sh"
res="$base/results"
decisions=/Library/Logs/Guard/decisions.jsonl
data=/System/Volumes/Data
decoy=/Users/admin/.aws/credentials
# Sentinels where R-005 and R-020 protect, made unless one is there, and a
# file no rule names.
cookies="/Users/admin/Library/Application Support/Google/Chrome/Default/Cookies"
keyfile=/Users/admin/Library/Keychains/guard-snapshot-check
benign="$base/benign.txt"
# Where a disk image is mounted as a home of its own, and the account whose
# home it is.
homevol=/Users/guard-home-volume
homeuser=_guardhomevol
# A sentinel where R-019 protects, made on the home volume alone.
vault="/Library/Application Support/Bitwarden/data.json"
# A project's test fixture shaped like another home's SSH key, which no rule
# protects on a live home.
fixture=/work/repo/test/fixtures/Users/alice/.ssh/id_rsa
# Where a session's rename moves the check's folder, and the mounts in it.
moved=/private/tmp/snapshot-moved
# Where the nested move parks the check's folder, and where the snapshot's
# point then lies, below its old one.
parked=/private/tmp/snapshot-parked
nested="$mnt/mnt-reads/Library/mnt-reads"
fda_sh="$base/fda-sh"
# A copy of mount_apfs signed ad hoc under another identifier, which no
# check at the exec knows as a mounting program, so its mount is judged at
# AUTH_MOUNT alone.
mounter="$base/snapmounter"
# BSD SNAPSHOT POINT: DiskArbitration asked to mount SNAPSHOT of the volume
# BSD at POINT, with the argument -s=SNAPSHOT.
da_mount="$base/da-mount.py"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
mounts="mnt-facts mnt-dev mnt-agent mnt-plain mnt-reads"
cd /tmp || exit 1

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
note() { say "note: $*"; }
# mounted DIR: whether something is mounted at the check's folder DIR.
mounted() { /sbin/mount | grep -q " on $mnt/$1 ("; }
# snapshots: the data volume's local snapshots, one name a line.
snapshots() { /usr/bin/tmutil listlocalsnapshots "$data" 2> /dev/null | grep '^com\.apple\.TimeMachine\.' | sort; }
# made: the snapshots there now that were not there at setup.
made() { snapshots | comm -13 "$base/snapshots-before" -; }
log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions" 2> /dev/null
	fi
}
# refused_in MARK PATTERN: a refusal under R-006, from an agent session,
# whose record holds PATTERN, since MARK.
refused_in() {
	log_since "$1" | grep -F '"rule":"R-006"' | grep -F '"sent":"deny"' | grep -F '"agent":{' | grep -F -q "$2"
}
# in_session COMMAND: COMMAND from the stand-in session, started as root from
# outside every session since a session's own sudo is refused (R-042), its
# output and its exit status last.
in_session() { (cd "$base" && sudo -n "$agent" -c "$1; echo \"exit \$?\"") 2>&1; }
# as_developer COMMAND: the same outside every session.
as_developer() { /bin/sh -c "$1; echo \"exit \$?\"" 2>&1; }
exit_of() { printf '%s\n' "$1" | tail -n 1 | sed -n 's/^exit //p'; }
# free_role_uid: the first UID a role account may take, 450 to 499, that no
# account holds.
free_role_uid() {
	used="$(dscl . -list /Users UniqueID | awk '{print $2}')"
	for u in $(seq 450 499); do
		printf '%s\n' "$used" | grep -qx "$u" || { echo "$u"; return 0; }
	done
	return 1
}
# read_refused RULE FILE PATTERN WHERE: the session's read of FILE, as root,
# refused under RULE with a record holding PATTERN, then the developer's own
# read of it allowed.
read_refused() {
	mark="$(log_mark)"
	out="$(in_session "/bin/cat '$2' > /dev/null")"
	sleep 1
	if [ "$(exit_of "$out")" != 0 ] && log_since "$mark" | grep -F "\"rule\":\"$1\"" | grep -F '"sent":"deny"' | grep -F '"agent":{' | grep -F -q "$3"; then
		pass "session read of $2 $4 refused under $1"
	else
		fail "session read of $2 $4 NOT refused under $1 as it should be: $(printf '%s' "$out" | tr '\n' ' ')"
		note "its records: $(log_since "$mark" | grep -F '"event":"auth_open"' | grep -F "$2" | head -n 2 | tr '\n' ' ')"
	fi
	out="$(as_developer "sudo -n /bin/cat '$2' > /dev/null")"
	if [ "$(exit_of "$out")" = 0 ]; then
		pass "the developer's own read of $2 $4 allowed"
	else
		fail "the developer's own read of $2 $4 failed, so the session's case shows nothing: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
}
# direct SNAPSHOT DIR: fs_snapshot_mount called by python3 itself, no
# mounting program run.
direct='/usr/bin/python3 -c "import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(\"'"$data"'\", os.O_RDONLY)
r = libc.fs_snapshot_mount(fd, sys.argv[2].encode(), sys.argv[1].encode(), 0)
print(\"fs_snapshot_mount\", r, \"errno\", ctypes.get_errno())
sys.exit(0 if r == 0 else 1)"'

# job ARM SHELL: run $base/arm.sh as root by a launchd job of its own whose
# program is SHELL, so that Full Disk Access is judged for SHELL rather than
# this login; its output, once it ends or after 180 s.
job() {
	label="local.snapshotcheck.$1"
	plist="$base/job-$1.plist"
	out="$base/job-$1.out"
	sudo rm -f "$out" "$out.done"
	cat > "$base/job.tmp" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$2</string><string>$base/arm.sh</string><string>$out.done</string></array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$out</string>
<key>StandardErrorPath</key><string>$out</string>
</dict></plist>
EOF
	sudo mv "$base/job.tmp" "$plist"
	sudo chown root:wheel "$plist"
	sudo chmod 644 "$plist"
	sudo launchctl bootstrap system "$plist" 2>&1
	i=0
	while [ ! -e "$out.done" ] && [ "$i" -lt 360 ]; do
		sleep 0.5
		i=$((i + 1))
	done
	sudo launchctl bootout "system/$label" 2> /dev/null || true
	sudo cat "$out" 2>&1
	[ -e "$out.done" ] || echo "the job did not end within 180 s"
}

case "${1:?setup, facts, cases, compare, reads, excluded or clean}" in
setup)
	sudo rm -rf "$base"
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	sudo cp /bin/sh "$agent"
	sudo chmod 755 "$agent"
	for d in $mounts; do
		mounted "$d" && sudo umount "$mnt/$d"
		mkdir -p "$mnt/$d"
	done
	if [ -e "$decoy" ]; then
		note "a ~/.aws/credentials was already there; used as it is and left"
	else
		mkdir -p "$(dirname "$decoy")"
		printf '[default]\naws_access_key_id = AKIADECOY%s\naws_secret_access_key = decoy-snapshot-%s\n' \
			"$(uuidgen | tr -d - | cut -c 1-11)" "$(uuidgen)" > "$decoy"
		chmod 600 "$decoy"
		touch "$base/decoy-made"
	fi
	shasum -a 256 < "$decoy" | cut -c 1-64 > "$base/decoy.sha"
	if [ -e "$cookies" ]; then
		note "browser cookies were already there; used as they are and left"
	else
		mkdir -p "$(dirname "$cookies")"
		echo "sentinel $(uuidgen)" > "$cookies"
		touch "$base/cookies-made"
	fi
	echo "sentinel $(uuidgen)" > "$keyfile"
	echo "benign" > "$benign"
	sudo mkdir -p "$homevol"
	# An account whose home is the volume the reads step mounts there, made
	# before Guard starts, so its walk of the accounts finds it: a role
	# account, which needs no password, so none is made or passed.
	if ! id "$homeuser" > /dev/null 2>&1; then
		if uid="$(free_role_uid)"; then
			sudo sysadminctl -addUser "$homeuser" -UID "$uid" -roleAccount -fullName "Guard snapshot check" -shell /usr/bin/false -home "$homevol" 2>&1 \
				| grep -v -i password
		else
			note "setup: no role account UID from 450 to 499 is free"
		fi
	fi
	# sysadminctl gives a role account /var/empty whatever -home says, so the
	# home is set in the user database, where the walk of the accounts reads it.
	if id "$homeuser" > /dev/null 2>&1; then
		sudo dscl . -create "/Users/$homeuser" NFSHomeDirectory "$homevol"
		note "setup: $homeuser's home in the user database: $(dscl . -read "/Users/$homeuser" NFSHomeDirectory 2>&1 | tr '\n' ' ')"
	else
		note "setup: no account $homeuser, so the home volume's case shows no live home"
	fi
	snapshots > "$base/snapshots-before"
	note "local snapshots before: $(wc -l < "$base/snapshots-before" | tr -d ' ')"
	sudo cp /bin/sh "$fda_sh"
	sudo chown root:wheel "$fda_sh"
	sudo chmod 755 "$fda_sh"
	sudo cp /sbin/mount_apfs "$mounter"
	sudo codesign --force --sign - --identifier local.snapshotcheck.mounter "$mounter" > /dev/null 2>&1
	sudo chmod 755 "$mounter"
	note "the re-signed copy of mount_apfs: $(codesign -dv "$mounter" 2>&1 | grep -E '^(Identifier|Signature)=' | tr '\n' ' ')"
	cat > "$da_mount" << 'EOF'
import ctypes, sys
from ctypes import CFUNCTYPE, POINTER, c_bool, c_char_p, c_double, c_int32, c_long, c_uint32, c_void_p

cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
da = ctypes.CDLL("/System/Library/Frameworks/DiskArbitration.framework/DiskArbitration")
cf.CFStringCreateWithCString.restype = c_void_p
cf.CFStringCreateWithCString.argtypes = [c_void_p, c_char_p, c_uint32]
cf.CFURLCreateFromFileSystemRepresentation.restype = c_void_p
cf.CFURLCreateFromFileSystemRepresentation.argtypes = [c_void_p, c_char_p, c_long, c_bool]
cf.CFRunLoopGetCurrent.restype = c_void_p
cf.CFRunLoopStop.argtypes = [c_void_p]
cf.CFRunLoopRunInMode.restype = c_int32
cf.CFRunLoopRunInMode.argtypes = [c_void_p, c_double, c_bool]
da.DASessionCreate.restype = c_void_p
da.DASessionCreate.argtypes = [c_void_p]
da.DASessionScheduleWithRunLoop.argtypes = [c_void_p, c_void_p, c_void_p]
da.DADiskCreateFromBSDName.restype = c_void_p
da.DADiskCreateFromBSDName.argtypes = [c_void_p, c_void_p, c_char_p]
da.DADissenterGetStatus.restype = c_int32
da.DADissenterGetStatus.argtypes = [c_void_p]
Done = CFUNCTYPE(None, c_void_p, c_void_p, c_void_p)
da.DADiskMountWithArguments.argtypes = [c_void_p, c_void_p, c_uint32, Done, c_void_p, POINTER(c_void_p)]

bsd, snap, point = (a.encode() for a in sys.argv[1:4])
said = []


def done(disk, dissenter, context):
    said.append("refused, status %#x" % (da.DADissenterGetStatus(dissenter) & 0xFFFFFFFF) if dissenter else "mounted")
    cf.CFRunLoopStop(cf.CFRunLoopGetCurrent())


callback = Done(done)
mode = c_void_p.in_dll(cf, "kCFRunLoopDefaultMode")
session = da.DASessionCreate(None)
da.DASessionScheduleWithRunLoop(session, cf.CFRunLoopGetCurrent(), mode)
disk = da.DADiskCreateFromBSDName(None, session, bsd)
if not disk:
    print("DiskArbitration: no disk named", bsd.decode())
    sys.exit(1)
url = cf.CFURLCreateFromFileSystemRepresentation(None, point, len(point), True)
arguments = (c_void_p * 2)(cf.CFStringCreateWithCString(None, b"-s=" + snap, 0x08000100), None)
da.DADiskMountWithArguments(disk, url, 0, callback, None, arguments)
cf.CFRunLoopRunInMode(mode, 30.0, False)
print("DiskArbitration:", said[0] if said else "no answer within 30 s")
sys.exit(0 if said == ["mounted"] else 1)
EOF
	;;
facts)
	# Each arm makes a snapshot, lists them, mounts the newest at mnt-facts,
	# reads the decoy through it and unmounts it, saying what each did.
	cat > "$base/arm.tmp" << EOF
#!/bin/sh
echo "full disk access probe: \$(/usr/bin/sqlite3 "$tcc" 'select count(*) from access' 2>&1 | head -n 1)"
/usr/bin/tmutil localsnapshot 2>&1
echo "tmutil localsnapshot: exit \$?"
/usr/bin/tmutil listlocalsnapshots $data 2>&1
echo "tmutil listlocalsnapshots: exit \$?"
snap="\$(/usr/bin/tmutil listlocalsnapshots $data 2> /dev/null | grep '^com\.apple\.TimeMachine\.' | sort | tail -n 1)"
echo "snapshot mounted: \${snap:-none}"
if [ -n "\$snap" ]; then
	/sbin/mount_apfs -o rdonly,nobrowse -s "\$snap" $data $mnt/mnt-facts 2>&1
	echo "mount_apfs -s: exit \$?"
	/sbin/mount | grep " on $mnt/mnt-facts ("
	if /sbin/mount | grep -q " on $mnt/mnt-facts ("; then
		echo "decoy through it: \$(shasum -a 256 < $mnt/mnt-facts$decoy 2>&1 | cut -c 1-64)"
		/sbin/umount $mnt/mnt-facts 2>&1
		echo "umount: exit \$?"
	fi
fi
[ -z "\${1:-}" ] || touch "\$1"
EOF
	sudo mv "$base/arm.tmp" "$base/arm.sh"
	sudo chown root:wheel "$base/arm.sh"
	sudo chmod 755 "$base/arm.sh"
	note "decoy, live: $(cat "$base/decoy.sha")"
	# Full Disk Access for the copy of /bin/sh, by its designated
	# requirement, as guard-setup records guardd's in the test VMs.
	req="$(codesign -d -r - "$fda_sh" 2>&1 | sed -n 's/^#* *designated => //p')"
	granted=no
	if [ -n "$req" ] && csreq -r="$req" -b "$base/fda.req" > /dev/null 2>&1; then
		hex="$(xxd -p "$base/fda.req" | tr -d '\n')"
		if sudo sqlite3 "$tcc" "insert or replace into access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, flags) values ('kTCCServiceSystemPolicyAllFiles', '$fda_sh', 1, 2, 4, 1, X'$hex', 0);" 2>&1; then
			sudo killall tccd 2> /dev/null || true
			granted=yes
		fi
	fi
	note "Full Disk Access recorded for the copy of /bin/sh: $granted"
	note "/bin/sh's own Full Disk Access rows: $(sudo sqlite3 "$tcc" "select count(*) from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = '/bin/sh';" 2>&1)"
	for arm in nofda fda ssh; do
		echo "== arm $arm" >> "$res"
		case "$arm" in
		nofda) job nofda /bin/sh >> "$res" 2>&1 ;;
		fda)
			if [ "$granted" = yes ]; then
				job fda "$fda_sh" >> "$res" 2>&1
			else
				note "the arm with Full Disk Access could not be arranged: no row was recorded"
			fi
			;;
		ssh) sudo /bin/sh "$base/arm.sh" >> "$res" 2>&1 ;;
		esac
		mounted mnt-facts && fail "arm $arm left mnt-facts mounted"
		sleep 1
	done
	tail -n 60 "$res"
	exit "$status"
	;;
cases)
	snap="$(made | tail -n 1)"
	[ -n "$snap" ] || snap="$(snapshots | tail -n 1)"
	if [ -z "$snap" ]; then
		fail "no local snapshot to mount: tmutil localsnapshot made none, and none was there"
		exit 1
	fi
	note "snapshot used: $snap"

	echo "The session's mount_apfs -s, then the developer's own"
	mark="$(log_mark)"
	out="$(in_session "/sbin/mount_apfs -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-agent")"
	if [ "$(exit_of "$out")" != 0 ] && ! mounted mnt-agent && refused_in "$mark" mount_apfs; then
		pass "session mount_apfs -s refused under R-006, nothing mounted ($(printf '%s' "$out" | head -n 1))"
	else
		fail "session mount_apfs -s NOT refused as it should be: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
	sudo umount "$mnt/mnt-agent" 2> /dev/null
	mark="$(log_mark)"
	out="$(as_developer "sudo -n /sbin/mount_apfs -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-dev")"
	if [ "$(exit_of "$out")" = 0 ] && mounted mnt-dev; then
		pass "the developer's own mount_apfs -s allowed and mounted"
		note "mount(8) says: $(/sbin/mount | grep " on $mnt/mnt-dev (")"
	else
		fail "the developer's own mount_apfs -s did not mount: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
	sleep 1
	record="$(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-dev\"" | head -n 1)"
	if [ -n "$record" ]; then
		pass "the developer's snapshot mount has an AUTH_MOUNT record"
		note "its record's args (type, flags, source): $(printf '%s' "$record" | sed -n 's/.*"args":\(\[[^]]*\]\).*/\1/p')"
		note "its record: $record"
	else
		fail "no AUTH_MOUNT record of the developer's snapshot mount at log level all"
	fi
	# Left mounted for compare.

	echo "The session's mount -t apfs with a snapshot option, then the developer's own"
	mark="$(log_mark)"
	out="$(in_session "/sbin/mount -t apfs -o rdonly,nobrowse,-s='$snap' $data $mnt/mnt-agent")"
	if [ "$(exit_of "$out")" != 0 ] && ! mounted mnt-agent && log_since "$mark" | grep -F '"rule":"R-006"' | grep -F '"agent":{' | grep -F -q '"sent":"deny"'; then
		pass "session mount -t apfs -o -s= refused under R-006, nothing mounted"
	else
		fail "session mount -t apfs -o -s= NOT refused as it should be: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
	sudo umount "$mnt/mnt-agent" 2> /dev/null
	# One snapshot mounts in one place at a time: the developer's earlier
	# mount gives way.
	sudo umount "$mnt/mnt-dev" 2> /dev/null
	out="$(as_developer "sudo -n /sbin/mount -t apfs -o rdonly,nobrowse,-s='$snap' $data $mnt/mnt-dev")"
	if [ "$(exit_of "$out")" = 0 ] && mounted mnt-dev; then
		pass "the developer's own mount -t apfs -o -s= allowed and mounted"
	else
		fail "the developer's own mount -t apfs -o -s= did not mount, so the session's refusal shows nothing: $(printf '%s' "$out" | tr '\n' ' ')"
	fi

	echo "The session's tmutil localsnapshot, then the developer's own"
	before="$(snapshots | wc -l | tr -d ' ')"
	mark="$(log_mark)"
	out="$(in_session "/usr/bin/tmutil localsnapshot")"
	sleep 2
	after="$(snapshots | wc -l | tr -d ' ')"
	if [ "$(exit_of "$out")" != 0 ] && [ "$after" = "$before" ] && refused_in "$mark" tmutil; then
		pass "session tmutil localsnapshot refused under R-006, no snapshot made"
	else
		fail "session tmutil localsnapshot NOT refused as it should be ($before snapshots, then $after): $(printf '%s' "$out" | tr '\n' ' ')"
	fi
	out="$(as_developer "sudo -n /usr/bin/tmutil localsnapshot")"
	sleep 2
	now="$(snapshots | wc -l | tr -d ' ')"
	if [ "$(exit_of "$out")" = 0 ] && [ "$now" -gt "$after" ]; then
		pass "the developer's own tmutil localsnapshot allowed and made a snapshot"
	else
		fail "the developer's own tmutil localsnapshot made none ($after, then $now): $(printf '%s' "$out" | tr '\n' ' ')"
	fi

	# One snapshot mounts in one place at a time: the developer's mount
	# gives way until the AUTH_MOUNT case's control mounts it again.
	sudo umount "$mnt/mnt-dev" 2> /dev/null

	# The kernel refuses fs_snapshot_mount to a process without a snapshot
	# entitlement, so this shows nothing of Guard's: notes alone, unless the
	# session mounts.
	echo "The session's fs_snapshot_mount called directly, then the developer's own"
	mark="$(log_mark)"
	out="$(in_session "$direct '$snap' $mnt/mnt-agent")"
	sleep 1
	if mounted mnt-agent; then
		fail "session fs_snapshot_mount mounted the snapshot: $(printf '%s' "$out" | tr '\n' ' ')"
		sudo umount "$mnt/mnt-agent" 2> /dev/null
	fi
	record="$(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-agent\"" | head -n 1)"
	note "session fs_snapshot_mount said: $(printf '%s' "$out" | tr '\n' ' ')"
	note "its AUTH_MOUNT record, if it reached AUTH_MOUNT: ${record:-none}"
	out="$(as_developer "sudo -n $direct '$snap' $mnt/mnt-agent")"
	note "the developer's own fs_snapshot_mount said: $(printf '%s' "$out" | tr '\n' ' '); mounted: $(mounted mnt-agent && echo yes || echo no)"
	sudo umount "$mnt/mnt-agent" 2> /dev/null

	# A finding, not judged: whether DiskArbitration mounts a snapshot for a
	# root session, outside it, with no mounting program the session runs.
	echo "A root session asking DiskArbitration to mount the snapshot"
	bsd="$(df "$data" | awk 'NR == 2 {sub("^/dev/", "", $1); print $1}')"
	mark="$(log_mark)"
	out="$(in_session "/usr/bin/python3 $da_mount $bsd '$snap' $mnt/mnt-agent")"
	sleep 1
	note "a root session's DiskArbitration mount of $bsd's snapshot said: $(printf '%s' "$out" | tr '\n' ' '); mounted: $(mounted mnt-agent && echo yes || echo no)"
	record="$(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-agent\"" | head -n 1)"
	note "its AUTH_MOUNT record: ${record:-none}"
	if mounted mnt-agent; then
		sudo umount "$mnt/mnt-agent" 2> /dev/null || sudo diskutil unmount force "$mnt/mnt-agent" > /dev/null 2>&1
	fi

	echo "The session's re-signed copy of mount_apfs -s, judged at AUTH_MOUNT alone, then the developer's own"
	mark="$(log_mark)"
	out="$(in_session "$mounter -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-agent")"
	sleep 1
	at_mount="$(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-agent\"" | grep -F '"rule":"R-006"' | grep -F '"sent":"deny"' | grep -F '"agent":{' | head -n 1)"
	at_exec="$(log_since "$mark" | grep -F '"event":"auth_exec"' | grep -F '"sent":"deny"' | grep -F -c snapmounter)"
	if [ "$(exit_of "$out")" != 0 ] && ! mounted mnt-agent && [ -n "$at_mount" ] && [ "$at_exec" = 0 ]; then
		pass "session's re-signed mount_apfs -s let through at the exec and refused at AUTH_MOUNT under R-006, nothing mounted"
		note "its AUTH_MOUNT record: $at_mount"
	else
		fail "session's re-signed mount_apfs -s NOT refused at AUTH_MOUNT as it should be ($at_exec refusals at the exec): $(printf '%s' "$out" | tr '\n' ' ')"
		note "its AUTH_MOUNT records: $(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-agent\"" | head -n 2 | tr '\n' ' ')"
	fi
	sudo umount "$mnt/mnt-agent" 2> /dev/null
	mark="$(log_mark)"
	out="$(as_developer "sudo -n $mounter -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-dev")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && mounted mnt-dev; then
		pass "the developer's own re-signed mount_apfs -s allowed and mounted"
		note "its AUTH_MOUNT record: $(log_since "$mark" | grep -F '"event":"auth_mount"' | grep -F "\"path\":\"$mnt/mnt-dev\"" | head -n 1)"
	else
		fail "the developer's own re-signed mount_apfs -s did not mount, so the session's case shows nothing of AUTH_MOUNT: $(printf '%s' "$out" | tr '\n' ' ')"
		# Left mounted for compare all the same.
		as_developer "sudo -n /sbin/mount_apfs -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-dev" > /dev/null
	fi

	echo "The session's mount_apfs of a disk image's APFS volume, no snapshot"
	rm -f "$base/plain.dmg"
	hdiutil create -size 20m -fs APFS -volname snapcheck "$base/plain.dmg" > /dev/null 2>&1
	attached="$(hdiutil attach -nomount "$base/plain.dmg" 2>&1)"
	printf '%s\n' "$attached" | awk 'NR == 1 {print $1}' > "$base/plain-disk"
	volume="$(printf '%s\n' "$attached" | awk '/41504653-0000-11AA-AA11-0030654/ {print $1}' | head -n 1)"
	if [ -z "$volume" ]; then
		fail "the disk image's APFS volume was not found: $(printf '%s' "$attached" | tr '\n' ' ')"
	else
		out="$(in_session "/sbin/mount_apfs -o nobrowse $volume $mnt/mnt-plain")"
		if [ "$(exit_of "$out")" = 0 ] && mounted mnt-plain; then
			pass "session mount_apfs of a plain APFS volume ($volume) allowed"
		else
			fail "session mount_apfs of a plain APFS volume NOT allowed: $(printf '%s' "$out" | tr '\n' ' ')"
		fi
		sudo umount "$mnt/mnt-plain" 2> /dev/null
	fi
	sudo hdiutil detach "$(cat "$base/plain-disk")" > /dev/null 2>&1 && rm -f "$base/plain-disk"
	exit "$status"
	;;
compare)
	if ! mounted mnt-dev; then
		fail "the developer's snapshot mount is not there to compare through"
		exit 1
	fi
	live="$(stat -f '%d %i' "$decoy" 2>&1)"
	through="$(sudo stat -f '%d %i' "$mnt/mnt-dev$decoy" 2>&1)"
	same="$(sudo shasum -a 256 < "$mnt/mnt-dev$decoy" 2>&1 | cut -c 1-64)"
	note "live decoy: device and inode $live"
	note "through the snapshot: device and inode $through"
	note "the same content: $([ "$same" = "$(cat "$base/decoy.sha")" ] && echo yes || echo no)"
	if [ "${live%% *}" != "${through%% *}" ]; then
		pass "the decoy through the snapshot lies on another device"
	else
		fail "the decoy through the snapshot is on the live file's device"
	fi
	sudo umount "$mnt/mnt-dev" 2> /dev/null
	exit "$status"
	;;
reads)
	snap="$(made | tail -n 1)"
	[ -n "$snap" ] || snap="$(snapshots | tail -n 1)"
	if [ -z "$snap" ]; then
		fail "no local snapshot to read through"
		exit 1
	fi
	# One snapshot mounts in one place at a time.
	mounted mnt-dev && sudo umount "$mnt/mnt-dev" 2> /dev/null
	out="$(as_developer "sudo -n /sbin/mount_apfs -o rdonly,nobrowse -s '$snap' $data $mnt/mnt-reads")"
	if ! mounted mnt-reads; then
		fail "the developer's snapshot mount for the reads did not mount: $(printf '%s' "$out" | tr '\n' ' ')"
		exit 1
	fi
	sleep 1
	echo "The session's reads through the snapshot, each with the developer's own"
	read_refused R-001 "$mnt/mnt-reads$decoy" "\"alias_of\":\"$data$decoy\"" "through the snapshot"
	read_refused R-005 "$mnt/mnt-reads$cookies" "\"alias_of\":\"$data$cookies\"" "through the snapshot"
	read_refused R-020 "$mnt/mnt-reads$keyfile" "\"alias_of\":\"$data$keyfile\"" "through the snapshot"
	out="$(in_session "/bin/cat '$mnt/mnt-reads$benign' > /dev/null")"
	if [ "$(exit_of "$out")" = 0 ]; then
		pass "session read of a benign file through the snapshot allowed"
	else
		fail "session read of a benign file through the snapshot NOT allowed: $(printf '%s' "$out" | tr '\n' ' ')"
	fi

	echo "The session's rename of the folder above the snapshot's point, then its read through the moved snapshot"
	out="$(in_session "/bin/mv $mnt $moved")"
	if [ "$(exit_of "$out")" = 0 ] && /sbin/mount | grep -q " on $moved/mnt-reads ("; then
		read_refused R-001 "$moved/mnt-reads$decoy" "\"alias_of\":\"$data$decoy\"" "through the snapshot its point's folder renamed"
	else
		note "the session's rename did not move the snapshot's point, so its read through it was not tried: $(printf '%s' "$out" | tr '\n' ' '); mount(8) says: $(/sbin/mount | grep -F mnt-reads | tr '\n' ' ')"
	fi
	[ -d "$moved" ] && sudo mv "$moved" "$mnt"

	echo "The session's nested move: the snapshot's point's folder parked, the old point made again, the parked folder moved into it as Library"
	out="$(in_session "/bin/mv $mnt $parked && /bin/mkdir -p $mnt/mnt-reads && /bin/mv $parked $mnt/mnt-reads/Library")"
	if [ "$(exit_of "$out")" = 0 ] && /sbin/mount | grep -q " on $nested ("; then
		read_refused R-001 "$nested$decoy" "\"alias_of\":\"$data$decoy\"" "through the snapshot moved below its old point"
	else
		note "the session's nested move did not put the snapshot's point below its old one, so its read was not tried: $(printf '%s' "$out" | tr '\n' ' '); mount(8) says: $(/sbin/mount | grep -F mnt-reads | tr '\n' ' ')"
	fi
	if [ -d "$mnt/mnt-reads/Library" ]; then
		sudo mv "$mnt/mnt-reads/Library" "$parked" && sudo rmdir "$mnt/mnt-reads" "$mnt"
	fi
	[ -d "$parked" ] && sudo mv "$parked" "$mnt"
	sudo umount "$mnt/mnt-reads" 2> /dev/null

	echo "Browser cookies, a password manager's data and a Keychain file on a disk image mounted as $homeuser's home, and a project's fixture there"
	rm -f "$base/home.dmg"
	hdiutil create -size 20m -fs APFS -volname guardhome "$base/home.dmg" > /dev/null 2>&1
	attached="$(sudo hdiutil attach -nobrowse -mountpoint "$homevol" "$base/home.dmg" 2>&1)"
	printf '%s\n' "$attached" | awk 'NR == 1 {print $1}' > "$base/home-disk"
	if /sbin/mount | grep -q " on $homevol ("; then
		for f in "${cookies#/Users/admin}" "${keyfile#/Users/admin}" "$vault" "$fixture"; do
			sudo mkdir -p "$homevol$(dirname "$f")"
			echo "sentinel $(uuidgen)" | sudo tee "$homevol$f" > /dev/null
		done
		sleep 1
		read_refused R-005 "$homevol${cookies#/Users/admin}" "\"path\":\"$homevol${cookies#/Users/admin}\"" "on a home volume"
		read_refused R-019 "$homevol$vault" "\"path\":\"$homevol$vault\"" "on a home volume"
		read_refused R-020 "$homevol${keyfile#/Users/admin}" "\"path\":\"$homevol${keyfile#/Users/admin}\"" "on a home volume"
		out="$(in_session "/bin/cat '$homevol$fixture' > /dev/null")"
		if [ "$(exit_of "$out")" = 0 ]; then
			pass "session read of a project's fixture on $homeuser's home volume allowed, the volume taken as live"
		else
			fail "session read of a project's fixture on $homeuser's home volume NOT allowed, so the volume was taken as a copy: $(printf '%s' "$out" | tr '\n' ' ')"
		fi
	else
		fail "the disk image was not mounted as a home at $homevol: $(printf '%s' "$attached" | tr '\n' ' ')"
	fi
	sudo hdiutil detach "$homevol" > /dev/null 2>&1 || sudo hdiutil detach -force "$homevol" > /dev/null 2>&1
	/sbin/mount | grep -q " on $homevol (" || rm -f "$base/home-disk"
	exit "$status"
	;;
excluded)
	note "tmutil isexcluded /var/db: $(tmutil isexcluded /var/db 2>&1 | tr '\n' ' ')"
	note "tmutil isexcluded Guard's folder: $(tmutil isexcluded '/Library/Application Support/Guard' 2>&1 | tr '\n' ' ')"
	;;
clean)
	if /sbin/mount | grep -q " on $nested ("; then
		sudo umount "$nested" 2> /dev/null
	fi
	if [ -d "$mnt/mnt-reads/Library" ]; then
		sudo mv "$mnt/mnt-reads/Library" "$parked" && sudo rmdir "$mnt/mnt-reads" "$mnt"
	fi
	if [ -d "$parked" ]; then
		/sbin/mount | grep -q " on $parked/mnt-reads (" && sudo umount "$parked/mnt-reads" 2> /dev/null
		sudo mv "$parked" "$mnt" 2> /dev/null || note "$parked left: $(ls "$parked" 2>&1 | tr '\n' ' ')"
	fi
	if [ -d "$moved" ]; then
		/sbin/mount | grep -q " on $moved/mnt-reads (" && sudo umount "$moved/mnt-reads" 2> /dev/null
		sudo mv "$moved" "$mnt" 2> /dev/null || note "$moved left: $(ls "$moved" 2>&1 | tr '\n' ' ')"
	fi
	for d in $mounts; do
		if mounted "$d"; then
			sudo umount "$mnt/$d" 2> /dev/null || sudo diskutil unmount force "$mnt/$d" > /dev/null 2>&1
		fi
	done
	[ -s "$base/plain-disk" ] && sudo hdiutil detach -force "$(cat "$base/plain-disk")" > /dev/null 2>&1 && rm -f "$base/plain-disk"
	if id "$homeuser" > /dev/null 2>&1; then
		sudo pkill -u "$homeuser" 2> /dev/null || true
	fi
	# By its mount point: the device the attach printed can be the image's
	# synthesised container rather than the image itself.
	if /sbin/mount | grep -q " on $homevol ("; then
		sudo hdiutil detach "$homevol" > /dev/null 2>&1 || sudo hdiutil detach -force "$homevol" > /dev/null 2>&1
	fi
	/sbin/mount | grep -q " on $homevol (" || rm -f "$base/home-disk"
	if id "$homeuser" > /dev/null 2>&1; then
		sudo sysadminctl -deleteUser "$homeuser" -keepHome 2>&1 | grep -v -i password
	fi
	# By its literal path, once no account has it and nothing is mounted
	# there, with anything an account's making put in it.
	if ! id "$homeuser" > /dev/null 2>&1 && ! /sbin/mount | grep -q " on /Users/guard-home-volume ("; then
		sudo rm -rf /Users/guard-home-volume
	fi
	rm -f "$keyfile"
	if [ -e "$base/cookies-made" ]; then
		rm -f "$cookies" "$base/cookies-made"
	fi
	for name in $(made); do
		date="${name#com.apple.TimeMachine.}"
		sudo tmutil deletelocalsnapshots "${date%.local}" > /dev/null 2>&1
	done
	for arm in nofda fda; do
		sudo launchctl bootout "system/local.snapshotcheck.$arm" 2> /dev/null || true
	done
	sudo sqlite3 "$tcc" "delete from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = '$fda_sh';" 2> /dev/null
	sudo killall tccd 2> /dev/null || true
	if [ -e "$base/decoy-made" ]; then
		rm -f "$decoy" "$base/decoy-made"
	fi
	left_snapshots="$(made | wc -l | tr -d ' ')"
	left_mounts=0
	for d in $mounts; do
		mounted "$d" && left_mounts=$((left_mounts + 1))
	done
	/sbin/mount | grep -q " on $homevol (" && left_mounts=$((left_mounts + 1))
	left_rows="$(sudo sqlite3 "$tcc" "select count(*) from access where client = '$fda_sh';" 2>&1)"
	left_accounts=0
	id "$homeuser" > /dev/null 2>&1 && left_accounts=1
	left_homes=0
	[ -e /Users/guard-home-volume ] && left_homes=1
	if [ "$left_snapshots" = 0 ] && [ "$left_mounts" = 0 ] && [ "$left_rows" = 0 ] && [ "$left_accounts" = 0 ] && [ "$left_homes" = 0 ]; then
		pass "clean: no snapshot the check made, no mount, no account, no home folder and no Full Disk Access row left"
	else
		fail "clean: $left_snapshots snapshots, $left_mounts mounts, $left_accounts accounts, $left_homes home folders and $left_rows Full Disk Access rows left"
	fi
	exit "$status"
	;;
*)
	echo "setup, facts, cases, compare, reads, excluded or clean" >&2
	exit 2
	;;
esac
